"""Web3 signature-migration cost model: what PQC signatures cost on-chain.

Compares classical signatures (ECDSA/secp256k1 as used by Ethereum EOAs,
Ed25519) with the NIST PQC replacements (ML-DSA FIPS 204, SLH-DSA FIPS 205)
in the unit blockchains actually charge for: bytes.

Model, deliberately narrow and explicit:

- Signature/public-key sizes are the FIPS parameter-set sizes (ML-DSA-65
  and SLH-DSA-SHA2-128s cross-checked against this repo's liboqs benchmark,
  ``research/benchmarks/2026-12-25-maintainer-vm.json``).
- Calldata is priced under BOTH Ethereum regimes since EIP-7623 (Final,
  included in Pectra, mainnet epoch 364032 on 2025-05-07; EIP-7600).
  With ``tokens = zero_bytes + 4 * nonzero_bytes``:

      tx.gasUsed = 21000 + max(4 * tokens + execution_gas_used
                               + creation_term,
                               10 * tokens)

  The standard branch prices calldata at 4/16 gas per zero/non-zero
  byte; the floor branch at 10/40. The floor binds only when
  ``execution_gas_used`` (EVM gas after refunds, per the EIP) plus the
  contract-creation term is below ``6 * tokens`` -- the crossover this
  module reports per scheme. A transaction that actually verifies a
  signature in a contract plausibly spends enough execution gas to stay
  on the standard branch; a data-posting transaction that verifies
  nothing pays the floor. Neither price replaces the other, so both
  are reported. Source: https://eips.ethereum.org/EIPS/eip-7623
- Signature bytes are ~uniformly random, so the default assumes all
  non-zero; ``zero_fraction`` lets callers model otherwise.
- Only the *delta* vs ECDSA is reported as migration cost. Intrinsic tx
  gas (21000, outside the EIP-7623 ``max``) cancels in the delta.
  Execution and signature-verification gas are excluded: there is no
  ML-DSA/SLH-DSA precompile on Ethereum mainnet today, so any
  verification-gas number would be invented. That exclusion is stated
  in every report; ``execution_gas`` lets callers place a transaction
  on either side of the crossover with their own number.
- The model prices signature bytes *as if posted in calldata* (contract
  wallets / account abstraction). A plain EOA's ECDSA signature rides
  in the transaction envelope, not calldata; the baseline is a
  like-for-like posted-bytes comparison, not an EOA transfer cost.
- Fee regimes are scenarios, not live prices: gas price (gwei) and ETH
  price are caller-supplied parameters with illustrative defaults. This
  module makes no claim about current network fees.

Usage: ``python3 -m pqc_lab.web3_cost [--gas-price-gwei N] [--eth-price-usd N]
[--execution-gas N]``
"""
from __future__ import annotations

import argparse
import json
import math

# FIPS 204 / FIPS 205 parameter-set sizes in bytes.
# ECDSA/secp256k1: 65-byte (r, s, v) signature, 33-byte compressed key.
# Ed25519: 64-byte signature, 32-byte key (RFC 8032).
SIGNATURES = {
    "ECDSA-secp256k1": {"sig_bytes": 65, "pk_bytes": 33, "quantum_vulnerable": True},
    "Ed25519": {"sig_bytes": 64, "pk_bytes": 32, "quantum_vulnerable": True},
    "ML-DSA-44": {"sig_bytes": 2420, "pk_bytes": 1312, "quantum_vulnerable": False},
    "ML-DSA-65": {"sig_bytes": 3309, "pk_bytes": 1952, "quantum_vulnerable": False},
    "ML-DSA-87": {"sig_bytes": 4627, "pk_bytes": 2592, "quantum_vulnerable": False},
    "SLH-DSA-SHA2-128s": {"sig_bytes": 7856, "pk_bytes": 32, "quantum_vulnerable": False},
    "SLH-DSA-SHA2-128f": {"sig_bytes": 17088, "pk_bytes": 32, "quantum_vulnerable": False},
}

BASELINE = "ECDSA-secp256k1"
# EIP-7623 constants (https://eips.ethereum.org/EIPS/eip-7623).
STANDARD_TOKEN_COST = 4
TOTAL_COST_FLOOR_PER_TOKEN = 10
TOKENS_PER_ZERO_BYTE = 1
TOKENS_PER_NONZERO_BYTE = 4
INTRINSIC_TX_GAS = 21000
CONTRACT_CREATION_GAS = 32000
INITCODE_WORD_COST = 2  # EIP-3860, referenced by EIP-7623.
# Derived per-byte prices: standard 4/16, floor 10/40 (zero/non-zero).
CALLDATA_ZERO_GAS = STANDARD_TOKEN_COST * TOKENS_PER_ZERO_BYTE
CALLDATA_NONZERO_GAS = STANDARD_TOKEN_COST * TOKENS_PER_NONZERO_BYTE
CALLDATA_FLOOR_ZERO_GAS = TOTAL_COST_FLOOR_PER_TOKEN * TOKENS_PER_ZERO_BYTE
CALLDATA_FLOOR_NONZERO_GAS = TOTAL_COST_FLOOR_PER_TOKEN * TOKENS_PER_NONZERO_BYTE
# Illustrative block gas limit for the capacity bound (Ethereum mainnet
# has used ~30M; it is a governance parameter, not a constant).
DEFAULT_BLOCK_GAS_LIMIT = 30_000_000


def _validate_bytes(n_bytes: int, zero_fraction: float) -> None:
    if isinstance(n_bytes, bool) or not isinstance(n_bytes, int):
        raise ValueError("n_bytes must be an int")
    if n_bytes < 0:
        raise ValueError("n_bytes must be >= 0")
    if not math.isfinite(zero_fraction) or not 0.0 <= zero_fraction <= 1.0:
        raise ValueError("zero_fraction must be in [0, 1]")


def _validate_nonnegative_finite(name: str, value: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be finite and >= 0")


def calldata_tokens(n_bytes: int, zero_fraction: float = 0.0) -> float:
    """EIP-7623 calldata tokens: ``zero_bytes + 4 * nonzero_bytes``.

    ``zero_fraction`` is an expected share, so the result may be
    fractional; it is exact for a known byte composition.
    """
    _validate_bytes(n_bytes, zero_fraction)
    per_byte = (TOKENS_PER_NONZERO_BYTE * (1 - zero_fraction)
                + TOKENS_PER_ZERO_BYTE * zero_fraction)
    return n_bytes * per_byte


def calldata_gas(n_bytes: int, zero_fraction: float = 0.0) -> float:
    """Standard-branch calldata gas: 16/non-zero byte, 4/zero byte.

    This is the price only when execution gas reaches the crossover
    (see :func:`floor_crossover_execution_gas`); below it the EIP-7623
    floor (:func:`calldata_floor_gas`) is what the transaction pays.
    """
    return STANDARD_TOKEN_COST * calldata_tokens(n_bytes, zero_fraction)


def calldata_floor_gas(n_bytes: int, zero_fraction: float = 0.0) -> float:
    """EIP-7623 floor branch: 40/non-zero byte, 10/zero byte.

    This is the alternative total inside the ``max`` (excluding the
    21000 intrinsic gas outside it), not a surcharge added to the
    standard price.
    """
    return TOTAL_COST_FLOOR_PER_TOKEN * calldata_tokens(n_bytes, zero_fraction)


def _creation_term(n_bytes: int, contract_creation: bool) -> float:
    if not contract_creation:
        return 0.0
    words = -(-n_bytes // 32)  # ceil(n_bytes / 32)
    return CONTRACT_CREATION_GAS + INITCODE_WORD_COST * words


def floor_crossover_execution_gas(
    n_bytes: int,
    zero_fraction: float = 0.0,
    contract_creation: bool = False,
) -> float:
    """Execution gas at which the standard branch catches the floor.

    The floor binds iff ``execution_gas_used`` (after refunds) is
    strictly below this value; at exactly this value both branches
    cost the same, above it the standard 4/16 price applies. The
    contract-creation term sits in the standard branch, so it lowers
    the crossover; a negative result means the floor can never bind
    for non-negative execution gas (creation term alone exceeds it).
    """
    tokens = calldata_tokens(n_bytes, zero_fraction)
    return ((TOTAL_COST_FLOOR_PER_TOKEN - STANDARD_TOKEN_COST) * tokens
            - _creation_term(n_bytes, contract_creation))


def pricing_regime(
    n_bytes: int,
    execution_gas: float = 0.0,
    zero_fraction: float = 0.0,
    contract_creation: bool = False,
) -> str:
    """Which EIP-7623 branch prices this transaction.

    Returns ``"floor"``, ``"standard"``, or ``"tie"`` (both branches
    equal at the crossover). ``n_bytes`` is the transaction's whole
    calldata; other calldata besides the signature raises the tokens
    and therefore the crossover.
    """
    _validate_nonnegative_finite("execution_gas", execution_gas)
    crossover = floor_crossover_execution_gas(
        n_bytes, zero_fraction, contract_creation)
    if execution_gas < crossover:
        return "floor"
    if execution_gas > crossover:
        return "standard"
    return "tie"


def tx_gas_used(
    n_bytes: int,
    execution_gas: float = 0.0,
    zero_fraction: float = 0.0,
    contract_creation: bool = False,
) -> float:
    """EIP-7623 ``tx.gasUsed`` for a transaction with this calldata.

    ``21000 + max(4*tokens + execution_gas + creation_term, 10*tokens)``
    where ``execution_gas`` is EVM gas used with refunds subtracted.
    """
    _validate_nonnegative_finite("execution_gas", execution_gas)
    tokens = calldata_tokens(n_bytes, zero_fraction)
    standard_branch = (STANDARD_TOKEN_COST * tokens + execution_gas
                       + _creation_term(n_bytes, contract_creation))
    floor_branch = TOTAL_COST_FLOOR_PER_TOKEN * tokens
    return INTRINSIC_TX_GAS + max(standard_branch, floor_branch)


def compare(
    gas_price_gwei: float = 5.0,
    eth_price_usd: float | None = None,
    zero_fraction: float = 0.0,
    block_gas_limit: int = DEFAULT_BLOCK_GAS_LIMIT,
    include_public_key: bool = False,
    execution_gas: float | None = None,
) -> dict:
    """Per-scheme signature cost and delta vs the ECDSA baseline.

    Both EIP-7623 prices are reported: the standard-branch fields keep
    their pre-iteration-48 names (``calldata_gas``,
    ``delta_gas_vs_ecdsa``, ``delta_cost_eth``,
    ``max_txs_per_block_calldata_only``) and the floor branch adds
    ``*_floor`` counterparts, plus the per-scheme crossover execution
    gas below which the floor is the price actually paid.

    ``include_public_key`` models account-abstraction / first-use flows
    where the public key must also be posted on-chain (EOAs recover the
    ECDSA key from the signature, so by default only signatures count).

    ``execution_gas``, when given, additionally places every scheme's
    transaction at that (caller-supplied, after-refund) execution gas
    and reports the branch that binds and the whole-transaction delta
    vs ECDSA at the same execution gas -- which is the floor delta
    when both are floor-bound, the standard delta when both are
    standard-bound, and in between when they straddle the crossover.
    """
    _validate_nonnegative_finite("gas_price_gwei", gas_price_gwei)
    if eth_price_usd is not None:
        _validate_nonnegative_finite("eth_price_usd", eth_price_usd)
    if execution_gas is not None:
        _validate_nonnegative_finite("execution_gas", execution_gas)
    if (isinstance(block_gas_limit, bool)
            or not isinstance(block_gas_limit, int)
            or block_gas_limit <= 0):
        raise ValueError("block_gas_limit must be a positive int")
    _validate_bytes(0, zero_fraction)

    base = SIGNATURES[BASELINE]
    base_bytes = base["sig_bytes"] + (base["pk_bytes"] if include_public_key else 0)
    base_gas = calldata_gas(base_bytes, zero_fraction)
    base_floor_gas = calldata_floor_gas(base_bytes, zero_fraction)
    base_tx_gas = (tx_gas_used(base_bytes, execution_gas, zero_fraction)
                   if execution_gas is not None else None)

    schemes = {}
    for name, spec in SIGNATURES.items():
        posted = spec["sig_bytes"] + (spec["pk_bytes"] if include_public_key else 0)
        gas = calldata_gas(posted, zero_fraction)
        floor_gas = calldata_floor_gas(posted, zero_fraction)
        delta_gas = gas - base_gas
        delta_floor_gas = floor_gas - base_floor_gas
        entry = {
            "sig_bytes": spec["sig_bytes"],
            "pk_bytes": spec["pk_bytes"],
            "quantum_vulnerable": spec["quantum_vulnerable"],
            "posted_bytes": posted,
            "calldata_tokens": calldata_tokens(posted, zero_fraction),
            # Standard branch (execution gas at/above the crossover).
            "calldata_gas": gas,
            "delta_bytes_vs_ecdsa": posted - base_bytes,
            "delta_gas_vs_ecdsa": delta_gas,
            "size_multiple_vs_ecdsa": round(posted / base_bytes, 2),
            "delta_cost_eth": delta_gas * gas_price_gwei * 1e-9,
            # Floor branch (execution gas below the crossover). The
            # floor is an alternative total inside the EIP-7623 max,
            # excluding the 21000 intrinsic gas outside it -- not a
            # surcharge on top of the standard price.
            "calldata_floor_gas": floor_gas,
            "delta_gas_vs_ecdsa_floor": delta_floor_gas,
            "delta_cost_eth_floor": delta_floor_gas * gas_price_gwei * 1e-9,
            # Floor binds iff execution_gas_used (after refunds) is
            # strictly below this; equal is a tie, above is standard.
            # Computed on the posted bytes alone: any other calldata
            # in the transaction raises tokens and the crossover.
            "floor_crossover_execution_gas": floor_crossover_execution_gas(
                posted, zero_fraction),
            # Upper bounds on txs per block if signature calldata were
            # the only gas consumer -- capacity illustrations on a
            # calldata-only basis (intrinsic/execution gas excluded,
            # so real blocks fit fewer), not forecasts.
            "max_txs_per_block_calldata_only": int(block_gas_limit // gas) if gas else None,
            "max_txs_per_block_calldata_floor_only": (
                int(block_gas_limit // floor_gas) if floor_gas else None),
        }
        if eth_price_usd is not None:
            entry["delta_cost_usd"] = entry["delta_cost_eth"] * eth_price_usd
            entry["delta_cost_usd_floor"] = (
                entry["delta_cost_eth_floor"] * eth_price_usd)
        if execution_gas is not None:
            entry["pricing_regime_at_execution_gas"] = pricing_regime(
                posted, execution_gas, zero_fraction)
            entry["tx_gas_used_at_execution_gas"] = tx_gas_used(
                posted, execution_gas, zero_fraction)
            entry["delta_tx_gas_vs_ecdsa_at_execution_gas"] = (
                entry["tx_gas_used_at_execution_gas"] - base_tx_gas)
        schemes[name] = entry

    return {
        "model": "signature bytes -> Ethereum calldata gas delta vs ECDSA-secp256k1, "
                 "standard and EIP-7623 floor branches",
        "assumptions": {
            "gas_price_gwei": gas_price_gwei,
            "eth_price_usd": eth_price_usd,
            "zero_fraction": zero_fraction,
            "block_gas_limit": block_gas_limit,
            "include_public_key": include_public_key,
            "execution_gas": execution_gas,
            "calldata_gas_per_nonzero_byte": CALLDATA_NONZERO_GAS,
            "calldata_gas_per_zero_byte": CALLDATA_ZERO_GAS,
            "calldata_floor_gas_per_nonzero_byte": CALLDATA_FLOOR_NONZERO_GAS,
            "calldata_floor_gas_per_zero_byte": CALLDATA_FLOOR_ZERO_GAS,
            "eip7623": {
                "standard_token_cost": STANDARD_TOKEN_COST,
                "total_cost_floor_per_token": TOTAL_COST_FLOOR_PER_TOKEN,
                "tokens_per_zero_byte": TOKENS_PER_ZERO_BYTE,
                "tokens_per_nonzero_byte": TOKENS_PER_NONZERO_BYTE,
                "formula": "tx.gasUsed = 21000 + max(4*tokens + "
                           "execution_gas_used + creation_term, 10*tokens); "
                           "tokens = zero_bytes + 4*nonzero_bytes; "
                           "execution_gas_used is after refunds",
                "floor_binds_when": "execution_gas_used + creation_term "
                                    "< 6*tokens (the reported "
                                    "floor_crossover_execution_gas, "
                                    "non-creation); at equality both "
                                    "branches cost the same",
                "status": "Final; included in Pectra (EIP-7600), "
                          "activated on Ethereum mainnet at epoch "
                          "364032, 2025-05-07",
                "sources": [
                    "https://eips.ethereum.org/EIPS/eip-7623",
                    "https://eips.ethereum.org/EIPS/eip-7600",
                ],
            },
        },
        "excluded": [
            "intrinsic transaction gas (21000) — outside the EIP-7623 "
            "max and identical for all schemes, so it cancels in deltas; "
            "the per-block capacity bounds exclude it too and are "
            "therefore upper bounds",
            "signature verification gas — no ML-DSA/SLH-DSA precompile on "
            "Ethereum mainnet today; software-verify cost is implementation-"
            "specific and is not modeled rather than invented. Whether a "
            "verifying transaction pays the standard or floor price "
            "depends on its execution gas vs the reported crossover; "
            "pass --execution-gas with your own measured number",
            "other calldata in the transaction — crossover and floor "
            "are computed on the posted signature/key bytes alone; "
            "additional calldata raises tokens and the crossover. "
            "Access-list / EIP-7702 authorization intrinsic charges "
            "are likewise outside this model",
            "L2 data-availability pricing — regime-specific; multiply "
            "delta_bytes by your rollup's per-byte DA fee",
            "live fee claims — gas/ETH prices are scenario parameters; "
            "this is an estimation model, not a live measurement",
        ],
        "baseline": BASELINE,
        "schemes": schemes,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gas-price-gwei", type=float, default=5.0)
    parser.add_argument("--eth-price-usd", type=float, default=None)
    parser.add_argument("--zero-fraction", type=float, default=0.0)
    parser.add_argument("--include-public-key", action="store_true")
    parser.add_argument(
        "--execution-gas", type=float, default=None,
        help="EVM execution gas used (after refunds); reports which "
             "EIP-7623 branch binds at that execution gas")
    args = parser.parse_args()
    report = compare(
        gas_price_gwei=args.gas_price_gwei,
        eth_price_usd=args.eth_price_usd,
        zero_fraction=args.zero_fraction,
        include_public_key=args.include_public_key,
        execution_gas=args.execution_gas,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
