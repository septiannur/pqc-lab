"""Web3 signature-migration cost model: what PQC signatures cost on-chain.

Compares classical signatures (ECDSA/secp256k1 as used by Ethereum EOAs,
Ed25519) with the NIST PQC replacements (ML-DSA FIPS 204, SLH-DSA FIPS 205)
in the unit blockchains actually charge for: bytes.

Model, deliberately narrow and explicit:

- Signature/public-key sizes are the FIPS parameter-set sizes (ML-DSA-65
  and SLH-DSA-SHA2-128s cross-checked against this repo's liboqs benchmark,
  ``research/benchmarks/2026-12-25-maintainer-vm.json``).
- Calldata gas uses Ethereum's schedule: 16 gas per non-zero byte, 4 gas
  per zero byte. Signature bytes are ~uniformly random, so the default
  assumes all non-zero; ``zero_fraction`` lets callers model otherwise.
- Only the *delta* vs ECDSA is reported as migration cost. Intrinsic tx
  gas (21000), execution, and signature-verification gas are excluded:
  there is no ML-DSA/SLH-DSA precompile on Ethereum mainnet today, so any
  verification-gas number would be invented. That exclusion is stated in
  every report.
- Fee regimes are scenarios, not live prices: gas price (gwei) and ETH
  price are caller-supplied parameters with illustrative defaults. This
  module makes no claim about current network fees.

Usage: ``python3 -m pqc_lab.web3_cost [--gas-price-gwei N] [--eth-price-usd N]``
"""
from __future__ import annotations

import argparse
import json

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
CALLDATA_NONZERO_GAS = 16
CALLDATA_ZERO_GAS = 4
# Illustrative block gas limit for the capacity bound (Ethereum mainnet
# has used ~30M; it is a governance parameter, not a constant).
DEFAULT_BLOCK_GAS_LIMIT = 30_000_000


def calldata_gas(n_bytes: int, zero_fraction: float = 0.0) -> float:
    """Ethereum calldata gas for ``n_bytes`` with the given zero-byte share."""
    if n_bytes < 0:
        raise ValueError("n_bytes must be >= 0")
    if not 0.0 <= zero_fraction <= 1.0:
        raise ValueError("zero_fraction must be in [0, 1]")
    per_byte = CALLDATA_NONZERO_GAS * (1 - zero_fraction) + CALLDATA_ZERO_GAS * zero_fraction
    return n_bytes * per_byte


def compare(
    gas_price_gwei: float = 5.0,
    eth_price_usd: float | None = None,
    zero_fraction: float = 0.0,
    block_gas_limit: int = DEFAULT_BLOCK_GAS_LIMIT,
    include_public_key: bool = False,
) -> dict:
    """Per-scheme signature cost and delta vs the ECDSA baseline.

    ``include_public_key`` models account-abstraction / first-use flows
    where the public key must also be posted on-chain (EOAs recover the
    ECDSA key from the signature, so by default only signatures count).
    """
    if gas_price_gwei < 0:
        raise ValueError("gas_price_gwei must be >= 0")
    base = SIGNATURES[BASELINE]
    base_bytes = base["sig_bytes"] + (base["pk_bytes"] if include_public_key else 0)
    base_gas = calldata_gas(base_bytes, zero_fraction)

    schemes = {}
    for name, spec in SIGNATURES.items():
        posted = spec["sig_bytes"] + (spec["pk_bytes"] if include_public_key else 0)
        gas = calldata_gas(posted, zero_fraction)
        delta_gas = gas - base_gas
        entry = {
            "sig_bytes": spec["sig_bytes"],
            "pk_bytes": spec["pk_bytes"],
            "quantum_vulnerable": spec["quantum_vulnerable"],
            "posted_bytes": posted,
            "calldata_gas": gas,
            "delta_bytes_vs_ecdsa": posted - base_bytes,
            "delta_gas_vs_ecdsa": delta_gas,
            "size_multiple_vs_ecdsa": round(posted / base_bytes, 2),
            "delta_cost_eth": delta_gas * gas_price_gwei * 1e-9,
            # Upper bound on txs per block if signature calldata were the
            # only gas consumer — a capacity illustration, not a forecast.
            "max_txs_per_block_calldata_only": int(block_gas_limit // gas) if gas else None,
        }
        if eth_price_usd is not None:
            entry["delta_cost_usd"] = entry["delta_cost_eth"] * eth_price_usd
        schemes[name] = entry

    return {
        "model": "signature bytes -> Ethereum calldata gas delta vs ECDSA-secp256k1",
        "assumptions": {
            "gas_price_gwei": gas_price_gwei,
            "eth_price_usd": eth_price_usd,
            "zero_fraction": zero_fraction,
            "block_gas_limit": block_gas_limit,
            "include_public_key": include_public_key,
            "calldata_gas_per_nonzero_byte": CALLDATA_NONZERO_GAS,
            "calldata_gas_per_zero_byte": CALLDATA_ZERO_GAS,
        },
        "excluded": [
            "intrinsic transaction gas (21000) — identical for all schemes",
            "signature verification gas — no ML-DSA/SLH-DSA precompile on "
            "Ethereum mainnet today; software-verify cost is implementation-"
            "specific and is not modeled rather than invented",
            "L2 data-availability pricing — regime-specific; multiply "
            "delta_bytes by your rollup's per-byte DA fee",
            "live fee claims — gas/ETH prices are scenario parameters",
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
    args = parser.parse_args()
    report = compare(
        gas_price_gwei=args.gas_price_gwei,
        eth_price_usd=args.eth_price_usd,
        zero_fraction=args.zero_fraction,
        include_public_key=args.include_public_key,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
