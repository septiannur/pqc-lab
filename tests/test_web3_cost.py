import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pqc_lab.web3_cost import (
    SIGNATURES,
    calldata_floor_gas,
    calldata_gas,
    calldata_tokens,
    compare,
    floor_crossover_execution_gas,
    pricing_regime,
    tx_gas_used,
)


class TestWeb3Cost(unittest.TestCase):
    def test_calldata_gas_schedule(self):
        self.assertEqual(calldata_gas(100), 1600)  # all non-zero: 16/byte
        self.assertEqual(calldata_gas(100, zero_fraction=1.0), 400)  # 4/byte
        self.assertEqual(calldata_gas(0), 0)
        with self.assertRaises(ValueError):
            calldata_gas(-1)
        with self.assertRaises(ValueError):
            calldata_gas(10, zero_fraction=1.5)

    def test_sizes_match_fips_and_benchmark(self):
        # ML-DSA-65 / SLH-DSA-SHA2-128s cross-checked vs liboqs benchmark
        # research/benchmarks/2026-12-25-maintainer-vm.json.
        self.assertEqual(SIGNATURES["ML-DSA-65"]["sig_bytes"], 3309)
        self.assertEqual(SIGNATURES["ML-DSA-65"]["pk_bytes"], 1952)
        self.assertEqual(SIGNATURES["SLH-DSA-SHA2-128s"]["sig_bytes"], 7856)
        self.assertEqual(SIGNATURES["ECDSA-secp256k1"]["sig_bytes"], 65)

    def test_delta_vs_ecdsa(self):
        report = compare(gas_price_gwei=5.0)
        mldsa = report["schemes"]["ML-DSA-65"]
        self.assertEqual(mldsa["delta_bytes_vs_ecdsa"], 3309 - 65)
        self.assertEqual(mldsa["delta_gas_vs_ecdsa"], (3309 - 65) * 16)
        self.assertAlmostEqual(mldsa["delta_cost_eth"], (3309 - 65) * 16 * 5e-9)
        self.assertEqual(report["schemes"]["ECDSA-secp256k1"]["delta_gas_vs_ecdsa"], 0)
        # PQC signatures are an order of magnitude larger, never smaller.
        for name, entry in report["schemes"].items():
            if not entry["quantum_vulnerable"]:
                self.assertGreater(entry["size_multiple_vs_ecdsa"], 10, name)

    def test_public_key_inclusion_and_usd(self):
        report = compare(gas_price_gwei=10.0, eth_price_usd=3000.0,
                         include_public_key=True)
        mldsa = report["schemes"]["ML-DSA-65"]
        self.assertEqual(mldsa["posted_bytes"], 3309 + 1952)
        self.assertAlmostEqual(
            mldsa["delta_cost_usd"], mldsa["delta_cost_eth"] * 3000.0)
        # SLH-DSA's tiny key makes its posted size grow least when keys count.
        slh = report["schemes"]["SLH-DSA-SHA2-128s"]
        self.assertEqual(slh["posted_bytes"], 7856 + 32)

    def test_exclusions_stated(self):
        report = compare()
        joined = " ".join(report["excluded"])
        self.assertIn("verification gas", joined)
        self.assertIn("live fee", joined)


class TestEip7623Floor(unittest.TestCase):
    """EIP-7623: tx.gasUsed = 21000 + max(4*tokens + execution, 10*tokens),
    tokens = zero_bytes + 4*nonzero_bytes (Final, live in Pectra)."""

    def test_tokens_and_floor_schedule(self):
        self.assertEqual(calldata_tokens(100), 400)  # all non-zero: 4 tokens/B
        self.assertEqual(calldata_tokens(100, zero_fraction=1.0), 100)
        self.assertEqual(calldata_tokens(100, zero_fraction=0.5), 250)
        self.assertEqual(calldata_floor_gas(100), 4000)  # 40/non-zero byte
        self.assertEqual(calldata_floor_gas(100, zero_fraction=1.0), 1000)  # 10/B
        self.assertEqual(calldata_floor_gas(0), 0)
        with self.assertRaises(ValueError):
            calldata_floor_gas(-1)
        with self.assertRaises(ValueError):
            calldata_tokens(10, zero_fraction=float("nan"))

    def test_mldsa65_both_prices_exact(self):
        # Issue #10 item 6 numbers, recomputed from the EIP formula.
        mldsa = compare(gas_price_gwei=5.0)["schemes"]["ML-DSA-65"]
        self.assertEqual(mldsa["calldata_tokens"], 3309 * 4)
        self.assertEqual(mldsa["calldata_gas"], 3309 * 16)
        self.assertEqual(mldsa["calldata_floor_gas"], 3309 * 40)
        self.assertEqual(mldsa["delta_gas_vs_ecdsa"], 51904)
        self.assertEqual(mldsa["delta_gas_vs_ecdsa_floor"], 129760)
        self.assertAlmostEqual(mldsa["delta_cost_eth_floor"], 129760 * 5e-9)
        self.assertEqual(mldsa["floor_crossover_execution_gas"], 79416)
        self.assertEqual(mldsa["max_txs_per_block_calldata_only"], 566)
        self.assertEqual(mldsa["max_txs_per_block_calldata_floor_only"], 226)

    def test_floor_binds_calldata_only(self):
        # No execution: the floor branch is the price, intrinsic outside max.
        self.assertEqual(pricing_regime(3309, execution_gas=0), "floor")
        self.assertEqual(tx_gas_used(3309, execution_gas=0), 21000 + 3309 * 40)
        report = compare(execution_gas=0)
        mldsa = report["schemes"]["ML-DSA-65"]
        self.assertEqual(mldsa["pricing_regime_at_execution_gas"], "floor")
        self.assertEqual(mldsa["delta_tx_gas_vs_ecdsa_at_execution_gas"], 129760)

    def test_standard_binds_with_large_execution(self):
        # Execution well above the crossover: standard 16 gas/B, and the
        # whole-tx delta vs ECDSA at the same execution gas is the
        # standard delta, not the floor delta.
        self.assertEqual(pricing_regime(3309, execution_gas=200_000), "standard")
        self.assertEqual(tx_gas_used(3309, execution_gas=200_000),
                         21000 + 3309 * 16 + 200_000)
        report = compare(execution_gas=200_000)
        mldsa = report["schemes"]["ML-DSA-65"]
        self.assertEqual(mldsa["pricing_regime_at_execution_gas"], "standard")
        self.assertEqual(mldsa["delta_tx_gas_vs_ecdsa_at_execution_gas"], 51904)

    def test_crossover_point_exact(self):
        crossover = floor_crossover_execution_gas(3309)
        self.assertEqual(crossover, 6 * 3309 * 4)
        self.assertEqual(pricing_regime(3309, crossover - 1), "floor")
        self.assertEqual(pricing_regime(3309, crossover), "tie")
        self.assertEqual(pricing_regime(3309, crossover + 1), "standard")
        # Both branches agree at the crossover; one gas less of
        # execution still pays the full floor (no discount for trying).
        self.assertEqual(tx_gas_used(3309, crossover), 21000 + 3309 * 40)
        self.assertEqual(tx_gas_used(3309, crossover - 1), 21000 + 3309 * 40)
        self.assertEqual(tx_gas_used(3309, crossover + 1),
                         21000 + 3309 * 40 + 1)

    def test_ecdsa_itself_floor_bound_when_posted(self):
        # Even a 65-byte posted signature is floor-bound below 1560
        # execution gas -- the floor is not a PQC-only price. (A plain
        # EOA signature is not calldata at all; this is the posted case.)
        ecdsa = compare()["schemes"]["ECDSA-secp256k1"]
        self.assertEqual(ecdsa["calldata_floor_gas"], 65 * 40)
        self.assertEqual(ecdsa["floor_crossover_execution_gas"], 1560)
        self.assertEqual(tx_gas_used(65, execution_gas=0), 21000 + 2600)
        self.assertEqual(pricing_regime(65, execution_gas=1560), "tie")

    def test_zero_bytes_lower_both_prices_and_crossover(self):
        # All-zero calldata: 4 standard / 10 floor per byte, crossover
        # 6 gas of execution per byte.
        self.assertEqual(calldata_gas(1000, zero_fraction=1.0), 4000)
        self.assertEqual(calldata_floor_gas(1000, zero_fraction=1.0), 10000)
        self.assertEqual(
            floor_crossover_execution_gas(1000, zero_fraction=1.0), 6000)
        self.assertEqual(
            tx_gas_used(1000, execution_gas=0, zero_fraction=1.0), 31000)

    def test_straddling_execution_gas_delta_between_prices(self):
        # Execution gas between the ECDSA crossover (1560) and the
        # ML-DSA-65 crossover (79416): ECDSA standard-bound, ML-DSA
        # floor-bound, delta strictly between the two branch deltas.
        report = compare(execution_gas=50_000)
        mldsa = report["schemes"]["ML-DSA-65"]
        self.assertEqual(report["schemes"]["ECDSA-secp256k1"]
                         ["pricing_regime_at_execution_gas"], "standard")
        self.assertEqual(mldsa["pricing_regime_at_execution_gas"], "floor")
        delta = mldsa["delta_tx_gas_vs_ecdsa_at_execution_gas"]
        self.assertEqual(delta, (21000 + 3309 * 40) - (21000 + 65 * 16 + 50_000))
        self.assertGreater(delta, 51904)
        self.assertLess(delta, 129760)

    def test_contract_creation_term_lowers_crossover(self):
        # Creation term (32000 + 2/word) sits in the standard branch.
        words = -(-3309 // 32)
        self.assertEqual(
            floor_crossover_execution_gas(3309, contract_creation=True),
            79416 - (32000 + 2 * words))
        # For small calldata the creation term alone beats the floor:
        # negative crossover, floor never binds at execution >= 0.
        self.assertLess(
            floor_crossover_execution_gas(65, contract_creation=True), 0)
        self.assertEqual(
            pricing_regime(65, execution_gas=0, contract_creation=True),
            "standard")
        self.assertEqual(
            tx_gas_used(65, execution_gas=0, contract_creation=True),
            21000 + 65 * 16 + 32000 + 2 * 3)

    def test_empty_calldata_no_floor(self):
        self.assertEqual(calldata_tokens(0), 0)
        self.assertEqual(floor_crossover_execution_gas(0), 0)
        self.assertEqual(pricing_regime(0, execution_gas=0), "tie")
        self.assertEqual(tx_gas_used(0, execution_gas=0), 21000)
        self.assertEqual(tx_gas_used(0, execution_gas=5000), 26000)

    def test_invalid_inputs_rejected(self):
        for bad in (-1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                tx_gas_used(100, execution_gas=bad)
            with self.assertRaises(ValueError):
                compare(execution_gas=bad)
            with self.assertRaises(ValueError):
                compare(gas_price_gwei=bad)
        with self.assertRaises(ValueError):
            compare(eth_price_usd=-1)
        with self.assertRaises(ValueError):
            compare(block_gas_limit=0)
        with self.assertRaises(ValueError):
            calldata_gas(True)  # bool is not a byte count

    def test_floor_fields_and_assumptions_present(self):
        report = compare(eth_price_usd=3000.0)
        eip = report["assumptions"]["eip7623"]
        self.assertEqual(eip["standard_token_cost"], 4)
        self.assertEqual(eip["total_cost_floor_per_token"], 10)
        self.assertIn("Pectra", eip["status"])
        mldsa = report["schemes"]["ML-DSA-65"]
        self.assertAlmostEqual(mldsa["delta_cost_usd_floor"],
                               mldsa["delta_cost_eth_floor"] * 3000.0)
        # Backward compatibility: pre-floor field names keep standard values.
        self.assertEqual(mldsa["calldata_gas"], 3309 * 16)
        self.assertNotIn("pricing_regime_at_execution_gas", mldsa)


if __name__ == "__main__":
    unittest.main()
