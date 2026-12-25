import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pqc_lab.web3_cost import SIGNATURES, calldata_gas, compare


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


if __name__ == "__main__":
    unittest.main()
