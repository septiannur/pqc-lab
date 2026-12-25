import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqc_lab.cbom import to_cbom  # noqa: E402
from pqc_lab.scanner import scan  # noqa: E402


class TestCbom(unittest.TestCase):
    def test_dedupes_algorithms_and_preserves_occurrences(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(
                "key = rsa.generate_private_key(65537, 2048)  # RSA\n"
                "other = 'RSA OAEP padding'\n"
                "sig = 'Ed25519'\n"
                "legacy = 'SHA1'\n",
                encoding="utf-8",
            )
            Path(tmp, "requirements.txt").write_text("liboqs-python==0.17.0\n", encoding="utf-8")
            report = scan(tmp)
            cbom = to_cbom(report, timestamp="2026-12-25T00:00:00Z")

            self.assertEqual(cbom["bomFormat"], "CycloneDX")
            self.assertEqual(cbom["specVersion"], "1.6")
            self.assertTrue(cbom["serialNumber"].startswith("urn:uuid:"))
            by_name = {c["name"]: c for c in cbom["components"]}
            # One component per distinct algorithm label, none lost/invented.
            self.assertEqual(set(by_name), set(report["summary"]["by_algorithm"]))
            total_occurrences = sum(
                len(c["evidence"]["occurrences"]) for c in cbom["components"]
            )
            self.assertEqual(total_occurrences, report["summary"]["total"])

            rsa = by_name["RSA"]
            self.assertEqual(rsa["type"], "cryptographic-asset")
            self.assertEqual(rsa["cryptoProperties"]["assetType"], "algorithm")
            self.assertEqual(
                rsa["cryptoProperties"]["algorithmProperties"],
                {"primitive": "pke", "nistQuantumSecurityLevel": 0},
            )
            self.assertGreaterEqual(len(rsa["evidence"]["occurrences"]), 2)
            for occ in rsa["evidence"]["occurrences"]:
                self.assertIn("location", occ)
                self.assertIsInstance(occ["line"], int)

            # Legacy hash + PQC signal: no invented quantum security level.
            for name in ("SHA-1/MD5 (legacy)", "ML-KEM/ML-DSA (PQC)"):
                props = by_name[name]["cryptoProperties"]["algorithmProperties"]
                self.assertNotIn("nistQuantumSecurityLevel", props)
            pqc_props = {
                p["name"]: p["value"] for p in by_name["ML-KEM/ML-DSA (PQC)"]["properties"]
            }
            self.assertEqual(pqc_props["pqc-lab:quantum-vulnerable"], "false")

            refs = {c["bom-ref"] for c in cbom["components"]}
            self.assertEqual(len(refs), len(cbom["components"]))  # unique refs
            self.assertEqual(set(cbom["dependencies"][0]["dependsOn"]), refs)

    def test_clean_scan_exports_empty_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "ok.py").write_text("import hashlib\n", encoding="utf-8")
            cbom = to_cbom(scan(tmp))
            self.assertEqual(cbom["components"], [])
            self.assertEqual(cbom["dependencies"][0]["dependsOn"], [])


if __name__ == "__main__":
    unittest.main()
