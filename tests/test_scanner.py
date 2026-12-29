import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqc_lab.scanner import scan, to_markdown  # noqa: E402
from pqc_lab.benchmark import run  # noqa: E402


class TestScanner(unittest.TestCase):
    def test_detects_vulnerable_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(
                "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
                "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                "curve = ec.SECP256K1()  # secp256k1 ECDSA signing\n"
                "sig_algo = 'Ed25519'\n"
                "exchange = 'X25519 ECDH'\n",
                encoding="utf-8",
            )
            report = scan(tmp)
            algos = report["summary"]["by_algorithm"]
            self.assertEqual(report["files_scanned"], 1)
            self.assertGreaterEqual(algos.get("RSA", 0), 1)
            self.assertGreaterEqual(algos.get("ECDSA (P-256/P-384/P-521/secp256k1)", 0), 1)
            self.assertGreaterEqual(algos.get("Ed25519", 0), 1)
            self.assertGreaterEqual(algos.get("Diffie-Hellman/ECDH", 0), 1)
            self.assertLess(report["readiness_score"], 100)
            self.assertIn("Readiness score", to_markdown(report))

    def test_clean_directory_scores_100(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "ok.py").write_text(
                "import hashlib\nprint(hashlib.sha256(b'x').hexdigest())\n", encoding="utf-8"
            )
            report = scan(tmp)
            self.assertEqual(report["summary"]["total"], 0)
            self.assertEqual(report["readiness_score"], 100)

    def test_benchmark_honest_fallback(self):
        report = run()
        self.assertIn("baseline", report)
        self.assertEqual(report["baseline"]["algorithms"]["SHA-256"]["digest_bytes"], 32)
        if report["pqc"] is None:
            self.assertIn("not installed", report["pqc_status"])
            self.assertIn("liboqs", report["install_path"])


if __name__ == "__main__":
    unittest.main()
