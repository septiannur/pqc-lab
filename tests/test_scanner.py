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



class TestParentSkipDirAndZeroFiles(unittest.TestCase):
    """Issue #10 item 1: SKIP_DIRS must not match the root's parents."""

    FIXTURE = {
        "app.py": "sig_algo = 'Ed25519'\nkey = rsa.generate_private_key()\n",
        "requirements.txt": "rsa>=4.9\n",
    }

    def _write(self, root):
        root.mkdir(parents=True)
        for name, content in self.FIXTURE.items():
            Path(root, name).write_text(content, encoding="utf-8")
        return root

    def test_fixture_below_parent_build_matches_elsewhere(self):
        with tempfile.TemporaryDirectory() as tmp:
            elsewhere = self._write(Path(tmp) / "plain" / "app")
            below_build = self._write(Path(tmp) / "build" / "app")
            # A build/ directory *inside* the tree is still skipped.
            inner = below_build / "build"
            inner.mkdir()
            Path(inner, "generated.py").write_text(
                "x = 'RSA Ed25519 ECDSA'\n", encoding="utf-8")
            expected = scan(elsewhere)
            actual = scan(below_build)
            self.assertGreater(expected["summary"]["total"], 0)
            self.assertEqual(actual["files_scanned"],
                             expected["files_scanned"])
            self.assertEqual(
                sorted((f["algorithm"], f["file"], f["line"])
                       for f in actual["findings"]),
                sorted((f["algorithm"], f["file"], f["line"])
                       for f in expected["findings"]))
            self.assertEqual(actual["readiness_score"],
                             expected["readiness_score"])
            self.assertLess(actual["readiness_score"], 100)

    def test_scan_root_itself_named_build_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write(Path(tmp) / "build")
            report = scan(root)
            self.assertEqual(report["files_scanned"], 2)
            self.assertGreater(report["summary"]["total"], 0)

    def test_zero_files_read_gets_no_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty"
            empty.mkdir()
            only_skipped = Path(tmp) / "only-skipped"
            (only_skipped / "node_modules").mkdir(parents=True)
            Path(only_skipped / "node_modules" / "app.py").write_text(
                "x = 'Ed25519'\n", encoding="utf-8")
            for target in (empty, only_skipped, Path(tmp) / "missing"):
                report = scan(target)
                self.assertEqual(report["files_scanned"], 0, target)
                self.assertIsNone(report["readiness_score"], target)
                self.assertIn("not scored", to_markdown(report))

    def test_manifest_only_tree_counts_as_scanned(self):
        # pom.xml is not a TEXT_SUFFIXES file; the manifest pass reads
        # it, so the tree was examined and earns a (deducted) score.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "pom.xml").write_text(
                "<project><dependencies><dependency>"
                "<groupId>org.bouncycastle</groupId>"
                "<artifactId>bcprov-jdk18on</artifactId>"
                "</dependency></dependencies></project>",
                encoding="utf-8")
            report = scan(tmp)
            self.assertEqual(report["files_scanned"], 1)
            self.assertIsNotNone(report["readiness_score"])
            self.assertLess(report["readiness_score"], 100)

    def test_terminal_summary_prints_files_scanned(self):
        import contextlib
        import io
        import json

        from pqc_lab.scanner import main

        with tempfile.TemporaryDirectory() as tmp:
            root = self._write(Path(tmp) / "build" / "app")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main([str(root)]), 0)
            summary = json.loads(out.getvalue())
            self.assertEqual(summary["files_scanned"], 2)
            self.assertLess(summary["readiness_score"], 100)


class TestSnippetMasking(unittest.TestCase):
    """Issue #10 item 2: reports must not contain hard-coded secrets."""

    FAKE_HEX_KEY = "0123456789abcdef" * 4  # 64 hex chars, not a real key
    FAKE_B64_KEY = "QWxhZGRpbjpvcGVuIHNlc2FtZSBmb28=" * 2  # 64 b64 chars

    def test_fake_keys_absent_from_json_and_markdown(self):
        import json

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(
                f"ed25519_secret: {self.FAKE_HEX_KEY}\n"
                f"ed25519_backup = '{self.FAKE_B64_KEY}'\n",
                encoding="utf-8")
            report = scan(tmp)
            # The lines still produce findings; only the key is masked.
            self.assertGreaterEqual(
                report["summary"]["by_algorithm"].get("Ed25519", 0), 2)
            for rendered in (json.dumps(report), to_markdown(report)):
                self.assertNotIn(self.FAKE_HEX_KEY, rendered)
                self.assertNotIn(self.FAKE_B64_KEY, rendered)
                self.assertIn("[masked-", rendered)

    def test_mask_snippet_thresholds_and_grouped_hex(self):
        from pqc_lab.scanner import mask_snippet

        # Short runs stay readable; 32+ char runs are masked.
        self.assertEqual(mask_snippet("rsa deadbeef cafe"),
                         "rsa deadbeef cafe")
        self.assertIn("[masked-hex:32chars]",
                      mask_snippet("k " + "ab" * 16))
        fingerprint = ":".join(["AA"] * 16)
        masked = mask_snippet(f"ssh fingerprint {fingerprint}")
        self.assertNotIn(fingerprint, masked)
        self.assertIn("[masked-hex:", masked)

    def test_markdown_masks_snippets_from_foreign_reports(self):
        report = {
            "target": "tree", "files_scanned": 1, "readiness_score": 88,
            "caveat": "c",
            "summary": {"total": 1, "high": 1, "medium": 0},
            "findings": [{
                "algorithm": "Ed25519", "severity": "high",
                "file": "app.py", "line": 1,
                "snippet": f"ed25519_secret: {self.FAKE_HEX_KEY}",
                "recommendation": "migrate",
            }],
        }
        self.assertNotIn(self.FAKE_HEX_KEY, to_markdown(report))


if __name__ == "__main__":
    unittest.main()


class TestFileCoverageIssue10Item3(unittest.TestCase):
    def test_new_suffixes_and_extensionless_configs_are_opened(self):
        files = {
            "digest.php": "$d = hash('sha1', $data);",
            "keys.rb": "key = OpenSSL::PKey::RSA.new(2048)",
            "Signer.cs": "using var e = ECDsa.Create(ECCurve.NamedCurves.nistP256);",
            "Keys.swift": "let k = Curve25519.KeyAgreement.PrivateKey()",
            "Digest.kt": 'val d = MessageDigest.getInstance("SHA-1")',
            "digest.dart": "var d = md5.convert(bytes);",
            "ssl.conf": "ssl_ecdh_curve X25519;",
            "sshd_config": "HostKeyAlgorithms ssh-rsa,rsa-sha2-512",
            "ssh_config": "IdentityFile ~/.ssh/id_ed25519",
            ".env": "SIGNING_ALGO=ED25519",
            ".env.local": "SIGNING_ALGO=ED25519",
            # Not opened: binary/unknown suffix stays skipped, even
            # when ".env." appears mid-name (backup.env.gz is a gzip).
            "blob.bin": "RSA Ed25519 ECDSA",
            "backup.env.gz": "RSA Ed25519 ECDSA",
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, code in files.items():
                Path(tmp, name).write_text(code + "\n", encoding="utf-8")
            report = scan(tmp)
        opened = {f["file"] for f in report["findings"]}
        self.assertEqual(opened, set(files) - {"blob.bin", "backup.env.gz"})
        self.assertEqual(report["files_scanned"], len(files) - 2)
