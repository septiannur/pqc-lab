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


class TestScoringIssue10Item4(unittest.TestCase):
    """Score saturation + double-counting (issue #10 item 4)."""

    def _scan(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in files.items():
                path = Path(tmp, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return scan(tmp)

    def test_one_vulnerable_dependency_is_exactly_one_finding(self):
        report = self._scan({"requirements.txt": "rsa>=4.9\n"})
        self.assertEqual(report["summary"]["total"], 1)
        self.assertEqual(report["findings"][0]["source"], "manifest")
        self.assertEqual(report["summary"]["scored_high"], 1)
        self.assertEqual(report["readiness_score"], 83)
        self.assertEqual(report["files_scanned"], 1)

    def test_lockfile_integrity_sha1_is_not_a_finding(self):
        report = self._scan({"package-lock.json":
                             '{\n"integrity": "sha1-abc",\n'
                             '"integrity": "sha1-def"\n}\n'})
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(report["readiness_score"], 100)
        self.assertEqual(report["files_scanned"], 1)

    def test_nine_high_differs_from_ninety_high(self):
        nine = self._scan({"a.py": "x = 'RSA'\n" * 9})
        ninety = self._scan({"a.py": "x = 'RSA'\n" * 90})
        self.assertEqual(nine["readiness_score"], 36)
        self.assertEqual(ninety["readiness_score"], 5)
        self.assertLess(ninety["readiness_score"],
                        nine["readiness_score"])
        # Monotonic and bounded across the range.
        scores = [self._scan({"a.py": "x = 'RSA'\n" * n})
                  ["readiness_score"] for n in (0, 1, 2, 5, 20, 200)]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertTrue(all(0 < score <= 100 for score in scores))

    def test_documentation_mentions_capped_per_file(self):
        report = self._scan(
            {"README.md": "We use RSA and Ed25519 and ECDSA.\n" * 3})
        self.assertEqual(report["summary"]["documentation_findings"], 9)
        self.assertEqual(report["summary"]["scored_high"], 0)
        self.assertEqual(report["summary"]["documentation_penalty"], 4)
        self.assertEqual(report["readiness_score"], 94)
        # Severity stays the algorithm's own (CBOM honesty); only the
        # score weight changes with context.
        self.assertTrue(all(f["severity"] == "high"
                            for f in report["findings"]))
        self.assertTrue(all(f["context"] == "documentation"
                            for f in report["findings"]))
        # A second .md file adds one more capped penalty, not 9 more.
        two = self._scan({"README.md": "RSA\n" * 9,
                          "docs/guide.md": "Ed25519\n" * 9})
        self.assertEqual(two["summary"]["documentation_penalty"], 8)

    def test_manifest_and_lockfile_same_dependency_one_unit(self):
        report = self._scan({
            "requirements.txt": "rsa>=4.9\n",
            "Pipfile.lock": '{"default": {"rsa": {"version": "==4.9"}}}',
        })
        self.assertEqual(report["summary"]["total"], 2)
        self.assertEqual(report["summary"]["scored_high"], 1)
        self.assertEqual(report["readiness_score"], 83)
        # Same dependency in another directory is a separate unit.
        two_dirs = self._scan({"a/requirements.txt": "rsa\n",
                               "b/requirements.txt": "rsa\n"})
        self.assertEqual(two_dirs["summary"]["scored_high"], 2)
        # Same name in another ecosystem is a separate unit.
        two_eco = self._scan({
            "requirements.txt": "ecdsa\n",
            "package.json": '{"dependencies": {"elliptic": "1"}}',
        })
        self.assertEqual(two_eco["summary"]["scored_high"], 2)

    def test_duplicate_dependency_sections_collapse(self):
        report = self._scan({"package.json":
                             '{"dependencies": {"elliptic": "1"},'
                             ' "devDependencies": {"elliptic": "1"}}'})
        self.assertEqual(report["summary"]["total"], 1)
        # Distinct dependencies on one line both survive.
        two = self._scan({"package.json":
                          '{"dependencies": {"elliptic": "1",'
                          ' "tweetnacl": "1"}}'})
        self.assertEqual(two["summary"]["total"], 2)

    def test_code_findings_still_score_per_finding(self):
        report = self._scan({"a.py": "x = 'RSA Ed25519'\n"
                                     "y = 'SHA1'\n"})
        self.assertEqual(report["summary"]["scored_high"], 2)
        self.assertEqual(report["summary"]["scored_medium"], 1)
        self.assertIn("score_formula", report)
        self.assertIn("Score formula", to_markdown(report))


class TestScoringReviewFixes(unittest.TestCase):
    """Adversarial-review fixes on top of item 4 (no false-clean)."""

    def _scan(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in files.items():
                path = Path(tmp, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return scan(tmp)

    def test_executable_manifests_are_pattern_scanned(self):
        for name, code in {
                "Package.swift": "let k = Curve25519.KeyAgreement"
                                 ".PrivateKey()\n",
                "Gemfile": "key = OpenSSL::PKey::RSA.new(2048)\n",
                "Podfile": "# RSA\n",
                "build.gradle": "def k = 'ECDSA'\n",
                "a.gemspec": "# Ed25519\n",
                "a.podspec": "# Ed25519\n"}.items():
            report = self._scan({name: code})
            self.assertGreaterEqual(report["summary"]["total"], 1, name)
            self.assertLess(report["readiness_score"], 100, name)

    def test_package_json_scripts_scanned_deps_not_doubled(self):
        report = self._scan({"package.json":
                             '{"scripts": {"gen": "openssl genpkey '
                             '-algorithm RSA"}, "dependencies": '
                             '{"elliptic": "1"}}'})
        algos = sorted(f["algorithm"] for f in report["findings"])
        self.assertEqual(algos, ["ECDSA/secp256k1", "RSA"])
        self.assertEqual(report["summary"]["scored_high"], 2)

    def test_malformed_manifest_falls_back_to_pattern_pass(self):
        report = self._scan({"package.json": '{not json "RSA"'})
        self.assertEqual(report["summary"]["unparsed_manifests"],
                         ["package.json"])
        self.assertEqual(report["summary"]["total"], 1)
        self.assertLess(report["readiness_score"], 100)
        self.assertIn("Unparsed manifests", to_markdown(report))

    def test_requirements_variants_are_manifests(self):
        report = self._scan({"requirements.txt": "rsa\n",
                             "requirements-dev.txt": "rsa\n"})
        self.assertEqual(report["summary"]["total"], 2)
        self.assertEqual(report["summary"]["scored_high"], 1)
        self.assertTrue(all(f["source"] == "manifest"
                            for f in report["findings"]))

    def test_dependency_name_normalization_one_unit(self):
        report = self._scan({
            "requirements.txt": "eth_keys\n",
            "Pipfile.lock": '{"default": {"eth-keys": '
                            '{"version": "==1"}}}'})
        self.assertEqual(report["summary"]["scored_high"], 1)

    def test_documentation_not_a_cbom_asset(self):
        from pqc_lab.cbom import to_cbom
        report = self._scan({"README.md": "RSA Ed25519\n" * 3})
        cbom = to_cbom(report)
        self.assertEqual(cbom["components"], [])
        props = {p["name"]: p["value"]
                 for p in cbom["metadata"]["properties"]}
        self.assertEqual(
            props["pqc-lab:documentation-findings-excluded"], "6")
        self.assertIn("Documentation mentions", to_markdown(report))

    def test_score_version_and_bankers_rounding_pinned(self):
        report = self._scan({"a.py": "x = 'RSA'\n" * 3})
        self.assertEqual(report["score_version"], 2)
        # penalty 36 -> 62.5 -> Python round() gives 62, pinned.
        self.assertEqual(report["readiness_score"], 62)
        self.assertEqual(report["summary"]["duplicates_removed"], 0)

    def test_manifest_suffix_variants_not_double_counted(self):
        for name in ("App.fsproj", "App.vbproj", "Lib.podspec.json"):
            report = self._scan(
                {name: '<PackageReference Include="NBitcoin" '
                       'Version="1"/>\n'})
            self.assertLessEqual(report["summary"]["total"], 1, name)
