import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqc_lab.manifests import scan_manifests  # noqa: E402
from pqc_lab.scanner import scan  # noqa: E402

# Labeled fixture: 8 known vulnerable deps across 4 formats + 1 PQC dep.
FIXTURE = {
    "requirements.txt": "requests==2.32.0\nrsa>=4.9\nPyNaCl==1.5.0\nliboqs-python>=0.10\n",
    "package.json": json.dumps({"dependencies": {"express": "^4.0.0", "elliptic": "^6.5.0", "tweetnacl": "^1.0.3"}}),
    "Cargo.toml": '[package]\nname = "x"\n\n[dependencies]\nserde = "1"\ned25519-dalek = "2"\nk256 = { version = "0.13" }\n',
    "go.mod": "module example.com/x\n\ngo 1.22\n\nrequire (\n\tgithub.com/ethereum/go-ethereum v1.13.0\n\tfilippo.io/edwards25519 v1.1.0\n)\n",
}
EXPECTED_VULN = 8  # rsa, PyNaCl, elliptic, tweetnacl, ed25519-dalek, k256, go-ethereum, edwards25519


class TestManifests(unittest.TestCase):
    def test_recall_across_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in FIXTURE.items():
                Path(tmp, name).write_text(content, encoding="utf-8")
            findings = scan_manifests(tmp)
            vuln = [f for f in findings if f["severity"] in ("high", "medium")]
            info = [f for f in findings if f["severity"] == "info"]
            self.assertEqual(len(vuln), EXPECTED_VULN, findings)
            self.assertEqual(len(info), 1)  # liboqs-python
            self.assertEqual({f["file"] for f in findings},
                             {"requirements.txt", "package.json", "Cargo.toml", "go.mod"})

    def test_clean_manifests_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "requirements.txt").write_text("requests\nflask>=3\n", encoding="utf-8")
            Path(tmp, "package.json").write_text('{"dependencies": {"express": "^4"}}', encoding="utf-8")
            Path(tmp, "Cargo.toml").write_text('[dependencies]\nserde = "1"\n', encoding="utf-8")
            Path(tmp, "go.mod").write_text("module x\n\ngo 1.22\n", encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])

    def test_scanner_integrates_manifests_info_no_deduction(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "requirements.txt").write_text("liboqs-python>=0.10\n", encoding="utf-8")
            report = scan(tmp)
            self.assertEqual(report["summary"]["manifest_findings"], 1)
            self.assertEqual(report["summary"]["info"], 1)
            self.assertEqual(report["readiness_score"], 100)


if __name__ == "__main__":
    unittest.main()
