import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pqc_lab.corpus_eval import evaluate, predict  # noqa: E402


class TestCorpusEval(unittest.TestCase):
    def test_bundled_corpus_regression_gate(self):
        corpus = json.loads(
            (ROOT / "research/corpus/scanner-corpus.json").read_text(encoding="utf-8"))
        report = evaluate(corpus)
        self.assertGreaterEqual(report["snippets"], 50)
        self.assertGreaterEqual(len(report["languages"]), 5)
        # Iteration 7 measured precision 0.902 / recall 1.0; gate keeps a
        # margin so small pattern tweaks don't silently regress recall.
        self.assertGreaterEqual(report["overall"]["precision"], 0.85)
        self.assertGreaterEqual(report["overall"]["recall"], 0.95)
        # Issue #10 item 3: every bundled snippet names its file, so
        # the measured recall went through the scanner's file filter.
        self.assertEqual(report["snippets_without_filename"], 0)

    def test_evaluator_math_and_unknown_label(self):
        corpus = {"snippets": [
            {"id": "a", "language": "python", "code": "hashlib.md5(x)",
             "expected": ["SHA-1/MD5 (legacy)"]},
            {"id": "b", "language": "python", "code": "# RSA mentioned only",
             "expected": []},
            {"id": "c", "language": "python", "code": "hashlib.sha256(x)",
             "expected": ["RSA"]},
        ]}
        report = evaluate(corpus)
        self.assertEqual(report["overall"]["tp"], 1)
        self.assertEqual(report["overall"]["fp"], 1)
        self.assertEqual(report["overall"]["fn"], 1)
        with self.assertRaises(ValueError):
            evaluate({"snippets": [{"id": "x", "language": "python",
                                    "code": "", "expected": ["Nope"]}]})

    def test_predict_respects_scanner_file_filter(self):
        code = "$digest = hash('sha1', $data);"
        self.assertEqual(predict(code, "digest.php"),
                         {"SHA-1/MD5 (legacy)"})
        # A file type the scanner never opens predicts nothing, so
        # corpus recall cannot bypass the filter (issue #10 item 3).
        self.assertEqual(predict(code, "digest.bin"), set())
        self.assertEqual(predict("SIGNING_ALGO=ED25519", ".env"),
                         {"Ed25519"})
        self.assertEqual(predict("SIGNING_ALGO=ED25519", "notes"),
                         set())

    def test_glued_identifiers_and_hybrid_exclusion(self):
        self.assertIn("Ed25519", predict("key = Ed25519PrivateKey.generate()"))
        self.assertIn("RSA", predict("let k = RsaPrivateKey::new(&mut rng, 2048)?;"))
        self.assertEqual(predict("groups = X25519MLKEM768"), set())
        self.assertEqual(predict("rsa_count = 0"), set())


if __name__ == "__main__":
    unittest.main()
