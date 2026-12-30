"""Precision/recall evaluation of the scanner against a labeled corpus.

Corpus format (JSON): {"snippets": [{"id", "language", "filename",
"code", "expected": [algorithm labels]}]}. A snippet's predicted set
is the union of scanner pattern labels matched on any of its lines
(the scanner is line-based), but only when the scanner would open a
file with that name: prediction goes through scanner.is_scannable_path,
so a snippet in a file type the scanner skips counts as missed instead
of inflating recall (issue #10 item 3). Snippets without a filename
are counted in the report (snippets_without_filename) and predicted
pattern-only, for back-compat with ad-hoc corpora. Metrics are
per-label and micro-averaged overall.

Honest scope: the bundled corpus is self-authored by the maintainer, so
these numbers are a regression gate against known pattern gaps, not an
independent estimate of accuracy on arbitrary codebases. Mention-only
snippets (comments/docs/UI strings) are labeled negative on purpose: the
scanner cannot distinguish mention from use, and that false-positive cost
is measured here instead of hidden.
"""
from __future__ import annotations

import json
from pathlib import Path

from .manifests import is_manifest_path, manifest_pattern_scanned
from .scanner import PATTERNS, is_scannable_path

LABELS = [algo for algo, _sev, _rec, _pat in PATTERNS]


def predict(code: str, filename: str | None = None) -> set[str]:
    if filename is not None and not is_scannable_path(filename):
        return set()
    if (filename is not None and is_manifest_path(filename)
            and not manifest_pattern_scanned(filename)):
        # Declarative manifests belong to the manifest pass, not the
        # pattern pass (issue #10 item 4), so pattern prediction
        # mirrors scan(): a snippet in such a file counts as missed
        # here. The corpus measures pattern detection; manifest
        # dependency detection is measured by manifest fixtures.
        return set()
    found: set[str] = set()
    for line in code.splitlines():
        for algo, _sev, _rec, pat in PATTERNS:
            if pat.search(line):
                found.add(algo)
    return found


def _prf(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4)}


def evaluate(corpus: dict) -> dict:
    snippets = corpus["snippets"]
    per_label = {label: [0, 0, 0] for label in LABELS}  # tp, fp, fn
    errors = []
    for snip in snippets:
        expected = set(snip["expected"])
        unknown = expected - set(LABELS)
        if unknown:
            raise ValueError(f"{snip['id']}: unknown labels {sorted(unknown)}")
        predicted = predict(snip["code"], snip.get("filename") or None)
        for label in LABELS:
            if label in expected and label in predicted:
                per_label[label][0] += 1
            elif label in predicted:
                per_label[label][1] += 1
            elif label in expected:
                per_label[label][2] += 1
        if predicted != expected:
            errors.append({"id": snip["id"], "language": snip["language"],
                           "filename": snip.get("filename"),
                           "expected": sorted(expected),
                           "predicted": sorted(predicted)})
    overall = _prf(*(sum(v[i] for v in per_label.values()) for i in range(3)))
    return {
        "snippets": len(snippets),
        "snippets_without_filename": sum(
            1 for s in snippets if not s.get("filename")),
        "languages": sorted({s["language"] for s in snippets}),
        "overall": overall,
        "per_label": {label: _prf(*counts) for label, counts in per_label.items()},
        "errors": errors,
        "caveat": "Self-authored regression corpus; not an independent "
                  "field-accuracy estimate. Mention-only snippets are "
                  "labeled negative, so mention-vs-use false positives "
                  "are counted, not hidden.",
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    p = argparse.ArgumentParser(description="Evaluate scanner precision/recall on a labeled corpus.")
    p.add_argument("--corpus", default="research/corpus/scanner-corpus.json")
    p.add_argument("--json", dest="json_out", help="Write full report JSON to this path")
    p.add_argument("--min-precision", type=float, default=0.0)
    p.add_argument("--min-recall", type=float, default=0.0)
    args = p.parse_args(argv)
    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))
    report = evaluate(corpus)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"snippets": report["snippets"], "overall": report["overall"],
                      "errors": [e["id"] for e in report["errors"]]}, indent=2))
    ok = (report["overall"]["precision"] >= args.min_precision
          and report["overall"]["recall"] >= args.min_recall)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
