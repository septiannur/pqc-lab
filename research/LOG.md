# Research Log

Primary sources and dated findings. Newest first. Every entry: source,
finding, implication for this repo.

## 2026-12-25 — Iteration 1: dependency-manifest scanning (backlog #3)
- Hypothesis: mapping known crypto libraries in dependency manifests
  catches vulnerable-crypto exposure that source-pattern scanning misses
  (e.g. `go.mod`, where stdlib-style imports carry no algorithm name).
- Metric: recall on a labeled fixture (8 known vulnerable deps across
  requirements.txt/package.json/Cargo.toml/go.mod) + false positives on
  clean manifests; PQC libraries reported as info without score deduction.
- Evaluation: 2026-12-25, same run.
- Result: PASS — recall 8/8, 0 false positives on clean fixture, 1 info
  finding (liboqs-python) with readiness score unchanged at 100;
  test suite 6/6 (`python3 -m unittest discover -s tests`).
  Implementation: `src/pqc_lab/manifests.py`, integrated into scanner
  summary as `manifest_findings`. Caveat: library presence ≠ algorithm
  actually used; stdlib crypto remains invisible to manifest scanning.

## 2026-12-25 — v0 baseline
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) are the
  standardized replacements this lab targets.
- Maintainer VM check: Python 3.12.3, `oqs`/`cryptography` not installed →
  v0 benchmark ships honest stdlib baseline + liboqs install path; no PQC
  numbers claimed until liboqs runs here or on contributor hardware.
- Implication: backlog item 1 (liboqs on VM) gates all performance claims.
