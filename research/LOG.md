# Research Log

Primary sources and dated findings. Newest first. Every entry: source,
finding, implication for this repo.

## 2026-12-25 — Iteration 3: CycloneDX CBOM export (backlog #5)
- Hypothesis: exporting scan findings as a CycloneDX 1.6 CBOM (one
  `cryptographic-asset` component per distinct algorithm, occurrences
  preserved) makes the inventory consumable by existing SBOM/CBOM
  tooling instead of only this repo's own JSON/Markdown.
- Metric: component set exactly equals distinct algorithm labels in the
  scan summary; total `evidence.occurrences` equals total findings;
  Shor-vulnerable families carry `nistQuantumSecurityLevel: 0`, legacy/
  generic labels carry no invented level; full test suite passes.
- Evaluation: 2026-12-25, same run.
- Result: PASS — `src/pqc_lab/cbom.py` + scanner `--cbom` flag; tests
  8/8 (`tests/test_cbom.py` added). Example scan
  (`examples/vulnerable-app`): 8 findings → 4 components (RSA pke,
  ECDSA/secp256k1 signature, Ed25519 signature, DH/ECDH key-agree),
  2 occurrences each, all level 0. Caveat: structure follows the
  CycloneDX 1.6 CBOM shape (ECMA-424) as documented; not yet validated
  against the official JSON schema in CI — that is a candidate next
  iteration, and no schema-validation claim is made until then.

## 2026-12-25 — Iteration 2: real liboqs benchmark numbers (backlog #1)
- Hypothesis: a minimal liboqs build (only ML-KEM-768, ML-DSA-65,
  SLH-DSA-SHA2-128s) installs on the maintainer VM fast enough to publish
  the lab's first real PQC numbers, where the full auto-build does not.
- Metric: benchmark JSON with `backend: liboqs-python`, correct key/
  ciphertext/signature sizes, decap/verify round-trips passing.
- Evaluation: 2026-12-25, same run.
- Result: PASS. Full auto-build on `import oqs` was still compiling after
  32 min on this VM and was killed; minimal build
  (`OQS_MINIMAL_BUILD="KEM_ml_kem_768;SIG_ml_dsa_65;SIG_slh_dsa_pure_sha2_128s"`,
  liboqs 0.18.0-dev @ 3868cd0, liboqs-python 0.17.0, `OQS_INSTALL_PATH=~/.local`)
  built+installed in ~1 min. First real numbers
  (`research/benchmarks/2026-12-25-maintainer-vm.json`, x86_64 Linux,
  Python 3.12.3): ML-KEM-768 pk 1184 B, ct 1088 B, keygen ~33 µs,
  encap ~32 µs, decap round-trip OK; ML-DSA-65 pk 1952 B, sig 3309 B,
  sign ~203 µs, verify ~58 µs; SLH-DSA-SHA2-128s pk 32 B, sig 7856 B,
  sign ~2.66 s (the "s" small-signature variant is slow to sign, as
  designed), verify ~885 µs. Timings are single-VM indicative, not
  cross-hardware claims; contributor runs wanted.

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
