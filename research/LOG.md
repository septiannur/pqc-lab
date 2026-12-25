# Research Log

Primary sources and dated findings. Newest first. Every entry: source,
finding, implication for this repo.

## 2026-12-25 — v0 baseline
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) are the
  standardized replacements this lab targets.
- Maintainer VM check: Python 3.12.3, `oqs`/`cryptography` not installed →
  v0 benchmark ships honest stdlib baseline + liboqs install path; no PQC
  numbers claimed until liboqs runs here or on contributor hardware.
- Implication: backlog item 1 (liboqs on VM) gates all performance claims.
