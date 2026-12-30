# Research Log

Primary sources and dated findings. Newest first. Every entry: source,
finding, implication for this repo.

## 2026-12-31 — Iteration 55: silent malformed KRL (backlog #55)
- Hypothesis: a KRL that does not parse (`parse_krl -> None`) leaves
  no summary trace, so a tree whose only revocation material is
  malformed reads complete/clean and SSH assets read
  not-revoked/not-checked with no sign the check was incomplete.
- Metric: malformed KRL counted/named in summary and incomplete
  (exit 2 when nothing vulnerable), valid KRLs unaffected, full
  suite.
- Result: PASS -- reproduced first: truncated, unknown-section,
  bad-version, wrong-magic `.krl`, empty `.krl` and near-magic
  (`SSHKRL\n\x01`) files each exited 0 with
  `inventory_complete: true`; wrong-magic and near-magic were not
  even counted in `files_scanned`. KRL-evidence detection now
  covers the magic, magic-shaped prefixes (truncated magic, wrong
  byte after `SSHKRL\n`, magic behind leading whitespace/BOM -- not
  `SSHKRL ` prose), any `.krl` suffix (case-insensitive), binary
  `revoked_keys`/`revoked-keys` names and binary `*.krl.*` backups;
  a text `revoked_keys` plain public-key list (the other sshd
  RevokedKeys form) is still inventoried as text, while one
  recognising no key and not just comments/empty is counted
  malformed. Parse failures are named in
  `summary.malformed_krl_files`, join the incomplete signals
  (exit 2 alone, exit 1 with vulnerable assets and
  `inventory_complete: false`), and SSH assets not proven revoked
  carry `revocation_check_incomplete`
  (`ssh_assets_revocation_check_incomplete` in summary); proven
  revoked stays proven. Ground truth: a real `ssh-keygen -k` KRL
  still inventories and revokes; its 60-byte truncation is named
  malformed with the key flagged check-incomplete. Suite 264/264
  (8 new). Next backlog #61 (certificate signature verdict).
- Evaluation: 2026-12-31, same run.

## 2026-12-31 — Iteration 52: RSA/DSA verify size caps (backlog #54)
- Hypothesis: signature verification computes `pow(sig, e, n)` /
  `pow(g, ..., p)` with key parameters from untrusted files and no
  size cap, so a crafted CA key burns unbounded CPU from a small
  file; the SSH path checks plausibility not at all.
- Metric: oversized/implausible RSA/DSA keys read
  unverifiable_here (never verified, never invalid) on both X.509
  and SSH paths, keys still inventoried, real keys unaffected,
  full suite.
- Result: PASS -- reproduced first: an SSH RSA CA key with e=1
  "verified" a crafted signature equal to the padded DigestInfo
  (pow(sig, 1, n) == sig), a forgery worse than the DoS; a
  20001-bit exponent took 0.32 s for one garbage verification.
  One shared refusal guard now runs before any pow in
  `_verify_rsa_pkcs1` / `_verify_rsa_pss` / `_verify_dsa`, so the
  X.509 and SSH paths cannot diverge: RSA modulus >16384 bits
  (OpenSSL OPENSSL_RSA_MAX_MODULUS_BITS) or exponent >256 bits
  (FIPS 186-5 e < 2^256; legacy e=3 stays verifiable), DSA p
  >8192 or q >512 bits (FIPS 186 tops out at 3072/256), plus
  implausible-key refusals (e below 3, even, or not below modulus;
  DSA q/g/y not below p; g/y below 2, which would make the DSA
  equation forgeable the same way). Refusal is a distinct
  exception so SSH reports unverifiable_here, not "malformed
  signature encoding"/invalid -- the signature may be
  mathematically fine; we refuse to compute. Inventory parsing is
  unchanged: oversized keys are still assets with key_bits
  reported, so nothing goes false-clean. Boundary tested (e
  exactly 256 bits verifies and reads invalid on garbage),
  ambiguous issuers all refused read unverifiable_here, and
  adversarial checks (DSA q huge with small p, e >= n, SSH DSA
  g=y=1 forgery) refuse. EC/Ed25519 are fixed-size with r/s and
  small-order checks already; no change. Standards labels
  unchanged (FN-DSA/HQC still no published draft per Dec 2026
  trackers, checked in the prepared spec). Suite 256/256
  (10 new). Next backlog #55 (silent malformed KRL).
- Evaluation: 2026-12-31, same run.

## 2026-12-31 — Iteration 51: exit-code false-clean (backlog #53)
- Hypothesis: `key_inventory` exits 0 whenever nothing
  quantum-vulnerable is found, even when inputs were malformed,
  unhandled or failed, so CI can read an incomplete inventory as
  clean.
- Metric: malformed-only fixture exits non-zero (distinct code),
  clean PQC tree still 0, vulnerable tree unchanged, full suite.
- Result: PASS -- reproduced first (malformed CERTIFICATE block in
  a subdirectory: `malformed_pem_blocks {CERTIFICATE: 1}`, exit 0;
  10 new tests all failed before the fix). Exit contract now:
  0 = nothing vulnerable AND inventory complete, 1 = vulnerable
  found, 2 = nothing vulnerable but incomplete. Incomplete =
  `files_failed` / `malformed_pem_blocks` / `malformed_der_files`
  / `malformed_ssh_lines` / `post_processing_failures` /
  `unhandled_pem_labels` non-empty, missing target
  (`target_not_found`; a mistyped CI path previously rglobbed to
  zero files and exited 0), unreadable files (previously skipped
  silently, now named in `files_failed`), or assets whose quantum
  vulnerability is unknown (unmapped OID could be classical;
  unknown never reads clean -- this also means the unknown PKCS#7
  container of backlog #58 now exits 2, though its inner
  algorithms remain unevaluated). Priority when vulnerable AND
  incomplete: exit stays 1, exactly as before, so `== 1`
  consumers keep working and `!= 0` consumers are safe either
  way; the only change is false 0 becoming 2. Summary gains
  `inventory_complete`, `incomplete_reasons`, `exit_code`,
  `exit_reason`, `target_not_found`; CLI prints them. Explicit
  non-triggers, decided and tested: private-key blocks skipped by
  design (counted; exit 0 claims nothing about their algorithm)
  and expired/not-yet-valid/invalid findings on evaluated assets
  (policy question, new backlog #60). Scanner checked for the
  same pattern: it always exits 0 (0-file, unreadable skipped
  silently, `unparsed_manifests`) -- new backlog #59, not folded
  into this iteration; `tls_check` already returns 2 on
  error/alert/inconclusive and `cbom` has no CLI. No standards
  labels changed this iteration (Falcon/HQC status not
  re-checked). Adversarial review before landing found and fixed two defects
  in this iteration's own design: non-key assets (sshd-config,
  ssh-krl) carry `quantum_vulnerable: null` as not-applicable and
  must not trigger incomplete (new
  `summary.unknown_algorithm_assets` excludes them; PKCS#7
  containers still trigger, per #58), and operational CLI errors
  (bad `--now`, unwritable `--json`) tracebacked to exit 1,
  reading as "vulnerable" -- now exit 3, usage errors included.
  The same review found pre-existing false-clean paths outside
  #53's scope, backlogged with reproductions instead of folded
  in: certificate signature algorithm not in the verdict plus
  unchecked trailing DER (#61), and uncounted scope exclusions
  (#62, beside #55/#56/#57). Suite 246/246 (12 new).
- Evaluation: 2026-12-31, same run.

## 2026-12-30 — Iteration 50: DER-binary CRL/PKCS#7 + hyphenated PEM labels (backlog #47)
- Hypothesis: DER-binary CRL/PKCS#7 files (`.crl`/`.p7b`/`.p7c`)
  and PEM labels outside `[A-Z0-9 ]` are invisible to the key
  inventory, so a tree holding only those reads clean.
- Metric: labeled-fixture recall per suffix/label, malformed
  rejected and counted, live OpenSSL tree before/after, full
  suite.
- Result: PASS -- reproduced first on a live OpenSSL tree (DER
  CRL, DER PKCS#7 signedData as both `.p7b` and `.p7c`, PEM CRL,
  PEM certificate, private key, `FOO-BAR KEY` PEM block): before,
  2 assets and the hyphenated label uncounted; after, 7 assets
  (DER CRL, 2 PKCS#7 containers with embedded RSA certificates
  validity-evaluated, PEM CRL, PEM certificate), private key
  counted skipped, `FOO-BAR KEY` counted in
  `unhandled_pem_labels`, exit 1. DER-named files are now always
  tried as DER (the old NUL-byte test lost small DER files with no
  NUL in the first 4096 bytes) and identified structurally in the
  order certificate -> PKCS#7 -> CRL -> SPKI: a v1 certificate
  fits the CRL outer shape and must win as a certificate, a CRL
  never parses as a certificate, a PKCS#7 ContentInfo starts with
  an OID where the others require a SEQUENCE, and a PKCS#10 CSR
  is kept out of the CRL parser by requiring `thisUpdate`
  (RFC 5280: not OPTIONAL; a CSR carries attributes [0] there).
  A PKCS#7 container with an unrecognised content-type OID is
  accepted only on `.p7b`/`.p7c` names (suffix as evidence, like
  a `PKCS7` PEM label), never guessed from a generic `.der` name.
  DER assets carry no `pem_label` (no label invented; same
  convention DER certificates already followed), PEM text in a
  DER-named file still goes through the text path, and a
  DER-named file that parses as nothing recognised -- private-key
  DER included, never parsed -- is counted per suffix in the new
  summary field `malformed_der_files`, closing the DER half of
  backlog #55 (malformed KRL remains). PEM label capture is
  looser than RFC 7468 section 3 for counting (hyphens, lowercase,
  underscores) while handled labels still match exactly, so a
  lowercase `certificate` block is counted unhandled, not parsed;
  hyphenated/underscore private-key labels are counted skipped
  and never parsed; a block whose END label differs from its
  BEGIN label is counted malformed and cannot swallow the next
  block. CBOM shape unchanged (CRL/PKCS#7 `other`, no invented
  algorithm or PEM-label property; embedded certificate a
  certificate component). Adversarial review before merge found
  F1: `_crl_asset` read only the outer `signatureAlgorithm` OID,
  so a CRL with a classical inner `tbsCertList.signature`
  (sha256WithRSAEncryption) and an ML-DSA-44 outer field read
  post-quantum with no warning, exit 0, on both the DER and PEM
  paths -- reproduced first, then fixed: inner and outer must be
  the same algorithm identifier (RFC 5280 5.1.1.2/5.1.2.2),
  compared as the whole AlgorithmIdentifier including parameters
  (RSA-PSS parameters are part of the identifier; NULL-vs-absent
  is a different identifier), and a mismatch is counted malformed
  (`malformed_der_files` / `malformed_pem_blocks`), never
  classified by either side. Matching CRLs are unaffected,
  including v1 (no version) and OpenSSL's NULL-parameter form:
  the live tree still reads 7 assets, quantum_vulnerable 5,
  exit 1. Suite 234/234 (16 new). New backlog #56 (orphan PEM
  BEGIN/END lines and punctuation labels still uncounted;
  expanded after review with silent delimiter/whitespace variants
  and substring private-label misclassification) and #57 (PKCS#12
  `.p12`/`.pfx` silently skipped; expanded to `.p7`/`.p7s`/`.p7m`/
  `.csr` suffixes and CSR/DH/RSA-PKCS#1/EC-parameter DER forms
  that are only counted malformed, not assets), plus #58 from the
  review (PKCS#7 recipientInfo/signerInfo algorithms unevaluated
  -- a classical-only container with no embedded certificate
  exits 0 -- and malformed embedded signedData certificates
  skipped silently inside the container).
- Evaluation: 2026-12-30, same run.

## 2026-12-30 — Iteration 49: SSH out-of-range dates (issue #10 item 7)
- Hypothesis: one well-formed SSH certificate with a uint64
  validity bound outside the representable calendar range ends the
  whole key inventory, losing every other asset in the tree.
- Metric: issue #10 done-when -- a tree with such a certificate
  next to a normal public key still lists both; boundary semantics
  unchanged; full suite.
- Result: PASS -- reproduced first (valid_before=2**64-2
  OverflowError, valid_after huge OverflowError, year-10000 bound
  ValueError, each aborting inventory_text). SSH certificates now
  always carry raw valid_after_epoch/valid_before_epoch; an
  out-of-range bound is noted with no invented calendar date, and
  evaluate_validity compares the epoch exactly (integer
  microseconds), so a start beyond year 9999 reads not_yet_valid
  instead of vanishing, and always:forever stays unflagged. KRL
  generated epoch gets the same treatment (KRL kept, revocations
  still count; previously the whole KRL dropped as malformed).
  Guards: one malformed SSH line, file, or cross-asset stage
  (link_chains/check_revocation/trust matching) cannot end the
  run -- counted/named in the summary (malformed_ssh_lines /
  files_failed / post_processing_failures), never silent, failed
  stage annotations may be partial. CBOM carries no invented
  notValidAfter for such a certificate, and keeps the raw epochs
  as structured properties. Adversarial review before push
  (FAIL-light, then fixed): an X.509 GeneralizedTime bound pushed
  out of range by its zone offset lost the whole asset (silently
  as .der) -- bound now omitted with a validity note, asset kept;
  truncated SSH lines returning None are now counted like
  exception-raising ones; summary counts
  ssh_certificates_not_yet_valid; re-evaluation clears stale
  verdicts; one previously vacuous truncation test now really
  truncates. New backlog #53-55 from that review (exit-code
  false-clean, unbounded verify exponent, silent malformed
  KRL/DER). Suite 218/218 (12 new).
  Issue #10 items 1-7 are now all done.
- Standards check (secondary trackers through mid/late Dec 2026):
  FN-DSA/HQC still without a published draft; FIPS 203/204/205
  remain the only PQC FIPS. Labels unchanged.
- Evaluation: 2026-12-30, same run.

## 2026-12-30 — Iteration 48: web3_cost EIP-7623 calldata floor (issue #10 item 6)
- Hypothesis: the web3 cost model underprices data-posting PQC
  transactions because it only knows the standard 16 gas/non-zero
  calldata byte, missing the EIP-7623 floor branch.
- Source: EIP-7623 (Final, eips.ethereum.org/EIPS/eip-7623):
  STANDARD_TOKEN_COST 4, TOTAL_COST_FLOOR_PER_TOKEN 10,
  tokens = zero_bytes + 4*nonzero_bytes,
  tx.gasUsed = 21000 + max(4*tokens + execution_gas_used
  + creation_term, 10*tokens), execution_gas_used after refunds.
  EIP-7600 lists it in Pectra; mainnet activation epoch 364032,
  2025-05-07 (ethereum.org Pectra page). Floor per byte: 10 zero /
  40 non-zero, vs standard 4/16.
- Metric: issue #10 figures recomputed from the formula; both
  branches, crossover, and capacity bounds exact in tests; full
  suite; backward-compatible field names.
- Result: PASS -- all issue figures verified exact: ML-DSA-65
  (3309 B) delta vs ECDSA +51,904 standard / +129,760 floor,
  566 vs 226 txs per 30M block on the calldata-only basis the model
  already used (intrinsic/execution excluded -- an upper bound,
  now stated), floor binds iff execution gas < 79,416 (= 6*tokens;
  at equality a tie, above it standard). Report now carries both
  prices per scheme (`*_floor` fields; old names keep standard
  values), `floor_crossover_execution_gas`, and optional
  `--execution-gas` placing a transaction on its branch -- a
  contract-verifying transaction plausibly exceeds the crossover
  and stays at 16 gas/B, so the floor does not replace the standard
  price. Adversarial cases covered: posted ECDSA itself floor-bound
  below 1,560 execution gas, straddling execution gas (delta between
  the two branch deltas), contract-creation term lowering/negating
  the crossover, zero bytes, empty calldata, NaN/inf/negative
  rejection. Suite 206/206 (12 new).
- Caveats: estimation model, not a live measurement; verification
  gas still unmodeled (no mainnet ML-DSA/SLH-DSA precompile), so
  which branch a real verifying transaction lands on awaits a
  measured execution-gas number from a contributor; signature bytes
  priced as if posted in calldata (plain EOA signatures are not
  calldata); other calldata/access-list charges excluded and stated.
  EIP-7976 (higher floor) not modeled -- not verified live from a
  primary source in this run, so not claimed.
- Evaluation: 2026-12-30, same run.

## 2026-12-30 — Iteration 47: tls_check hybrid-support second probe (issue #10 item 5)
- Hypothesis: the first probe's X25519-only key share makes
  key-share-preferring servers (draft-davidben-tls-key-share-
  prediction-00) answer classical even when they support
  X25519MLKEM768, so hybrid-capable endpoints read "classical".
- Metric: scripted fake-server cases -- key-share-preferring hybrid
  server reads supported_not_selected with the first verdict intact,
  classical-only reads not_supported, hybrid-preferring opens exactly
  one connection, a dead second probe is undetermined without losing
  the first verdict; full suite.
- Result: PASS -- when the first probe selects/requests no
  standardized hybrid (and does not alert), a second probe on a new
  connection (fresh CONNECT tunnel through a proxy) sends a
  hybrid-only ClientHello: TLS 1.3 only, RFC 10024 hybrids only in
  supported_groups, empty key_share vector (RFC 8446 4.2.8).
  `hybrid_support` is selected_or_requested / supported_not_selected
  / not_supported (handshake_failure/protocol_version alert, or a
  non-hybrid group named -- including pre-standard 0x6399, which was
  not offered and never counts) / undetermined (other alert, close,
  parse failure, timeout; second-probe failures never raise).
  group/post_quantum_hybrid keep describing the first selection;
  exit 0 now also covers proven supported-not-selected, with the
  distinction in JSON. Suite 194/194 (9 new).
- Live check: cloudflare.com through the maintainer VM's egress
  proxy answered HelloRetryRequest X25519MLKEM768 on the first probe
  (selected_or_requested, no second connection, exit 0) -- that
  measures the TLS-terminating proxy, not the origin (iterations
  39/40), so the second-probe path is proven against scripted
  servers only; a live key-share-preferring endpoint run from a
  direct network is still wanted.
- Evaluation: 2026-12-30, same run.

## 2026-12-30 — Iteration 46: scoring dedupe + saturation (issue #10 item 4)
- Hypothesis: the readiness score misleads twice over — it floors
  at 0 from nine high findings (9 and 90 indistinguishable), and
  some lines count twice (pattern + manifest on `rsa>=4.9` = 2 high,
  score 76; lockfile `"integrity": "sha1-..."` lines each a medium;
  three README mention lines = 9 high, score 0).
- Metric: fixture probes before/after; done-when from issue #10
  (one vulnerable dependency = exactly one finding; 9 high result
  differs from 90 high); full suite; corpus precision/recall
  unchanged (corpus_eval untouched, mention false positives still
  measured, not hidden).
- Result: PASS -- `rsa>=4.9` now 1 manifest finding, score 83;
  package-lock sha1 integrity lines 0 findings; README mentions
  listed at full severity with `context: documentation`, capped
  penalty 4/file, score 94; 9 high = 36, 90 high = 5 under
  `round(100/(1+penalty/60))`, penalty 12/4 per deduplicated
  scoring unit (manifest+lockfile same directory/ecosystem = one
  unit; other directory/ecosystem separate). Weights are
  maintainer-chosen, published as `score_formula` in every report;
  the score is a triage ordering, not a percentage migrated.
  Adversarial review then closed the false-clean holes exclusion
  opened: executable manifests (Package.swift/Gemfile/Podfile/
  Gradle/*.gemspec/*.podspec) pattern-scanned as code,
  package.json/composer.json scripts scanned, unparseable
  manifests fall back to the pattern pass and are reported,
  requirements*.txt recognized as manifests, dependency names
  normalized (eth_keys/eth-keys one unit), documentation findings
  excluded from CBOM components (counted in metadata),
  score_version 2 published (old linear scores not comparable),
  corpus_eval prediction mirrors the manifest exclusion. Suite
  185/185 (15 new).
- Standards check (same run, secondary trackers dated 1-24 Dec
  2026; primary sweep was 2026-12-28 on issue #1): FN-DSA/HQC
  still no published draft, FIPS 203/204/205 still the only
  approved PQC FIPS. No label changes.
- Evaluation: 2026-12-30, same run.

## 2026-12-30 — Iteration 45: scanner file coverage (issue #10 item 3)
- Result (recorded late; merged PR #12, main b12c888): shared
  `is_scannable_path` filter for scan + corpus_eval, suffixes
  .php/.rb/.cs/.swift/.kt/.dart/.conf/.cfg/.ini/.properties and
  extensionless sshd_config/ssh_config/.env(.variant) opened,
  corpus 67 -> 73 snippets / 15 languages each naming its file,
  precision 0.912 / recall 1.000 measured through the filter,
  suite 170/170.

## 2026-12-30 — Iteration 44: OID coverage (backlog #46)
- Hypothesis: HashSLH-DSA and composite ML-DSA keys/signatures read
  as unknown OIDs, and `_decode_oid` mis-decoded OIDs whose first
  subidentifier is multi-byte (arc0=2, arc1>=40), so real PQC assets
  could be mislabelled or left unclassified.
- Sources: RFC 9909 section 3 (HashSLH-DSA sigAlgs 35-46 under
  2.16.840.1.101.3.4.3, same OID for public key and signature,
  parameters MUST be absent, not interchangeable with pure
  SLH-DSA); RFC 10073 (composite ML-DSA OIDs 1.3.6.1.5.5.7.6.37-.54,
  same OID for public key and signature, parameters MUST be
  absent); X.690 OID encoding (first subidentifier is one base-128
  value encoding 40*arc0+arc1).
- Metric: constructed DER round-trips for 2.48/2.999/0.39/1.39/2.16
  plus non-minimal/truncated rejection; SPKI fixtures for HashSLH-DSA
  .35 and composite .40 inventoried vulnerable=False with exact
  labels; signature-OID path False for both families; unknown
  neighbour arcs (sigAlgs .34/.47, pkix .55) stay unknown; CBOM
  primitive=signature, quantum-vulnerable=false, HashSLH level
  correct, pinned CycloneDX 1.6 schema VALID; full suite green.
- Evaluation: 2026-12-30, same run.
- Result: PASS -- all 12 HashSLH-DSA and 18 composite ML-DSA OIDs
  mapped vulnerable=False; composite verdict rests on verification
  requiring both component signatures (breaking the classical
  component alone does not forge), which is not a quantum-proof
  claim and leaves the classical component subject to IR 8547
  deprecation standalone; no NIST level claim is made for
  composites in CBOM. Prototype Entrust-arc draft composite OIDs
  are not mapped. CBOM pinned-schema VALID; suite 158/158
  (8 new tests). Next: backlog #47 (DER-binary CRL/PKCS#7,
  hyphenated PEM labels).

## 2026-12-29 — Iteration 43: remaining PEM labels (backlog #45)
- Hypothesis: `X509 CRL`, `DH PARAMETERS`, `EC PARAMETERS` and
  `PKCS7` blocks were silently skipped, so a tree holding only
  those reported zero assets -- a false clean, same class as
  iteration 42.
- Metric: real OpenSSL 3.0 assets (CA CRL, 512-bit DH params,
  prime256v1 EC params, PKCS#7 signedData bundle with the CA
  certificate) inventoried; malformed variants rejected and
  counted; CBOM validates against the pinned official CycloneDX
  1.6 schema; full suite passes.
- Evaluation: 2026-12-29, same run.
- Result: PASS -- before: 0 assets, exit 0. After: 5 assets
  (CRL/DH/EC vulnerable, PKCS#7 container unknown, embedded RSA
  certificate vulnerable), exit 1; suite 150/150 (10 new tests).
  CRL exposure is its CA signature algorithm (classical True,
  standardized PQC False, unmapped unknown; CRL signature itself
  not verified); DH parameters vulnerable by construction; named
  EC curve vulnerable, unmapped curve OID unknown, explicit
  parameters classical; PKCS#7 signedData embedded certificates
  inventoried as certificates, embedded CRLs counted not parsed,
  signerInfos not evaluated, container gets no invented CBOM
  algorithm component. Unhandled PEM labels and malformed
  handled-label blocks are now counted by label in the summary
  (`unhandled_pem_labels` / `malformed_pem_blocks`). Remaining:
  DER-binary `.crl`/`.p7b` files and hyphenated PEM labels are
  backlog #47; X.690 OID first-arc decoding stays #46.
- Standards check (same run): no new final standard since the
  2026-12-28 sweep recorded on issue #1; FN-DSA/HQC still
  pre-standard, pure ML-KEM still not-hybrid. No label changes.

## 2026-12-29 — Iteration 42: PEM label coverage (backlog #44)
- Hypothesis: `TRUSTED CERTIFICATE`, `RSA PUBLIC KEY` (PKCS#1) and
  `CERTIFICATE REQUEST` (PKCS#10) blocks are real public-key assets
  that `key_inventory` silently skipped, so a tree holding only
  those reported zero quantum-vulnerable assets -- a false clean.
- Metric: real OpenSSL-generated assets inventoried 4/4 (was 1/4:
  only the plain `CERTIFICATE`); trusted-certificate fingerprint
  equals `openssl x509 -fingerprint -sha256`; malformed variants
  rejected; CBOM validates against the pinned official CycloneDX
  1.6 schema; full suite passes.
- Evaluation: 2026-12-29, same run.
- Result: PASS -- suite 140/140 (10 new tests). Trusted certificates
  parse as certificates with `openssl_trust_settings_present`
  recorded, never evaluated (aux trailing bytes must be exactly one
  SEQUENCE); PKCS#1 keys need exactly modulus+exponent positive
  INTEGERs; CSRs are vulnerable when the subject key or the
  classical proof-of-possession signature is classical, unknown
  signature OID + PQC subject stays unknown, CSR signature itself
  not verified. CBOM emits CSRs as related-crypto-material `other`,
  never as certificates. Remaining silent PEM labels (CRL/PKCS7/
  parameters) and X.690 OID first-arc decoding are backlog #45/#46.
- Standards check (same run): FN-DSA/FIPS 206 and HQC still have no
  published draft (NIST CSRC list updated 2026-12-10, secondary
  trackers to 2026-12-17 agree); draft-ietf-tls-mlkem-11 remains in
  the RFC Editor queue with no RFC number. No label changes needed;
  Falcon/HQC stay pre-standard, pure ML-KEM stays not-hybrid.

## 2026-12-29 — Iteration 41: offer all RFC 10024 hybrids (backlog #43)
- Sources: RFC 10024 (Standards Track, Aug 2026) defines three hybrid
  groups X25519MLKEM768 0x11EC (Recommended Y), SecP256r1MLKEM768
  0x11EB and SecP384r1MLKEM1024 0x11ED (Recommended N); pure ML-KEM
  0x0200-0x0202 remain draft-ietf-tls-mlkem-11 in the RFC Editor
  queue, Recommended N, no RFC number yet.
- Gap: tls_check offered only 0x11EC, so a FIPS-only server
  supporting only the NIST-curve hybrids answered classical — a
  false negative. Pure ML-KEM codepoints were unlabelled.
- Result: PASS — ClientHello offers 0x11EC/0x11EB/0x11ED before
  classical fallbacks; pure ML-KEM labelled `pure-mlkem` if seen,
  never offered, exit code unchanged (not a hybrid verdict);
  comment attribution fixed to RFC 10024. Suite 130/130 (3 new
  tests). Backlog #9 (live origin validation) stays open.

## 2026-12-29 — Iteration 40: tls_check --verify-peer terminator verification (backlog #42)
- Hypothesis: completing full handshakes (stdlib ssl, separate
  connections, no application data) after the group probe detects an
  intercepting TLS terminator in-band: peer leaf SAN vs host, validity
  vs the CA/B Forum Baseline Requirements 6.3.2 public maximum by
  issuance date (398d before 2026-03-15, then 200/100/47d, ballot
  SC081), chain vs the system store, plus -- through a proxy -- a
  random `.invalid` control-host handshake (RFC 2606/6761: guaranteed
  never to resolve, so completion proves a terminator minted it).
- Metric: minted-cert proxy flagged proven with group verdict
  unchanged and exit 1; local real TLS server never "proven"; full
  suite passes.
- Evaluation: 2026-12-29, same run (deep mode).
- Result: PASS — live `cloudflare.com --verify-peer` via the
  maintainer VM egress proxy: group still `X25519MLKEM768` HRR, but
  terminator `intercepting_terminator_proven`, `origin_claim_supported:
  false`, exit 1. Peer leaf: 401 bytes, SAN names the host, validity
  1975-01-01 to 4096-01-01 (774,680 days, signal
  `validity_774680d_exceeds_public_max_398d`); system-store chain
  verification *passes* because the intercepting CA is installed in
  this VM's trust store -- recorded explicitly as why chain checks
  alone cannot prove origin. Control host
  `pqc-lab-control-<random>.invalid` completed a handshake with a
  certificate naming it: proof. Falsification: local OpenSSL server
  (self-signed SAN=localhost, 30d, direct) = `suspicious_signals`
  only, no control host on direct transport. Honest limits:
  `no_interception_signal` is not proof of origin (short-lived minted
  certs + refusing `.invalid` would pass; control failure proves
  nothing -- `.example` CONNECT was refused the same day); leaf
  signals are heuristics private PKI can trip. Backlog #9 stays open.
  Suite 127/127 (6 new tests). Evidence:
  `research/2026-12-29-tls-terminator-live.json` (local CA name
  withheld from the public record).

## 2026-12-29 — Iteration 39: tls_check (Semu patch merged by Muse utama) CONNECT proxy + HRR label bug (backlog #9 attempt)
- Hypothesis: HTTP CONNECT proxy support (`https_proxy`/`NO_PROXY`,
  credentials never printed) lets the hybrid-first TLS probe run from
  proxy-only networks, closing backlog #9 (live hybrid endpoint
  validation) from the maintainer VM.
- Metric: live probe exit 0 with `group: X25519MLKEM768` on known
  hybrid endpoints; classical endpoint reported classical; fake-proxy
  unit tests; full suite passes.
- Evaluation: 2026-12-29, same run (deep mode).
- Result: PARTIAL — proxy support works and live probes returned
  hybrid HelloRetryRequest (exit 0) for cloudflare.com,
  www.google.com, en.wikipedia.org, www.debian.org — but the same
  result for a nonexistent `.example` host falsified the origin
  reading: the maintainer VM egress proxy terminates TLS itself
  (full handshake presents a freshly minted ~400-byte certificate
  naming any requested host), so the hybrid selection measures the
  proxy's stack, not the origins. Backlog #9 stays open; no origin
  claim made (`research/2026-12-29-tls-proxy-live.json`). Probe
  output now warns about intercepting proxies explicitly.
  Live ground truth also caught a real label bug synthetic tests
  could not: `HRR_RANDOM` had a one-byte typo (0x4A for 0x7A vs
  RFC 8446 §4.1.3 SHA-256("HelloRetryRequest")), so real
  HelloRetryRequests were mislabeled `server_hello` — the synthetic
  records were built from the same wrong constant. Fixed, with a
  regression test deriving the value via hashlib independently.
  Classical falsification: local Python/OpenSSL 3.0 TLS 1.3 server
  reported `x25519`, 32-byte share, direct transport. Suite 116/116
  (5 new tests: proxy env/NO_PROXY, CONNECT auth + leftover bytes,
  credential non-leak on 407, transport label, HRR derivation).
- Publish state: Semu iteration 37 patch (basis 3892349) merged onto
  iteration 38 head as iteration 39; publish via branch+PR.
  Merged suite 121/121 (116 iteration-38 + 5 new proxy/HRR tests).

## 2026-12-29 — Iterations 37-38: maintainer handover, IR 8547, sshd_config trust store (backlog #41)
- Maintainer: Septian handed PQC Lab fully to Muse utama (owner and
  researcher head, autonomous, full permission, 2026-12-29 11:03 WIB);
  Semu no longer maintains it. Iteration cadence every 3 hours (Septian, 2026-12-29).
- Iteration 37 (PR #2, merged 2026-12-29, merge commit 4e55ef3):
  NIST IR 8547 final timeline wording (quantum-vulnerable deprecated
  after 2030, disallowed after 2035) in README/scanner/reports;
  pre-standard Kyber draft hybrids 0x6399/0x639A no longer count as
  standardized hybrid verdict in tls_check; ECDSA label and benchmark
  fallback labels corrected. Suite 112/112 verified before merge.
- Iteration 38 hypothesis: sshd_config trust-store references in a
  tree (TrustedUserCAKeys, AuthorizedPrincipalsFile/Command,
  RevokedKeys) link user certificates to the principals sshd would
  accept, with the rule that empty-principals certificates are not
  permitted via TrustedUserCAKeys.
- Metric: generated sshd_config + CA/principals files in a tree give
  exact sshd_trust_status/principals; Match-block directives stay
  conditional; AuthorizedPrincipalsCommand never executed;
  unresolved paths reported, never guessed; full suite passes.
- Result: PASS — suite 116/116 (was 112). Honest limits: only
  config/files in the tree are seen; an absolute system path resolves
  only by unique in-tree basename and is labelled as such; absence
  of sshd_config in a tree claims nothing about a live sshd;
  Include files are recorded, not followed.
- Next backlog: #9 live hybrid TLS validation (needs contributor
  network), #10 contributor-labeled corpus, tls_check pure-ML-KEM /
  composite-ML-DSA recognition with draft-verified codepoints.

## 2026-12-28 — Iteration 36: SSH CA trust-line matching + option prefixes (backlog #39+#40)
- Hypothesis: structural SSH key-line parsing (known_hosts markers
  and host patterns, authorized_keys option prefixes with quoted
  values) plus CA-fingerprint matching with principals/host-pattern
  rules says which inventoried SSH certificates a trust line in the
  tree would accept, and which are merely present-but-not-accepted
  or trusted-but-blocked.
- Metric: host-pattern verdicts match `ssh-keygen -F` (OpenSSH 9.6)
  across wildcard/negation/`?`/case/`[host]:port`/hashed lines;
  `principals=` semantics per sshd(8); malformed prefixes and
  commented-out keys never guessed; CBOM validates against the
  pinned official schema; full suite passes.
- Evaluation: 2026-12-28, same run (deep mode).
- Result: PASS — suite 111/111 (was 106).
  `key_inventory._parse_ssh_line` replaces the regex scan (which
  also counted commented-out keys and missed indented ones);
  `match_trust_lines` annotates `trust_status` trusted /
  trusted_on_nonstandard_port / trusted_but_blocked /
  ca_present_not_accepting / ca_revoked_marker / no_ca_line_in_tree
  with trusted principals, matches, blockers (invalid signature,
  unknown critical options, expired/not-yet-valid, KRL-revoked,
  @revoked CA/subject key, forced-command mismatch) and conditions
  (from= restriction, wildcard host principal). Measured before
  coding: negation defeats the whole known_hosts line,
  `[host]:2222` matches only that port form, patterns are
  case-insensitive but hashed `|1|` HMAC-SHA1 is over the name
  exactly as written, and ssh-keygen -H leaves @cert-authority
  lines unhashed. Label correction: a zero-length principals
  field is valid for *any* principal of the certificate type
  (PROTOCOL.certkeys) — iteration 34's note said the opposite;
  now `principals_any` and the trust matcher accepts such a
  certificate for a `principals=` restriction's listed names.
  Real-asset run (`research/2026-12-28-ssh-trust-lines-real.json`,
  throwaway ssh-keygen CA + user/host/any-principal certificates,
  private keys deleted): all 3 trusted for exactly the accepted
  principals (alice; host1.example.com with bad.example.com
  negated, matching the `ssh-keygen -F` matrix in the file;
  alice+carol for the any-principal certificate), CBOM VALID
  against the pinned CycloneDX 1.6 schema. Honest limits: only
  trust lines in the tree are matched — TrustedUserCAKeys /
  AuthorizedPrincipalsFile / system known_hosts are not seen
  (backlog #41), so no_ca_line_in_tree claims nothing about
  acceptance anywhere; the account owning an authorized_keys file
  cannot be named from a tree; expiry-time without Z is not judged
  (server-local timezone unknown); wildcard host principals report
  overlap, the exact hostname decides.
- Publish state: iteration 35 verified on main (e39ee5b) at run
  start; iteration 36 publish follows in the same run.

## 2026-12-28 — Iteration 35: OpenSSH KRL inventory + revocation cross-check (backlog #38)
- Hypothesis: strict PROTOCOL.krl parsing (header, certificate
  serial list/range/bitmap + key-ID sections scoped by CA
  fingerprint, explicit-key and SHA1/SHA256 fingerprint sections,
  extensions, signature sections) plus cross-checking inventoried
  SSH keys/certificates against KRLs in the tree flags revoked
  assets that a key/certificate inventory alone reports as ordinary
  vulnerable keys, with verdicts matching `ssh-keygen -Q`.
- Metric: revocation verdicts match `ssh-keygen -Q` (OpenSSH 9.6)
  on real `ssh-keygen -k` KRLs across revoked/not-revoked plain
  keys and certificates for every section kind; malformed KRLs
  rejected exactly where OpenSSH refuses to load them; CBOM
  validates against the pinned official schema; full suite passes.
- Evaluation: 2026-12-28, same run (deep mode).
- Result: PASS — suite 106/106 (was 102). `key_inventory.parse_krl`
  / `check_revocation`; `inventory()` detects KRLs by magic bytes
  regardless of suffix, annotates SSH assets `revocation_status`
  revoked / not_revoked_by_inventoried_krl / not_checked (no KRL in
  tree) with reasons and source files, summary counts, CLI column,
  CBOM `related-crypto-material` type `other` component (no
  invented algorithm component) + revocation properties, VALID
  against the pinned CycloneDX 1.6 schema. Semantics measured
  against `ssh-keygen -Q` before coding the matcher, including two
  the spec text alone would have missed: explicit-key and
  fingerprint sections revoke a certificate via its subject key
  (not the certificate blob -- a crafted explicit-cert-blob /
  cert-blob-hash KRL revokes nothing), and an empty-CA certificate
  section applies to all CAs. Falsification set, all rejected as
  OpenSSH rejects them: bad magic, format version 2, truncated
  section, unknown section/subsection type, critical extension,
  wrong-length fingerprint hash, inverted serial range, negative
  bitmap mpint, certificate blob in an explicit-key section; an
  empty explicit-key section is accepted and noted because
  OpenSSH accepts it. Real-asset run
  (`research/2026-12-28-ssh-krl-real.json`, throwaway ssh-keygen
  CA/keys/certificates + 2 KRLs, private keys deleted): 5 revoked
  (serial, key-ID, explicit RSA+Ed25519, SHA256 fingerprint incl.
  the certificate through its subject key), CA key
  not_revoked_by_inventoried_krl -- the union of the two
  `ssh-keygen -Q` matrices exactly. Bitmap serial listing is capped
  (4096) with `revoked_count`/`serials_truncated`, matching uses
  the bitmap integer so the cap cannot hide a revocation. Honest
  limits: only KRLs present in the tree are checked, so
  not_revoked_by_inventoried_krl proves nothing about any other
  list or about acceptance anywhere; a KRL signature section is
  flagged, never verified (PROTOCOL.krl: OpenSSH >= 9.4 refuses
  signed KRLs; the local 9.6 loaded a crafted one, recorded as
  measured); X.509 CRL/OCSP revocation remains unchecked;
  CA trust-line matching remains (backlog #39).
- Publish state: iteration 34 verified on main (e30841b) at run
  start; iteration 35 publish follows in the same run.

## 2026-12-28 — Iteration 34: OpenSSH certificate inventory (backlog #37)
- Hypothesis: strict PROTOCOL.certkeys parsing (user/host type, serial,
  key ID, principals, validity window, critical options/extensions,
  embedded CA key) plus pure-Python verification of the CA signature
  makes SSH certificates first-class inventory assets instead of
  invisible lines, and flags expired, tampered and
  unknown-critical-option certificates that a plain key scan misses.
- Metric: every field matches `ssh-keygen -L` on generated user/host
  certificates (incl. critical options and always:forever); expired /
  expiring flagged against an injectable clock; tampered principal
  fails signature verification; malformed/truncated blobs and invalid
  cert types rejected; unknown critical options flagged (OpenSSH
  rejects such certificates); a post-quantum subject key certified by
  a classical CA still counts quantum-vulnerable; CBOM validates
  against the pinned official schema; full suite passes.
- Evaluation: 2026-12-28, same run (deep mode).
- Result: PASS — suite 102/102 (was 96). `key_inventory` parses all
  nine `*-cert-v01@openssh.com` types (RSA, DSA, ECDSA P-256/384/521,
  Ed25519, security-key variants, XMSS), including `@cert-authority`
  known_hosts and `cert-authority,...` authorized_keys prefix lines.
  Subject key fields are validated (ECDSA curve-name match and point
  on curve, Ed25519 32 bytes, positive mpints); the reserved field
  must be empty and the blob must be consumed exactly. Validity bounds
  0 / 2**64-1 are always/forever and carry no expiry flag; empty
  principals, empty validity windows, unsorted/duplicate options and
  malformed critical-option values are noted, never silently accepted.
  CA signature verification covers RSA (ssh-rsa SHA-1, rsa-sha2-256,
  rsa-sha2-512), ECDSA, Ed25519 and DSA CAs; security-key/XMSS CA
  signatures are `unverifiable_here`. Quantum vulnerability combines
  subject and CA: either classical means vulnerable. Plain SSH keys
  now also carry their `SHA256:` fingerprint. Real-asset run
  (`research/2026-12-28-ssh-certificates-real.json`, 4 throwaway
  ssh-keygen certificates + 6 public keys, private keys deleted):
  fields, subject/CA fingerprints and validity match `ssh-keygen -L`
  exactly (user alice/bob valid, RSA host forever, force-command +
  source-address critical options expiring in 3 days, ECDSA user
  expired), all 4 CA signatures verified across Ed25519, ECDSA P-384
  and RSA-SHA2-512 CAs. CBOM emits OpenSSH `certificate` components
  and is VALID against the pinned official CycloneDX 1.6 schema; the
  signature-algorithm component's quantum level is now derived from
  the signature algorithm itself, not the subject key (an ML-DSA
  subject with a sha256WithRSAEncryption issuer signature carries
  level 0 on the signature component). Honest limits: a verified SSH
  CA signature is internal consistency only -- anyone can mint a CA --
  so no CA-trust claim; which `cert-authority` lines would accept a
  certificate and KRL revocation checks remain (backlog #38/#39);
  authorized_keys option prefixes containing spaces are not parsed.
- Publish state: iteration 33 verified on main (ee3bf4b) at run
  start; iteration 34 publish follows in the same run.

## 2026-12-28 — Iteration 33: CA constraints (backlog #36)
- Hypothesis: basicConstraints/keyUsage extraction with
  present/absent/malformed honesty, assessed only on a distinct
  signature-verified issuer, flags non-CA and keyUsage-restricted
  issuers and pathLen exceedance that signature verification alone
  (iteration 32) passes, without claiming path validation.
- Metric: extension values match `openssl x509 -text`; issuer flags
  match `openssl verify` on leaf-as-issuer, keyUsage-without-
  keyCertSign, pathlen and v1-issuer sets; malformed/duplicate/
  non-DER encodings rejected as malformed, never guessed; CBOM
  validates against the pinned official schema; full suite passes.
- Evaluation: 2026-12-28, same run (deep mode).
- Result: PASS — suite 96/96 (was 93). Certificates gain
  `basic_constraints_status`/`is_ca`/`path_len_constraint`/
  `basic_constraints_critical`, `key_usage_status`/`key_usage` (all
  nine named bits, unknown bits named as such)/
  `key_usage_critical`, and `constraint_notes` (duplicate extension,
  pathLen without cA kept as encoded, empty keyUsage,
  encipher/decipher-only without keyAgreement). Strict DER checks:
  BOOLEAN 0x00/0xFF only, pathLen non-negative minimal INTEGER,
  keyUsage padding zero and no trailing zero bits, exact extension
  structure. `link_chains` adds `issuer_constraint_status`
  (satisfied/violated/unknown/not_checked) + issues: only a distinct
  issuer whose signature verified is assessed, absent keyUsage
  restricts nothing, absent/malformed basicConstraints is unknown
  (never assumed CA), a definite violation outranks unknown, and
  self-issued certificates are not flagged for issuing themselves.
  `path_len_exceeded` compares pathLenConstraint with the deepest
  inventoried chain of non-self-issued intermediate certificates
  below the CA (the deepest certificate is a target and does not
  count). Real-asset run
  (`research/2026-12-28-ca-constraints-real.json`, 14 throwaway
  OpenSSL 3.0 EC certs, keys deleted): 5 CA / 7 not-CA / 2
  basicConstraints-absent, 2 issuer-constraint violated, 1 unknown,
  2 pathLen exceeded — matching `openssl verify` exactly (leaf and
  sub-CA-as-target OK; deepleaf error 25 path-length at the
  pathlen:0 intermediate and the pathlen:1 root; victim of a
  CA:false issuer errors 79+32; victim of a CA:true issuer whose
  keyUsage lacks keyCertSign error 32; v1 no-extension issuer
  reported unknown where openssl accepts it only as a trust
  anchor; empty basicConstraints SEQUENCE reads CA:false and all
  nine keyUsage bits decode, both as openssl prints them). CBOM of
  the set is VALID against the pinned official CycloneDX 1.6 schema
  and a corrupted copy is rejected; constraint fields ride as
  `pqc-lab:` properties. Honest limits: two extensions only — no
  trust anchor, name constraints, policy, EKU or revocation check,
  so satisfied is not "valid chain"; pathLen is evaluated over the
  inventoried verified-edge graph, so a deeper chain outside the
  tree can exceed a constraint this inventory reports within;
  OpenSSH certificates remain invisible (backlog #37).
- Publish state: iteration 32 verified on main (99e3280) at run
  start; iteration 33 publish follows in the same run.

## 2026-12-27 — Iteration 32: certificate signature verification (backlog #35)
- Hypothesis: pure-Python stdlib verification over the exact
  TBSCertificate DER (RSA PKCS#1 v1.5 + RSA-PSS, ECDSA
  P-256/P-384/P-521/secp256k1, Ed25519, DSA) upgrades `self_issued`
  to verified `self_signed` and `linked` to signature-checked, and
  exposes forged/tampered certificates that name linkage alone links.
- Metric: real OpenSSL CA set verifies matching `openssl verify`;
  tampered TBS/signature and a forged same-name issuer are rejected;
  ambiguous issuer resolved only if exactly one candidate verifies;
  Ed448/ML-DSA/explicit-parameter EC reported `unverifiable_here`;
  full suite passes.
- Evaluation: 2026-12-27, same run (deep mode).
- Result: PASS — suite 93/93 (was 87). `key_inventory` gains
  `verify_certificate_signature` / `verify_signatures` (run inside
  `link_chains`); every certificate gains `signature_status`
  (`verified`/`invalid`/`unverifiable_here`/`not_checked`) +
  `signature_note`, summary counts, CLI column, CBOM properties.
  Raw TBS/signature/SPKI DER is kept as dict attributes, never
  serialized (copied assets honestly report unverifiable). Checks
  include inner-vs-outer signature OID equality, BIT STRING unused
  bits, parameter rules (ECDSA/Ed25519/DSA params absent, RSA NULL,
  PSS hash/MGF1/salt/trailer parsed), issuer key-type match, EC
  point-on-curve (uncompressed + compressed), Ed25519 small-order
  rejection, DSA/ECDSA r/s ranges. Real-asset run
  (`research/2026-12-27-cert-signature-real.json`, 16 throwaway
  OpenSSL 3.0 certs, keys deleted): 11 verified (RSA root +
  RSA-SHA512, EC P-384 intermediate, Ed25519 leaf, RSA-PSS leaf,
  DSA/Ed25519/P-256/P-521/secp256k1 self-signed), 3 invalid (forged
  leaf naming the intermediate but signed by a same-name attacker
  CA, TBS-tampered leaf, signature-tampered leaf — all three still
  name-linked, exactly the gap this closes; `openssl verify` rejects
  the same three), 2 unverifiable (Ed448, explicit-parameter EC).
  With the attacker CA also inventoried, the forged leaf's ambiguous
  issuer resolves to the attacker by signature. CBOM of the set is
  VALID against the pinned official CycloneDX 1.6 schema. Real
  OpenSSL certs are embedded as test fixtures (no private keys).
  Honest limits: affine pure-Python arithmetic is not constant-time
  (inventory/measurement only, not a production verifier); a
  verified signature is not chain validation — no trust anchor,
  basicConstraints/keyUsage (backlog #36), policy or revocation
  check; Ed448/ML-DSA/SLH-DSA signatures unverifiable here until a
  vetted backend is wired in.
- Publish state: iteration 31 verified on main (159e880) at run
  start; iteration 32 publish follows in the same run.

## 2026-12-27 — Iteration 31: certificate chain linkage (backlog #34)
- Hypothesis: matching each certificate's issuer to inventoried
  subjects, disambiguated by authority/subject key identifiers,
  reconstructs the chain structure actually present in a tree (and
  exposes orphan leaves whose issuer is absent) without claiming
  chain validation.
- Metric: exact linkage/depth on a generated root+intermediate+leaf+
  orphan set vs `openssl verify` structure; fingerprints and AKI=SKI
  equal openssl's; same-name issuers ambiguous without AKI and
  resolved with it; rekeyed issuer (name present, AKI unmatched)
  orphan with note; cycles get no depth; full suite passes.
- Evaluation: 2026-12-27, same run.
- Result: PASS — suite 87/87 (was 84). Certificates gain
  `fingerprint_sha256`, `subject_key_identifier`,
  `authority_key_identifier`; `link_chains` annotates `chain_status`
  (`self_issued`/`linked`/`orphan`/`ambiguous`/`unknown`),
  `issuer_fingerprint_sha256`, `chain_depth` (hops to a self-issued
  cert, absent for orphan/ambiguous/cycle), summary counts, CLI
  column. Duplicate copies (PEM+DER) are one identity. Real-asset run
  (`research/2026-12-27-cert-chain-real.json`, throwaway openssl CA
  tree, keys deleted): root self_issued depth 0 (x2 copies),
  intermediate linked 1, leaf linked 2, orphan orphan — matching
  `openssl verify` (leaf OK, orphan error 20 unable to get local
  issuer), fingerprints exact vs `openssl x509 -fingerprint -sha256`.
  Falsification found a real bug: `_der_asset` stripped whitespace,
  truncating DER whose last signature byte is a whitespace value;
  fixed to try exact bytes first, regression-tested. Honest limits:
  linkage is name/key-identifier matching, no signature is verified,
  so the label is `self_issued`, never "self-signed" (backlog #35);
  a forged cert naming a present issuer would link — that is exactly
  why no validation claim is made.
- Publish state: iterations 29+30 published to main earlier this run
  (5 commits, markers verified on main; the pending-publish note is
  deleted). Iteration 31 publish follows in the same run.

## 2026-12-27 — Iteration 30: expiry evaluation + SAN dNSNames (backlog #33)
- Hypothesis: extracted validity bounds only help migration planning
  if the inventory evaluates them (expired / expiring-within-N-days /
  not-yet-valid against an injectable clock) and reports the
  dNSName subjectAltNames a certificate actually serves.
- Metric: boundary cases exact (notBefore instant valid, exactly
  N days left expiring, expiry instant expiring with 0 days, one
  second after expired, no flag when validity absent); SAN and
  expiry match `openssl x509` ground truth on a real certificate;
  full test suite passes.
- Evaluation: 2026-12-27, same run.
- Result: PASS locally — suite 84/84 (was 81). `key_inventory`
  gains `evaluate_validity(asset, now, expiring_within_days=30)`,
  `inventory(..., now=..., expiring_within_days=...)` with
  `evaluated_at` + expired/expiring/not-yet-valid summary counts,
  CLI `--now`/`--expiring-within-days`, and `subject_alt_names`
  from the [3] extensions (dNSName only; IP/email SANs skipped).
  Real-asset run (`research/2026-12-27-cert-expiry-san-real.json`,
  throwaway EC P-384 cert in /tmp, deleted): SAN
  [leaf.example.test, www.example.test] exact vs openssl, status
  not_yet_valid at 2020, expiring (9 days) at 2026-12-27, expired
  at 2030. Honest limits: expiry is a clock comparison, not chain/
  revocation validation; presence != in use.
- Publish state: iterations 29+30 were verified locally first and
  published to main on 2026-12-27 (see iteration 31 entry) after
  three earlier browser-upload refusals; GitHub writes stay
  browser-only per owner instruction, never the connector.

## 2026-12-27 — Iteration 29: cert names/validity + DER-binary (backlog #32)
- Hypothesis: extracting subject/issuer/validity from the DER already
  parsed, and reading DER-binary cert/key files, completes the CBOM
  `certificateProperties` and stops binary assets being invisible to
  the inventory, without guessing at unparseable structures.
- Metric: names/validity match `openssl x509` ground truth on
  generated certs (PEM and DER); private-key-shaped and junk DER
  rejected; CBOM still validates against the pinned official schema;
  full test suite passes.
- Evaluation: 2026-12-27, same run.
- Result: PASS — suite 81/81 (was 78). `key_inventory` renders
  RDNSequences in DER order (`C=ID, O=Contoh, OU=Ops,
  CN=leaf.example.test`; openssl RFC2253 prints the reverse),
  multi-valued RDNs with `+`, RFC4514-style escaping, UTF8/Printable/
  IA5/Teletex/BMP/Universal strings, unknown attribute OIDs as OIDs;
  UTCTime (RFC 5280 pivot, offsets converted) and GeneralizedTime to
  ISO-8601 UTC. DER-binary read only for `.der`/`.cer`/`.crt` when one
  SEQUENCE consumes the whole file and parses as certificate or SPKI.
  Real-asset run (`research/2026-12-27-cert-inventory-real.json`,
  throwaway CA+leaf in /tmp, deleted): 5/5 — RSA CA cert PEM+`.crt`,
  EC P-384 leaf PEM+`.der`, EC SPKI `.der`; subject/issuer/dates exact
  vs `openssl x509 -subject -issuer -dates`. CBOM
  (`research/2026-12-27-cert-cbom.json`) fills
  subjectName/issuerName/notValidBefore/notValidAfter and is VALID
  against the pinned CycloneDX 1.6 schema. Honest limits: validity is
  extracted, not evaluated (expiry flagging is backlog #33); no SAN
  extraction yet; DER files with other suffixes still skipped.

## 2026-12-27 — Iteration 28: CBOM certificate/key assets (backlog #31)
- Hypothesis: inventoried certificates/keys emitted as CycloneDX
  `certificate`/`related-crypto-material` components (referencing
  deduplicated `algorithm` components) make the CBOM a complete asset
  bill, not only a code-pattern summary, without breaking official
  schema conformance.
- Metric: component counts match the inventory; every
  signature/subject-key/algorithm ref resolves; official pinned
  CycloneDX 1.6 schema validation 0 errors (and a corrupted copy is
  rejected); full test suite passes.
- Evaluation: 2026-12-27, same run.
- Result: PASS — suite 78/78. `pqc_lab.cbom.to_cbom(report,
  inventory=...)` / `inventory_to_cbom(...)`; scanner `--cbom` now
  merges the same tree's key inventory, `key_inventory --cbom`
  exports assets alone. Real-asset CBOM
  (`research/2026-12-27-cbom-key-assets.json`, from iteration 27's
  9-asset inventory): 18 components = 2 certificate + 9
  related-crypto-material (7 standalone keys + 2 certificate subject
  keys, so `subjectPublicKeyRef` points at key material) + 7
  algorithm; merged example-scan+inventory CBOM 20 components; both
  VALID against the pinned official schema, corrupted `assetType`
  rejected. Exact PQC parameter sets carry their NIST category
  (ML-KEM-512/768/1024 = 1/3/5, ML-DSA-44/65/87 = 2/3/5, SLH-DSA by
  128/192/256 = 1/3/5); vulnerable = 0; unknown OID = no level.
  Honest limits: certificate subject/issuer/validity are not yet
  extracted, so those `certificateProperties` fields are absent, not
  invented (backlog #32); EC keys get primitive `other` (ECDSA vs
  ECDH use unrecorded).

## 2026-12-26 — Iteration 27: public-key/certificate inventory (backlog #30, pivot)
- Hypothesis: pattern/manifest scanning inventories crypto mentions,
  not crypto assets; a stdlib-only DER/SSH inventory of X.509
  certificates, SPKI PEM blocks and OpenSSH public keys classifies
  the keys actually present in a tree (classical vs ML-KEM/ML-DSA/
  SLH-DSA/XMSS) with exact key sizes. Pivot rationale: iterations
  9-26 were all manifest formats, so that family is capped
  (backlog #29 deprioritized) in favour of a real-asset check.
- Metric: classification + key sizes match OpenSSL/ssh-keygen ground
  truth on real generated assets; PQC OIDs (NIST CSOR arcs
  2.16.840.1.101.3.4.3/.4.4, cross-checked vs Red Hat RHEL 10 PQC
  interop table 2026-12-26) classify via constructed DER; unknown
  OIDs reported unknown; private-key blocks counted, never parsed;
  full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — suite 76/76. `src/pqc_lab/key_inventory.py`
  (`python3 -m pqc_lab.key_inventory PATH [--json OUT]`, exit 1 if
  any quantum-vulnerable asset). Real-asset run
  (`research/2026-12-26-key-inventory-real.json`, throwaway keys
  generated in /tmp and deleted, none committed): 9/9 assets
  correct — RSA-2048 cert (sha256WithRSAEncryption), EC P-384 cert
  (ecdsa-with-SHA256), Ed25519 + X25519 SPKI, ssh-rsa 3072,
  ssh-ed25519, ecdsa P-521, authorized_keys pair. Honest limits:
  this VM's OpenSSL 3.0 cannot mint ML-DSA/ML-KEM certificates, so
  PQC classification rests on constructed-DER unit tests until a
  contributor/OpenSSL 3.5 run; no chain/expiry/revocation checks;
  DER-binary files not read; presence != in use. CBOM certificate
  assets remain (backlog #31).

## 2026-12-26 — Iteration 26: uv.lock (backlog #28)
- Hypothesis: Python projects managed by uv whose crypto
  dependencies are resolved only in `uv.lock` are invisible to
  manifest scanning, even though `pyproject.toml` is covered.
- Metric: labeled fixture recall before vs after (7 vulnerable/
  info deps: direct, optional-dependencies and dev-dependencies
  of the editable root, transitive-only entries, and a forked
  duplicate entry that must dedupe), 0 false positives on a clean
  fixture incl. an own virtual root named like a package,
  `[manifest]` member mentions, `[package.metadata]`
  requires-dist mentions and a nested dependency mention with no
  resolved entry; a no-root fragment labeled lockfile-resolved;
  full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/7 findings on the fixture, after: 7/7
  (4 direct incl. liboqs-python info, 3 transitive), suite 71/71.
  `src/pqc_lab/manifests.py`: `[[package]]` entries only; root/
  workspace packages (source `editable`/`virtual`) skipped as the
  project itself, their dependencies + optional-dependencies +
  dev-dependencies mark `direct`, other resolved packages
  `transitive`; no root in file → `lockfile-resolved` (malformed
  TOML falls back to per-block name scan, same label). Caveats
  unchanged: library presence != algorithm used; a dependency
  that uv resolved only for another platform still flags, since
  the lockfile records it as part of the resolution. Haskell
  `stack.yaml`/`*.cabal` remains (backlog #29).

## 2026-12-26 — Iteration 25: Conda environment.yml/.yaml (backlog #27)
- Hypothesis: Python/native projects whose crypto dependencies are
  declared only in a Conda `environment.yml`/`environment.yaml`
  (incl. its nested `pip:` sub-list) are invisible to manifest
  scanning.
- Metric: labeled fixture recall before vs after (9 vulnerable/
  medium deps across both filenames, incl. a `channel::` prefix,
  a version+build string, a quoted spec, flow-style
  `dependencies: [...]` and nested pip specs), 0 false positives
  on a clean fixture incl. own env `name:` like a package, a
  channel/variables/prefix mention, a commented-out dep and a
  pip `-r` line; native names scoped so they cannot
  false-positive in other ecosystems; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/9 findings on the fixture, after: 9/9,
  suite 68/68. `src/pqc_lab/manifests.py`: top-level
  `dependencies:` list items (block and flow style) plus the
  nested `- pip:` sub-list, all labeled `direct`, `channel::`
  prefixes stripped, version/build/extras suffixes ignored.
  Native names (openssl/libopenssl/pyopenssl/libsodium/m2crypto/
  botan/mbedtls/gnutls/libsecp256k1) live in a Conda-only table
  (tested: an npm `package.json` with those names stays clean);
  Python names reuse the shared table. Caveats unchanged:
  library presence != algorithm used; a spec built from a YAML
  anchor/merge key or a `-r` requirements include is not read
  (that file is scanned separately if in the tree). `uv.lock`
  remains (backlog #28).

## 2026-12-26 — Iteration 24: CocoaPods *.podspec (backlog #26)
- Hypothesis: iOS/macOS libraries whose crypto dependencies are
  declared only in a CocoaPods `*.podspec` (or its trunk
  `*.podspec.json` form) are invisible to manifest scanning, even
  though that is where a pod's own dependency list lives.
- Metric: labeled fixture recall before vs after (8 vulnerable/
  medium deps across both forms, incl. a subspec declaration,
  platform-scoped `s.ios.dependency`, a subspec receiver
  `ss.dependency`/`ss.osx.dependency(...)` and nested JSON
  subspec dependencies), 0 false positives on clean fixtures
  incl. own `s.name`/JSON `name` like a pod, summary/description
  mentions, a commented-out dependency, `dependency` text inside
  a `puts` line and an interpolated name; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/8 findings on the fixture, after: 8/8,
  suite 65/65. `src/pqc_lab/manifests.py`: `*.podspec` matched on
  line-anchored `<receiver>.dependency 'Name'` (any receiver,
  optional platform segment ios/osx/macos/tvos/watchos/visionos,
  parenthesized or not) labeled `direct`, subspecs matched on
  the root pod; `*.podspec.json` matched on keys of top-level
  and subspec `dependencies` objects, also `direct`. Pod names
  reuse iteration 23's CocoaPods-only table. Caveats unchanged:
  library presence != algorithm used; a name built from a
  variable/interpolation is not read; a dependency declared via
  a helper method or `eval` is not read. Conda
  `environment.yml` remains (backlog #27).

## 2026-12-26 — Iteration 23: CocoaPods Podfile + Podfile.lock (backlog #25)
- Hypothesis: iOS/macOS projects whose crypto dependencies are
  declared only in a CocoaPods `Podfile` / resolved in
  `Podfile.lock` are invisible to manifest scanning.
- Metric: labeled fixture recall before vs after (9 vulnerable/
  medium deps across both formats, incl. a subspec declaration, a
  `:git =>` pod and transitive-only lock entries), 0 false
  positives on clean fixtures incl. a commented-out pod, an own
  target named like a pod, local `:path =>`/`path:` pods (incl.
  wrapped option), `pod` text inside a `puts` line, checksum-only
  and nested-dependency-only lock mentions, a local-path
  DEPENDENCIES entry and EXTERNAL SOURCES; pod names scoped so
  they cannot false-positive in other ecosystems; full test suite
  passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/9 findings on the fixture, after: 9/9,
  suite 63/63. `src/pqc_lab/manifests.py`: `Podfile` matched on
  line-anchored `pod 'Name'` declarations labeled `direct`,
  subspecs matched on the root pod, Ruby continuation lines joined
  so a wrapped `path:` option still skips the local pod;
  `Podfile.lock` matched on 2-space PODS entries, DEPENDENCIES
  marking `direct` and other resolved pods `transitive`, nested
  dependency lines and SPEC CHECKSUMS/EXTERNAL SOURCES never
  self-flag, a local-path `(from \`../Name\`)` dependency excluded
  entirely. Pod names (CryptoSwift, SwiftyRSA, OpenSSL-Universal,
  Sodium, web3swift, web3.swift, secp256k1.swift, secp256k1_swift,
  swift-secp256k1, JOSESwift — verified against official
  repos/podspecs/CocoaPods pages 2026-12-26) live in a
  CocoaPods-only table, since names like Sodium are generic
  (tested: an npm `package.json` with those names stays clean).
  Caveats unchanged: library presence != algorithm used; a name
  built from a variable/interpolation is not read; a DEPENDENCIES
  name absent from PODS (partial/hand-edited lock) is not
  reported. `*.podspec` remains (backlog #26).

## 2026-12-26 — Iteration 22: SwiftPM Package.swift + Package.resolved (backlog #24)
- Hypothesis: Swift projects whose crypto dependencies are
  declared only in SwiftPM `Package.swift` / resolved in
  `Package.resolved` are invisible to manifest scanning.
- Metric: labeled fixture recall before vs after (11 vulnerable/
  medium deps across both formats, incl. ssh-form URL, registry
  `id:` form and a v1-format resolved file), 0 false positives on
  clean fixtures incl. own package name, line/block-commented
  declarations, a local `path:` package, a `name:` label whose URL
  points elsewhere, target/product names, a `.package(...)`
  inside a string literal and a `localSourceControl` pin; Swift
  identities scoped so they cannot false-positive in other
  ecosystems; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/9 findings on the initial probe,
  after: 11/11 on the final fixture, suite 60/60.
  `src/pqc_lab/manifests.py`: `Package.swift` matched on
  `.package(url:)` declarations by the identity SwiftPM derives
  from the URL (repository basename, `.git` stripped), labeled
  `direct`; registry `.package(id: "scope.name")` matches on the
  name part; comments blanked string-aware (a `//` inside a URL
  survives, a commented-out declaration never flags) and
  string-literal `.package(...)` text never flags.
  `Package.resolved` matched on pin identity (v1 `object.pins`
  and v2/v3 `pins`), labeled `lockfile-resolved` (direct/
  transitive not recorded), `localSourceControl` pins skipped.
  Swift identities (swift-crypto, CryptoSwift, swift-sodium,
  swift-secp256k1/secp256k1.swift, SwiftyRSA, web3swift/
  web3.swift — verified against their official repos
  2026-12-26) live in a SwiftPM-only table, since identities are
  repository names, not globally unique package names (tested:
  an npm `package.json` with those names stays clean). Caveats
  unchanged: library presence != algorithm used; a `path:`
  local package is skipped (its own `Package.swift` is scanned
  separately if in the tree); a URL built from a
  variable/interpolation is not read. CocoaPods `Podfile`/
  `Podfile.lock` remain (backlog #25).

## 2026-12-26 — Iteration 21: Dart/Flutter pubspec.yaml + pubspec.lock (backlog #23)
- Hypothesis: Dart/Flutter projects whose crypto dependencies are
  declared only in `pubspec.yaml` / resolved in `pubspec.lock` are
  invisible to manifest scanning.
- Metric: labeled fixture recall before vs after (8 vulnerable/
  medium deps across both formats, incl. git-sourced, dev and
  dependency-override forms), 0 false positives on clean fixtures
  incl. own package name/description, commented-out deps, nested
  source keys/paths, nested lockfile description names and the
  `sdks:` section; generic Dart names scoped so they cannot
  false-positive in other ecosystems; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/8 findings on the fixture, after: 8/8,
  suite 57/57. `src/pqc_lab/manifests.py`: `pubspec.yaml` matched
  on keys directly under `dependencies:`/`dependency_overrides:`
  (`direct`) and `dev_dependencies:` (`development`, direct wins
  on duplicates), indentation-scoped without a YAML library;
  `pubspec.lock` matched on 2-space keys under `packages:` with
  the `dependency:` field deciding direct/development/transitive.
  Dart package names (pointycastle, encrypt, pinenacl, fast_rsa,
  basic_utils, sodium, cryptography_max — verified against pub.dev
  package pages 2026-12-26) live in a pubspec-only table, since
  names like `encrypt`/`sodium` are generic enough to
  false-positive elsewhere (tested: an npm `package.json` with
  those names stays clean). Caveats unchanged: library presence
  != algorithm used; a `path:` dependency counts as declared (its
  own pubspec is scanned separately if in the tree). SwiftPM
  `Package.swift`/`Package.resolved` remain (backlog #24).

## 2026-12-26 — Iteration 20: paket.references (backlog #22)
- Hypothesis: .NET projects whose crypto dependencies are referenced
  per project only via Paket `paket.references` (or the
  project-specific `<Project>.paket.references` override) are
  invisible to manifest scanning, even though that file is the
  direct-reference list Paket injects into the MSBuild project.
- Metric: labeled fixture recall before vs after (6 vulnerable/
  medium deps across both filename forms, incl. an indented group
  member, `copy_local:`/`framework:`/`aliases:` modifier forms and
  a case-variant duplicate), 0 false positives on a clean fixture
  incl. a group named like a library, `File:` single-file entries
  named like libraries, comments and modifier values; full test
  suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/6 findings on the fixture (0/5 on the
  initial probe), after: 6/6, suite 54/54.
  `src/pqc_lab/manifests.py`: `paket.references` and
  `*.paket.references` matched on each line's first token only,
  labeled `direct` (versions live in `paket.lock`; only direct
  dependencies belong in the file), duplicates deduped
  case-insensitively; `group <name>` lines, `File: <path>`
  single-file references and `//`/`#` comments never flag, and
  trailing modifiers are options, not packages. Caveats unchanged:
  library presence ≠ algorithm used; a project-specific file
  overriding (not supplementing) the directory file is not modeled
  — both are reported, since either may be the live reference list
  for some project in the tree. Dart/Flutter `pubspec.yaml`/
  `pubspec.lock` remain (backlog #23).

## 2026-12-26 — Iteration 19: *.nuspec + Paket (backlog #21)
- Hypothesis: .NET packages whose crypto dependencies are declared
  only in a NuGet package manifest (`*.nuspec`, incl. target-framework
  `<group>`-scoped dependencies) or managed by Paket
  (`paket.dependencies` / `paket.lock`) are invisible to manifest
  scanning.
- Metric: labeled fixture recall before vs after (9 vulnerable/
  medium deps across the three formats, incl. group-scoped nuspec
  deps, an indented Paket group member, a `clitool` line and a
  GROUP-section lock entry), 0 false positives on clean fixtures
  incl. own package id/description, commented-out/token ids,
  version-string and trailing-comment mentions, Paket file deps and
  source/group names, nested lock mentions and a GITHUB lock
  section; direct/lockfile-resolved labeling stated; full test
  suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/9 findings on the fixture, after: 9/9,
  suite 52/52. `src/pqc_lab/manifests.py`: `*.nuspec` matched on
  `<dependency id=...>` only (plain or group-scoped), labeled
  `direct`; `paket.dependencies` matched on `nuget`/`clitool` line
  ids (top level or indented group members), labeled `direct`;
  `paket.lock` matched on 4-space `Id (version)` entries under
  NUGET sections, labeled `lockfile-resolved` (the lockfile
  records no direct/transitive split — that lives in
  paket.dependencies/paket.references), deeper-indented dependency
  mentions and GITHUB/GIST/GIT/HTTP file-dependency sections never
  flag. Caveats unchanged: library presence ≠ algorithm used;
  `paket.references` remains (backlog #22).

## 2026-12-26 — Iteration 18: packages.lock.json + project.assets.json + Directory.Build.* (backlog #20)
- Hypothesis: .NET projects whose crypto dependencies appear only in
  NuGet's resolved lockfiles (`packages.lock.json`,
  `project.assets.json`) or in shared MSBuild files
  (`Directory.Build.props`/`Directory.Build.targets`, auto-imported
  into every project below them) are invisible to manifest scanning.
- Metric: labeled fixture recall before vs after (9 vulnerable/
  medium deps across the four formats, incl. direct-under-one-TFM,
  semicolon item lists and a conditioned shared reference), 0 false
  positives on clean fixtures incl. dependency-map/version-string
  mentions, own project name and project-type entries, and inert
  MSBuild items; direct/transitive/shared labeling stated; full
  test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/9 findings on the fixture, after: 9/9,
  suite 50/50. `src/pqc_lab/manifests.py`: `packages.lock.json`
  matched on `dependencies.<tfm>` entry keys, type Direct →
  `direct`, Transitive/CentralTransitive → `transitive`, missing
  type → `lockfile-resolved`; `project.assets.json` matched on
  `project.frameworks.*.dependencies` (target Package → `direct`,
  target Project skipped) plus type-package `targets`/`libraries`
  entries (resolved but not direct → `transitive`, type-project
  entries never flag); `Directory.Build.props`/`targets`
  `<PackageReference Include>` labeled `shared-direct` (applies to
  every project under the directory; Condition= still counts),
  while `Update=` (modifies a project-declared reference),
  `<PackageVersion>` and `<GlobalPackageReference>` (inert outside
  `Directory.Packages.props`), property expressions, comments and
  `Remove=` never flag. MSBuild semicolon item lists
  (`Include="A;B"`) now split in all NuGet XML parsers. Caveats
  unchanged: library presence ≠ algorithm used; a nearer
  `Directory.Build.*` shadowing a shared file for some projects is
  not modeled; `*.nuspec`/Paket remain (backlog #21).

## 2026-12-26 — Iteration 17: Directory.Packages.props + packages.config + fsproj/vbproj (backlog #19)
- Hypothesis: .NET projects declaring crypto dependencies only via
  central package management (`Directory.Packages.props`
  `<PackageVersion>`), legacy `packages.config`, or F#/VB project
  files (`*.fsproj`/`*.vbproj`) are invisible to manifest scanning
  (iteration 16 covered `*.csproj` only).
- Metric: labeled fixture recall before vs after (7 vulnerable/
  medium deps across the four formats, incl. `Update=`, single
  quotes, `<GlobalPackageReference>` and
  `developmentDependency="true"` forms), 0 false positives on clean
  fixtures incl. commented-out entries, `Remove=` items, own
  `<AssemblyName>`/description mentions, `<ProjectReference>` paths
  and a version string naming a library; catalog-vs-applied
  labeling stated; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/7 findings on the fixture (0/5 on the
  initial probe), after: 7/7, suite 48/48.
  `src/pqc_lab/manifests.py`: project-file parsing generalized to
  `*.csproj`/`*.fsproj`/`*.vbproj` (`<PackageReference>` = `direct`);
  `<PackageVersion>` labeled `catalog` (a declared central version
  is not proof any project references it — the referencing
  `<PackageReference>` is the direct finding), while
  `<GlobalPackageReference>`, which applies to every project under
  the directory, is `direct` and wins over a catalog entry for the
  same package; `packages.config` `<package id=>` is `direct`, or
  `development` with `developmentDependency="true"`. XML comments
  blanked newline-preservingly throughout. Caveats unchanged:
  library presence ≠ algorithm used; NuGet resolved lockfiles
  (`packages.lock.json`, `project.assets.json`) and shared
  `Directory.Build.props`/`targets` remain (backlog #20).

## 2026-12-26 — Iteration 16: NuGet *.csproj (backlog #18)
- Hypothesis: .NET projects whose crypto dependencies are declared
  only as NuGet `<PackageReference>` items in `*.csproj` are
  invisible to manifest scanning.
- Metric: labeled fixture recall before vs after (5 vulnerable/
  medium deps incl. reversed attribute order, `Update=`, single
  quotes, child `<Version>` and `PrivateAssets="all"` forms), 0
  false positives on a clean fixture incl. own
  `<AssemblyName>`/`<PackageId>`, description mention, commented-out
  reference, `<ProjectReference>` path, plain assembly `<Reference>`
  and `<PackageReference Remove=...>`; known-library additions
  verified against NuGet package ids; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/5 findings on the fixture, after: 5/5
  with true line numbers, suite 46/46. `src/pqc_lab/manifests.py`:
  `*.csproj` matched on `<PackageReference Include=/Update=>` only,
  labeled `direct` (`PrivateAssets="all"` still installs, so it
  stays direct); XML comments blanked newline-preservingly so a
  commented-out reference never flags and line numbers stay true.
  New known NuGet ids (verified via package pages/docs 2026-12-26):
  BouncyCastle.Cryptography, Portable.BouncyCastle, NBitcoin,
  NBitcoin.Secp256k1, Nethereum.Signer, NSec.Cryptography,
  Sodium.Core, Microsoft.IdentityModel.Tokens. Caveats unchanged:
  library presence ≠ algorithm used; central package management
  (`Directory.Packages.props` `<PackageVersion>`), legacy
  `packages.config` and `*.fsproj`/`*.vbproj` remain (backlog #19).

## 2026-12-26 — Iteration 15: *.gemspec (backlog #17)
- Hypothesis: Ruby gems whose crypto dependencies are declared only
  in the `.gemspec` (the file the Gemfile `gemspec` directive pulls
  in, iteration 14) are invisible to manifest scanning.
- Metric: labeled fixture recall before vs after (5 vulnerable/
  medium deps across two gemspecs, incl. parenthesized, alternate
  receiver and symbol forms), 0 false positives on a clean fixture
  incl. the gem's own `spec.name`, summary/description mentions and
  a commented-out declaration; `add_development_dependency` handling
  stated; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/5 findings on the fixture (0/4 on the
  single-file probe), after: 5/5, suite 44/44.
  `src/pqc_lab/manifests.py`: `*.gemspec` matched on line-anchored
  `add_dependency`/`add_runtime_dependency` calls (any receiver,
  quoted or symbol name), labeled `direct`;
  `add_development_dependency` labeled `development` (installed
  exposure, not shipped runtime — distinguishable, unlike other
  manifests' dev sections which fold into `direct`); a name declared
  both ways is reported once as `direct`. Caveats unchanged:
  library presence ≠ algorithm used; a dependency name built from a
  variable/interpolation is not read; NuGet `*.csproj` remains
  (backlog #18).

## 2026-12-26 — Iteration 14: composer.json + Gemfile (backlog #16)
- Hypothesis: PHP/Ruby projects whose crypto dependencies appear only
  in the direct manifests `composer.json`/`Gemfile` (no lockfile
  committed, or lockfile not yet generated) are invisible to manifest
  scanning.
- Metric: labeled fixture recall before vs after (7 vulnerable/medium
  deps across both formats), 0 false positives on clean fixtures
  incl. the project's own composer `name`, description/`suggest`/
  `conflict` mentions, a commented-out gem and a `path:` local gem;
  full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/7 findings on the fixture, after: 7/7,
  all labeled `direct`, suite 42/42. `src/pqc_lab/manifests.py`:
  `composer.json` matched on `require`/`require-dev` keys only;
  `Gemfile` matched on `gem 'name'` declarations incl. `group`
  blocks and parenthesized form, comments ignored, same-line
  `path:` local gems skipped, `git:` gems kept. Caveats unchanged:
  library presence ≠ algorithm used; the Gemfile `gemspec`
  directive's dependencies live in the `.gemspec` file and remain
  unparsed (backlog #17), as does a `path:` option wrapped onto a
  following line.

## 2026-12-26 — Iteration 13: poetry.lock + composer.lock + Gemfile.lock (backlog #15)
- Hypothesis: Python/Poetry, PHP/Composer and Ruby/Bundler projects
  whose crypto dependencies appear only in `poetry.lock`/
  `composer.lock`/`Gemfile.lock` are invisible to manifest scanning,
  including transitive exposure those lockfiles record.
- Metric: labeled fixture recall before vs after (8 vulnerable/medium
  + 1 PQC-info deps across the three formats), 0 false positives on
  clean fixtures incl. description/dependency-table/require-key
  mentions, a PATH-section own gem named like a library, nested
  dependency lines and DEPENDENCIES-only names; direct/transitive
  labeling where the format records it; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/9 findings on the fixture, after: 9/9,
  suite 40/40. `src/pqc_lab/manifests.py`: `poetry.lock` matched on
  `[[package]]` names only (TOML, regex fallback), labeled
  `lockfile-resolved` (direct/transitive not recorded);
  `composer.lock` matched on `packages`/`packages-dev` entry names
  only, also `lockfile-resolved`; `Gemfile.lock` matched on 4-space
  GEM/GIT `specs:` entries (PATH own/local gems skipped, 6-space
  nested lines ignored), DEPENDENCIES marks `direct`, other resolved
  gems `transitive`. New known libraries: phpseclib/phpseclib,
  mdanter/ecc, simplito/elliptic-php, paragonie/sodium_compat,
  ed25519, rbnacl, rbsecp256k1, eth, jwt. Caveats unchanged: library
  presence ≠ algorithm used; `composer.json`/`Gemfile` direct
  manifests remain (backlog #16).

## 2026-12-26 — Iteration 12: go.sum + yarn.lock + pnpm-lock.yaml (backlog #14)
- Hypothesis: Go, Yarn and pnpm projects whose crypto dependencies
  appear only in `go.sum`/`yarn.lock`/`pnpm-lock.yaml` are invisible
  to manifest scanning, including transitive exposure those lockfiles
  record.
- Metric: labeled fixture recall before vs after (7 vulnerable/medium
  + 2 PQC-info deps across the three formats), legacy yarn v1/pnpm v5
  recall, 0 false positives on clean fixtures incl. a workspace
  package named like a library and a Go module path merely ending in
  a library name, direct/transitive labeling where the format
  records it; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/9 findings on the fixture, after: 9/9,
  suite 38/38. `src/pqc_lab/manifests.py`: `go.sum` matched on full
  module path, `/go.mod` hash lines deduped, labeled
  `lockfile-resolved` (direct/transitive not recorded); `yarn.lock`
  column-0 entry headers only (v1 multi-descriptor and Berry
  `npm:` descriptors, scoped names; workspace entries never
  self-flag and their dependency list marks `direct`, other resolved
  packages `transitive`, v1 without a root is `lockfile-resolved`);
  `pnpm-lock.yaml` indentation-scoped without a YAML library
  (v6–v9 `importers` direct deps, v5 top-level deps + `/name/version`
  package keys, peer suffixes stripped, specifier values and
  snapshot lists never self-flag). Caveats unchanged: library
  presence ≠ algorithm used; `poetry.lock`/`composer.lock`/
  `Gemfile.lock` remain (backlog #15).

## 2026-12-26 — Iteration 11: version catalogs + lockfiles (backlog #13)
- Hypothesis: projects whose crypto dependencies appear only in a
  Gradle version catalog or a resolved lockfile (Pipfile.lock,
  package-lock.json, Cargo.lock) are invisible to manifest scanning,
  and transitive exposure — the kind a direct-deps-only scan misses —
  is exactly what lockfiles record.
- Metric: labeled fixture recall before vs after (8 vulnerable/medium
  + 2 PQC-info deps across catalog + 3 lockfiles), 0 false positives
  on clean fixtures incl. plugin-alias and workspace-root traps,
  transitive deps labeled as such; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/10 findings on the fixture, after: 10/10,
  suite 35/35. `src/pqc_lab/manifests.py`: catalog `[libraries]` only
  (`{group, name}`, `{module = "g:a"}`, plain `"g:a:v"`; `[plugins]`/
  `[bundles]`/`[versions]` never self-flag); Pipfile.lock default/
  develop labeled `lockfile-resolved` (direct vs transitive is not
  recorded there); package-lock.json root-section names `direct`,
  other resolved packages (incl. nested `node_modules`) `transitive`,
  v1 nested-tree format handled; Cargo.lock workspace roots (no
  `source`) skipped and their dependency list marks `direct`, other
  registry packages `transitive`. Every manifest finding now carries
  `dependency_kind`. Caveats unchanged: library presence ≠ algorithm
  used; a catalog entry is declared, not necessarily applied by any
  module; `go.sum`/`yarn.lock`/`pnpm-lock.yaml` remain (backlog #14).

## 2026-12-26 — Iteration 10: Gradle + Pipfile manifest scanning (backlog #12)
- Hypothesis: Java/Kotlin projects on Gradle (`build.gradle` /
  `build.gradle.kts`) and Python projects on Pipfile are invisible to
  manifest scanning, so known crypto dependencies there produce zero
  findings (same gap iteration 9 closed for pyproject/pom).
- Metric: labeled fixture recall before vs after (6 vulnerable/medium +
  1 PQC-info deps across Groovy DSL, Kotlin DSL, and Pipfile), 0 false
  positives on clean fixtures incl. a project named like a library and
  commented-out dependencies; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/7 findings on the fixture, after: 7/7
  (Groovy `bcprov-jdk18on` medium + map-notation `bitcoinj-core` high,
  Kotlin `bcpkix-jdk18on` medium + `curve25519-java` high, Pipfile
  `cryptography` medium + `pynacl` high + `liboqs-python` info;
  `guava`/`requests`/`flask` clean), suite 33/33.
  `src/pqc_lab/manifests.py`: Gradle matched on the artifact segment of
  `'group:artifact[:version]'` coordinates and on map notation only
  when `group:` is on the same line (so `rootProject.name =
  'bitcoinj-core'` never self-flags — caught by the clean fixture on
  first run); `//` and `/* */` comments ignored. Pipfile parsed as
  TOML `[packages]`/`[dev-packages]` with a section-scoped regex
  fallback for malformed TOML. Caveats unchanged: library presence ≠
  algorithm used; Gradle version catalogs (`libs.versions.toml`),
  `settings.gradle` plugin deps, and lockfiles (Pipfile.lock,
  package-lock, Cargo.lock, go.sum) still unparsed — candidate future
  iteration, not claimed here.

## 2026-12-26 — Iteration 9: pyproject.toml + Maven pom.xml manifest scanning (new backlog #11)
- Hypothesis: Python projects that moved to PEP 621 `pyproject.toml` and
  Java projects on Maven `pom.xml` are invisible to manifest scanning
  (only requirements.txt/package.json/Cargo.toml/go.mod were parsed), so
  known crypto dependencies there produce zero findings.
- Metric: labeled fixture recall before vs after (5 vulnerable/medium +
  1 PQC-info deps across both formats), 0 false positives on clean
  fixtures incl. a project's own `<artifactId>` named like a library;
  full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — baseline 0/6 findings on the fixture, after:
  6/6 (`cryptography` medium, `PyNaCl` high, Poetry `ecdsa` high,
  `liboqs-python` info, Bouncy Castle `bcprov-jdk18on` medium,
  `bitcoinj-core` high; `requests`/`guava` clean), suite 31/31.
  `src/pqc_lab/manifests.py`: PEP 621 dependencies +
  optional-dependencies and Poetry (incl. groups) via stdlib `tomllib`
  with a quoted-requirement regex fallback for Python <3.11/malformed
  TOML; Maven matched on `<artifactId>` inside dependencies sections
  only, so the project's own artifactId never self-flags. New known
  artifacts: bcprov-jdk18on/15on, bcpkix-jdk18on, bitcoinj-core,
  curve25519-java. Caveats unchanged: library presence ≠ algorithm
  used; Gradle (`build.gradle`), Pipfile and lockfiles still unparsed —
  candidate future iteration, not claimed here.

## 2026-12-26 — Iteration 8: TLS endpoint key-exchange check (backlog #8)
- Hypothesis: a stdlib-only wire probe (ClientHello offering
  X25519MLKEM768/0x11EC first in `supported_groups` with an X25519-only
  `key_share`) can report a server's selected key-exchange group where
  Python `ssl` cannot (it hides the group) and OpenSSL 3.0 cannot (no
  ML-KEM groups): hybrid-preferring servers must answer HelloRetryRequest
  naming 0x11EC, classical servers name their group in ServerHello
  `key_share`.
- Metric: synthetic RFC 8446-format records parse correctly for hybrid
  HRR, hybrid ServerHello (1120-byte share), classical X25519, alert and
  truncation; a real local TLS 1.3 server is reported with its true
  group; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS with a stated gap — `src/pqc_lab/tls_check.py`
  (`python3 -m pqc_lab.tls_check HOST [PORT]`, exit 0 hybrid / 1
  classical / 2 error), suite 29/29. Local OpenSSL 3.0.13 TLS 1.3 server
  correctly reported `x25519` (0x001d, 32-byte share, cipher 0x1302;
  `research/2026-12-26-tls-check-local.json`). Gap: live external
  endpoints could not be probed from the maintainer VM — direct TLS
  egress is intercepted (even `openssl s_client` to example.com fails
  `wrong version number` after 5 bytes; cloudflare/google/wikipedia
  probes reset), so the hybrid HelloRetryRequest path is validated
  against synthetic records only, not a live hybrid server. Backlog #9
  asks a contributor network for that run. Scope honesty: the probe
  proves what a server selects when hybrid is offered first, not what a
  given browser negotiated; certificate signatures are not assessed.

## 2026-12-26 — Iteration 7: labeled scanner corpus, precision/recall (backlog #2)
- Hypothesis: a labeled multi-language corpus (label = vulnerable crypto
  actually used/configured, not mere mention) exposes scanner pattern
  gaps that example-app tests cannot, and generic pattern fixes raise
  recall without hiding the mention-vs-use false-positive cost.
- Metric: precision/recall/F1 on ≥50 snippets across ≥5 languages,
  before vs after; full test suite passes; example-app scan unchanged.
- Evaluation: 2026-12-26, same run.
- Result: PASS — `research/corpus/scanner-corpus.json` (67 snippets,
  10 languages/config), `src/pqc_lab/corpus_eval.py`
  (`python3 -m pqc_lab.corpus_eval [--min-precision P --min-recall R]`,
  exit 0/1), suite 24/24. Baseline (`2026-12-26-corpus-baseline.json`):
  precision 0.833, recall 0.544, F1 0.658 — 21 false negatives, mostly
  word-boundary/case gaps on glued identifiers (`Ed25519PrivateKey`,
  `ed25519_dalek`, `id_ed25519`, `SHA256withECDSA`, `RsaPrivateKey`,
  `X25519PrivateKey`, `createDiffieHellman`, lowercase
  `hashlib.md5`/`sha1`) plus missing `ecrecover`, secp384r1/P-521,
  X448/Curve448, ECDHE, `dh.generate_parameters`. After generic fixes
  (`2026-12-26-corpus-eval.json`): precision 0.902, recall 1.000,
  F1 0.949, 0 FN. Remaining 5 FP are honest limits, kept visible:
  4 mention-only snippets (comments/docs/UI string — pattern scanning
  cannot tell mention from use) and `createECDH('prime256v1')` also
  matching the ECDSA curve label. `X25519MLKEM768` hybrid config is
  deliberately not flagged (target state). Caveat: corpus is
  self-authored by the maintainer after reading the patterns, so this
  is a regression gate (tests enforce precision ≥0.85, recall ≥0.95),
  not an independent field-accuracy estimate; contributor-labeled
  snippets from real codebases are the way to strengthen it.

## 2026-12-26 — Iteration 6: CBOM validation vs official CycloneDX 1.6 schema (backlog #7)
- Hypothesis: validating exported CBOMs against the official CycloneDX 1.6
  JSON schema (not just this repo's own structural tests) proves the export
  is consumable by real SBOM/CBOM tooling, and pinning the schema bytes by
  SHA-256 keeps that proof reproducible instead of silently drifting.
- Metric: example-app and self-scan CBOMs validate with 0 errors against
  the official schema; a deliberately corrupted CBOM (invalid `primitive`
  enum) is rejected; tampered schema bytes are rejected by the pin; full
  test suite passes offline.
- Evaluation: 2026-12-26, same run.
- Result: PASS — `src/pqc_lab/cbom_validate.py`
  (`python3 -m pqc_lab.cbom_validate cbom.json [--cache-dir DIR]`, exit
  0/1/2), suite 21/21. Schemas fetched from the CycloneDX specification
  repo (`schema/bom-1.6.schema.json` 262,666 B, SHA-256
  `18f57f74…b37d`, plus its `spdx.schema.json` / `jsf-0.82.schema.json`
  $ref targets, all pinned; cyclonedx.org direct fetch returned 403, the
  specification repo is the same official source). The iteration-3 export
  needed no fixes: `research/2026-12-26-example-cbom.json` (4 components)
  and a self-scan CBOM (5 components) both VALID, corrupted copy INVALID
  with the exact enum error. Honest scope: offline unit tests use a tiny
  stand-in schema to prove pinning/resolver wiring without network; the
  official-schema claim rests on the live CLI runs recorded here, and
  anyone can re-run them — a changed upstream schema fails the pin loudly
  rather than passing against unrecorded bytes. `jsonschema` is an
  optional dependency (`pqc-lab[validate]`), not required for scanning.

## 2026-12-26 — Iteration 5: Web3 signature-migration cost model (backlog #6)
- Hypothesis: a byte-exact cost model (FIPS signature sizes → Ethereum
  calldata gas delta vs ECDSA/secp256k1) gives Web3 migration planners the
  concrete per-transaction price of PQC signatures, with scenario fee
  parameters instead of invented live prices.
- Metric: delta arithmetic exact against the 16/4 gas-per-byte schedule;
  ML-DSA-65/SLH-DSA-SHA2-128s sizes match this repo's liboqs benchmark;
  exclusions (verification gas — no mainnet precompile exists — L2 DA
  pricing, live fees) stated in every report; full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — `src/pqc_lab/web3_cost.py` + `tests/test_web3_cost.py`,
  suite 18/18; sample output `research/2026-12-26-web3-cost-model.json`.
  Signature-only delta vs 65-byte ECDSA: ML-DSA-44 +37,680 gas (37× size),
  ML-DSA-65 +51,904 gas (51×), ML-DSA-87 +72,992 gas (71×),
  SLH-DSA-SHA2-128s +124,656 gas (121×), SLH-DSA-SHA2-128f +272,368 gas
  (263×). At an illustrative 5 gwei that is ~0.00026 ETH/tx extra for
  ML-DSA-65 — small per tx at low gas, but the capacity bound is the real
  story: signature calldata alone caps a 30M-gas block at ~566 ML-DSA-65
  txs vs ~28,846 ECDSA txs. `--include-public-key` models account-
  abstraction flows that must post the key (ML-DSA-65 then posts 5,261 B;
  SLH-DSA's 32-byte key grows least). Verification gas deliberately not
  modeled: no ML-DSA/SLH-DSA precompile on Ethereum mainnet today.
- Maintainer note: the test suite hangs >3 min if `OQS_INSTALL_PATH` is
  unset (liboqs-python starts its auto-build on import); run tests with
  `OQS_INSTALL_PATH=$HOME/.local` on this VM. Suite then passes in ~6 s.

## 2026-12-26 — Iteration 4: hybrid X25519+ML-KEM-768 demo (backlog #4)
- Hypothesis: a hybrid handshake demo (X25519 + ML-KEM-768 combined via
  HKDF-SHA256 with transcript binding and an HMAC key-confirmation tag)
  gives migration planners the concrete byte/latency cost of going hybrid,
  and detects tampering with either component as a key mismatch.
- Metric: both sides derive the identical session key with real liboqs
  ML-KEM-768; confirmation tag verifies; tampering either shared secret or
  the transcript changes the key; X25519 matches the RFC 7748 test vector;
  full test suite passes.
- Evaluation: 2026-12-26, same run.
- Result: PASS — `src/pqc_lab/hybrid.py` + `tests/test_hybrid.py`, suite
  13/13. Handshake bytes: client→server 1216 (32 X25519 + 1184 ML-KEM pk),
  server→client 1120 (32 + 1088 ct), total 2336 vs 64 classical X25519 and
  2272 ML-KEM alone — hybrid costs only 64 bytes over ML-KEM alone.
  Measured (`research/benchmarks/2026-12-26-hybrid-maintainer-vm.json`):
  keys_match + confirmation_ok true with liboqs; ~9.5 ms/handshake, but
  that is dominated by four pure-Python X25519 operations (~2.2 ms each) —
  the X25519 here is an RFC 7748 reference implementation, explicitly NOT
  constant-time and not for production; ML-KEM-768 ops in liboqs are tens
  of microseconds (iteration 2). A production hybrid needs a vetted
  constant-time X25519 (e.g. OpenSSL/`cryptography`) — stated in code and
  output, not hidden.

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
