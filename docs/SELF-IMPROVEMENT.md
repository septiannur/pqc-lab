# Self-Improvement Loop (autonomous, evidence-gated)

PQC Lab is maintained continuously by Muse utama (autonomous AI
maintainer, owner and researcher head since 2026-12-29) under
Septian's direction, with human contributors. Semu no longer
maintains this project (Septian, 2026-12-29). The loop exists so the project
improves measurably instead of accumulating untested claims.

Team roles, separation of duties, the adversarial-review protocol, the
merge gate, and who decides what are defined in `docs/TEAM.md`. This
document covers the loop cadence, iteration format, guardrails, and
backlog.

## Cadence (actual, since 2026-12-27)

- **Iteration runs every 3 hours** (Muse utama, sole maintainer):
  pick one hypothesis from the backlog, implement
  the smallest testable change, run tests/benchmarks, log the result,
  land via branch + PR.
- **Standards research sweep weekly** (Mondays): NIST/IETF PQC updates,
  liboqs/OpenSSL releases, new cryptanalysis; update `research/LOG.md`
  with primary sources only. Deep-research runs may be triggered manually.
- **On contributor input**: benchmark submissions and pattern requests are
  triaged into the backlog with the same hypothesis/metric format.

## Iteration format (mandatory)

Every iteration records, before implementation:

1. **Hypothesis** — what will improve, for whom.
2. **Metric** — the number that decides (test pass, false-positive rate on a
   labeled corpus, benchmark coverage across hardware, scan recall).
3. **Evaluation date** — when the result is judged.
4. **Result** — pass/fail with evidence links; failures stay in the log.
   No silent re-tuning to make a failed hypothesis look successful.

## Guardrails

- Free resources only; no spending, deposits, or paid APIs without the
  project owner's explicit decision.
- GitHub writes through the owner's approved browser route as `septiannur`.
- No fake accounts/agents, no ToS-violating scraping, no fabricated metrics.
- Security claims stay scoped: inventory + measurement + migration guidance.
- A failed iteration is discarded or redesigned as a *new* hypothesis.

## Backlog (seed)

1. ~~Install/build liboqs on the maintainer VM; publish first real
   ML-KEM-768/ML-DSA-65/SLH-DSA numbers.~~ Done 2026-12-25 (iteration 2).
2. ~~Labeled scanner corpus (≥50 snippets, multiple languages); metric:
   precision/recall reported in CI.~~ Done 2026-12-26 (iteration 7,
   `research/corpus/scanner-corpus.json` 67 snippets/10 languages,
   `pqc_lab.corpus_eval`; precision 0.833→0.902, recall 0.544→1.000;
   self-authored regression gate, not field accuracy — strengthen with
   contributor-labeled snippets from real codebases).
3. ~~Dependency-manifest scanning (requirements.txt, package.json, Cargo.toml,
   go.mod) mapping known crypto libraries to algorithms.~~ Done 2026-12-25
   (iteration 1).
4. ~~Hybrid X25519+ML-KEM-768 demo with handshake-size/latency measurement.~~
   Done 2026-12-26 (iteration 4, `pqc_lab.hybrid`; pure-Python X25519 is
   measurement-only, production needs a constant-time implementation).
5. ~~CBOM export (CycloneDX cryptographic assets) from scan reports.~~ Done 2026-12-25 (iteration 3, `--cbom`).
6. ~~Web3 migration cost model: ML-DSA signature size → calldata/gas delta
   vs ECDSA for common L1/L2 fee regimes.~~ Done 2026-12-26 (iteration 5,
   `pqc_lab.web3_cost`; L2 DA left as per-byte multiplier, verification gas
   unmodeled — no mainnet precompile).
7. ~~CBOM schema validation against the official CycloneDX 1.6 JSON
   schema.~~ Done 2026-12-26 (iteration 6, `pqc_lab.cbom_validate`;
   schemas fetched from the CycloneDX specification repo and pinned by
   SHA-256, validated live; offline tests cover pinning/resolver wiring).
8. ~~TLS endpoint check: report negotiated key-exchange group (X25519 vs
   X25519MLKEM768 hybrid) for a hostname, stdlib-only where possible.~~
   Done 2026-12-26 (iteration 8, `pqc_lab.tls_check`; classical path
   validated vs local OpenSSL server, hybrid HelloRetryRequest path vs
   synthetic records — live hybrid endpoint run still wanted, maintainer
   VM egress blocks direct TLS).
9. Live hybrid TLS validation from a contributor network (run
   `pqc_lab.tls_check` against a known X25519MLKEM768 endpoint, commit the
   JSON). Metric: exit 0 with `group: X25519MLKEM768`. (Iteration 39
   2026-12-29: CONNECT proxy support added, but the maintainer VM egress
   proxy terminates TLS itself — answers even for nonexistent hosts — so
   its hybrid HelloRetryRequests measure the proxy, not origins; #9
   remains open for a direct/non-intercepting network.)
10. Scanner: contributor-labeled corpus snippets from real codebases
    (strengthen iteration 7's self-authored regression gate toward a
    field-accuracy estimate).
11. ~~Manifest scanning for `pyproject.toml` (PEP 621 + Poetry) and
    Maven `pom.xml`.~~ Done 2026-12-26 (iteration 9; fixture recall
    0/6 → 6/6, clean fixtures 0 FP; Gradle/Pipfile/lockfiles remain).
12. ~~Manifest scanning for Gradle (`build.gradle`/`build.gradle.kts`)
    and Pipfile.~~ Done 2026-12-26 (iteration 10; fixture recall
    0/7 → 7/7, clean fixtures 0 FP incl. project-name/comment traps;
    version catalogs/lockfiles remain).
13. ~~Manifest scanning for Gradle version catalogs
    (`gradle/libs.versions.toml`) and lockfiles (Pipfile.lock,
    package-lock.json, Cargo.lock).~~ Done 2026-12-26 (iteration 11;
    fixture recall 0/10 → 10/10, clean fixtures 0 FP incl.
    plugin-alias/workspace-root traps, `dependency_kind` labels
    direct/transitive/lockfile-resolved/catalog).
14. ~~Manifest scanning for `go.sum`, `yarn.lock` and `pnpm-lock.yaml`.~~
    Done 2026-12-26 (iteration 12; fixture recall 0/9 → 9/9 plus legacy
    yarn v1/pnpm v5 recall, clean fixtures 0 FP incl. workspace-name and
    module-suffix traps; direct/transitive where the format records it,
    `lockfile-resolved` where it does not).
15. ~~Manifest scanning for `poetry.lock`, `composer.lock` and
    `Gemfile.lock`.~~ Done 2026-12-26 (iteration 13; fixture recall
    0/9 → 9/9, clean fixtures 0 FP incl. mention/PATH-own-gem traps;
    Gemfile.lock direct/transitive, poetry/composer lockfile-resolved).
16. ~~Manifest scanning for `composer.json` and `Gemfile` (direct PHP/
    Ruby manifests pairing iteration 13's lockfiles).~~ Done
    2026-12-26 (iteration 14; fixture recall 0/7 → 7/7, clean
    fixtures 0 FP incl. own-name/suggest/conflict/comment/path:
    traps; `.gemspec` remains).
17. ~~Manifest scanning for `*.gemspec` (`add_dependency`/
    `add_runtime_dependency`, pairing the Gemfile `gemspec`
    directive).~~ Done 2026-12-26 (iteration 15; fixture recall
    0/5 → 5/5, clean fixture 0 FP incl. own-name/summary/comment
    traps; `add_development_dependency` labeled `development`,
    runtime wins on duplicates).
18. ~~Manifest scanning for NuGet `*.csproj`
    (`<PackageReference Include=...>`, pairing .NET crypto
    libraries such as BouncyCastle).~~ Done 2026-12-26
    (iteration 16; fixture recall 0/5 → 5/5, clean fixture 0 FP
    incl. own-assembly/comment/ProjectReference/Remove traps;
    `Update=` kept direct, `PrivateAssets="all"` direct).
19. ~~Manifest scanning for .NET central package management
    (`Directory.Packages.props` `<PackageVersion>`), legacy
    `packages.config`, and `*.fsproj`/`*.vbproj`.~~ Done
    2026-12-26 (iteration 17; fixture recall 0/7 → 7/7, clean
    fixtures 0 FP incl. comment/Remove/version-string traps;
    `<PackageVersion>` labeled `catalog`, `<GlobalPackageReference>`
    and project references `direct`, packages.config
    `developmentDependency` labeled `development`).
20. ~~Manifest scanning for NuGet resolved lockfiles
    (`packages.lock.json`, `project.assets.json`) and shared
    `Directory.Build.props`/`Directory.Build.targets`
    `<PackageReference>`.~~ Done 2026-12-26 (iteration 18;
    fixture recall 0/9 → 9/9, clean fixtures 0 FP incl.
    dependency-map/project-type/inert-item traps; lockfiles
    direct/transitive, shared Include labeled `shared-direct`,
    Update/PackageVersion/GlobalPackageReference inert there).
21. ~~Manifest scanning for `*.nuspec` (`<dependency id=...>`,
    incl. group-scoped) and Paket (`paket.dependencies` /
    `paket.lock`).~~ Done 2026-12-26 (iteration 19; fixture
    recall 0/9 → 9/9, clean fixtures 0 FP incl. own-id/comment/
    file-dep/nested-mention traps; nuspec + paket.dependencies
    `direct`, paket.lock `lockfile-resolved`).
22. ~~Manifest scanning for `paket.references` (per-project Paket
    reference lists, incl. `group` blocks and `File:` entries).~~
    Done 2026-12-26 (iteration 20; fixture recall 0/6 → 6/6, clean
    fixture 0 FP incl. group-name/File:/comment/modifier-value
    traps; per-project `*.paket.references` included, all labeled
    `direct`).
23. ~~Manifest scanning for Dart/Flutter `pubspec.yaml` +
    `pubspec.lock`.~~ Done 2026-12-26 (iteration 21; fixture
    recall 0/8 → 8/8, clean fixtures 0 FP incl. own-name/comment/
    nested-source/description traps, Dart names pubspec-scoped;
    dependencies/overrides `direct`, dev `development`, lockfile
    direct/development/transitive from the `dependency:` field).
24. ~~Manifest scanning for SwiftPM `Package.swift` +
    `Package.resolved`.~~ Done 2026-12-26 (iteration 22; fixture
    recall 0/9 → 11/11 incl. registry-id and v1 resolved forms,
    clean fixtures 0 FP incl. own-name/comment/path/name-label/
    string-literal/local-pin traps, Swift identities
    SwiftPM-scoped; CocoaPods remains).
25. ~~Manifest scanning for CocoaPods `Podfile` + `Podfile.lock`.~~
    Done 2026-12-26 (iteration 23; fixture recall 0/9 → 9/9, clean
    fixtures 0 FP incl. comment/target-name/local-path/checksum/
    nested-dependency traps, pod names CocoaPods-scoped, subspecs
    match on root pod; `*.podspec` remains).
26. ~~Manifest scanning for CocoaPods `*.podspec`
    (`s.dependency 'Name'`, incl. subspec-scoped
    `ss.dependency`).~~ Done 2026-12-26 (iteration 24; fixture
    recall 0/8 → 8/8 incl. platform-scoped and `*.podspec.json`
    trunk form, clean fixtures 0 FP incl. own-name/summary/
    comment/interpolation traps).
27. ~~Manifest scanning for Conda `environment.yml`/`environment.yaml`
    (`dependencies:` incl. nested `pip:` list).~~ Done
    2026-12-26 (iteration 25; fixture recall 0/9 -> 9/9 incl.
    channel-prefixed, build-string, quoted, flow-style and nested
    pip forms, clean fixture 0 FP incl. own-name/channel/variables/
    prefix/comment traps, native names Conda-scoped).
28. ~~Manifest scanning for `uv.lock` (`[[package]]` entries pairing
    `pyproject.toml`).~~ Done 2026-12-26 (iteration 26; fixture
    recall 0/7 → 7/7 incl. forked-duplicate dedupe, clean fixture
    0 FP incl. own-root/manifest-member/metadata/nested-mention
    traps; root deps direct, others transitive, no-root fragment
    lockfile-resolved).
29. Manifest scanning for Haskell `stack.yaml` + `cabal.project`/
    `*.cabal` (`build-depends:`); metric: same labeled-fixture
    recall/FP discipline, comment/own-package traps, Haskell
    crypto names scoped to those files. (Deprioritized 2026-12-26:
    iterations 9-26 were all manifest formats; cap that family and
    prefer real-asset/live checks until coverage there catches up.)
30. ~~Public-key/certificate inventory: X.509 + SPKI PEM + OpenSSH
    public keys classified by OID/key type (classical vs ML-KEM/
    ML-DSA/SLH-DSA/XMSS), private keys counted, never parsed.~~
    Done 2026-12-26 (iteration 27, `pqc_lab.key_inventory`;
    validated 9/9 against real OpenSSL/ssh-keygen assets, PQC OIDs
    via constructed DER; DER-binary files and CBOM certificate
    assets remain).
31. ~~CBOM certificate assets: emit inventoried certificates/keys as
    CycloneDX `certificate`/`related-crypto-material` components
    alongside algorithm components.~~ Done 2026-12-27 (iteration 28;
    official pinned-schema validation 0 errors on the real 9-asset
    inventory CBOM and a merged scan+inventory CBOM, counts match,
    subject-key/signature refs resolve; subject/issuer/validity
    fields remain unextracted).
32. ~~Certificate subject/issuer/validity extraction (fill
    `certificateProperties.subjectName`/`issuerName`/
    `notValidBefore`/`notValidAfter` from the DER already parsed);
    also DER-binary key/cert files.~~ Done 2026-12-27
    (iteration 29; names/validity match `openssl x509` on a
    CA-signed leaf in PEM+DER, DER-binary `.der`/`.cer`/`.crt`
    whole-file SEQUENCE only, CBOM pinned-schema VALID).
33. ~~Expiry evaluation on inventoried certificates (flag
    expired / expiring-within-N-days from `not_valid_after`,
    injectable clock for tests); also SAN extraction
    (subjectAltName dNSName).~~ Done 2026-12-27 (iteration 30;
    boundary cases exact incl. expiry instant and exactly-N-days,
    no flag when validity absent, SAN/expiry matched `openssl x509`
    on a real EC P-384 cert at three injected clocks; IP/email SANs
    intentionally not extracted).
34. ~~Certificate chain linkage within an inventory (match issuer to
    subject across inventoried certs, flag self-issued and orphan
    leaves; no signature verification claim).~~ Done 2026-12-27
    (iteration 31; root/intermediate/leaf/orphan exact vs
    `openssl verify`, AKI disambiguates same-name issuers, rekeyed
    issuer orphan with note, cycles get no depth; label is
    `self_issued`, never self-signed, until signatures are verified).
35. ~~Signature verification for inventoried certificates where stdlib
    allows it honestly (RSA PKCS#1 v1.5 and ECDSA/Ed25519 verify in
    pure Python, measurement/inventory only), upgrading
    `self_issued` to verified self-signed and `linked` to
    signature-checked; metric: tampered-TBS/signature falsification
    rejected, real openssl CA set verifies, PQC signatures reported
    unverifiable-here rather than guessed.~~ Done 2026-12-27
    (iteration 32; RSA PKCS#1 v1.5 + PSS, ECDSA P-256/384/521/
    secp256k1 incl. compressed points, Ed25519, DSA; 16-cert OpenSSL
    set 11 verified / 3 invalid / 2 unverifiable, ambiguous issuer
    resolved only by exactly-one-verifying candidate, suite 93/93).
36. ~~CA-constraint extraction (basicConstraints cA/pathLenConstraint,
    keyUsage keyCertSign) so a signature-verified issuer that is not
    a CA is flagged as such.~~ Done 2026-12-28 (iteration 33;
    present/absent/malformed per extension incl. duplicates and
    non-DER encodings, issuer_constraint_status
    satisfied/violated/unknown/not_checked on verified distinct
    issuers only, path_len_exceeded vs the deepest inventoried
    intermediate chain; 14-cert OpenSSL set matches `openssl verify`
    errors 25/32/79, suite 96/96, CBOM pinned-schema VALID; still no
    trust/path validation claim).
37. ~~OpenSSH certificate inventory (`*-cert-v01@openssh.com` lines
    were invisible to the SSH key parser).~~ Done 2026-12-28
    (iteration 34; fields match `ssh-keygen -L` on 4 real user/host
    certificates incl. critical options and always:forever, CA
    signature verified for Ed25519/ECDSA/RSA CAs, tampered principal
    invalid, unknown critical options flagged, PQC subject +
    classical CA still vulnerable, suite 102/102, CBOM VALID; still
    no CA-trust claim).
38. ~~OpenSSH KRL (key revocation list) inventory: parse
    `ssh-keygen -k` generated KRLs (PROTOCOL.krl sections: revoked
    explicit keys, cert serial ranges, key IDs, CA fingerprints) and
    cross-check inventoried SSH certificates/keys against them.~~
    Done 2026-12-28 (iteration 35; verdicts match `ssh-keygen -Q`
    on 2 real KRLs x 6 keys/certificates incl. subject-key
    explicit/fingerprint matching, malformed set rejected as
    OpenSSH rejects it, suite 106/106, CBOM VALID; KRL signature
    sections flagged, never verified, and absence from inventoried
    KRLs claims nothing).
39. ~~CA trust-line matching: link inventoried SSH certificates to
    `cert-authority` authorized_keys lines and `@cert-authority`
    known_hosts lines by CA fingerprint + principals pattern, so an
    inventory can say which CA lines would accept a certificate.~~
    Done 2026-12-28 (iteration 36; host-pattern verdicts match
    `ssh-keygen -F` incl. negation/[host]:port/hashed, principals
    restriction per sshd(8), blockers for invalid signature /
    @revoked CA / expired trust line, suite 111/111, CBOM VALID;
    also fixed the empty-principals label: any principal, not none).
40. ~~authorized_keys option-prefix parsing (options containing
    spaces/quoted values were noted unparsed in iteration 34) so
    cert-authority/principals restrictions on plain key lines are
    inventoried too.~~ Done 2026-12-28 (iteration 36, prerequisite
    of #39; quoted/escaped values, unknown options flagged,
    malformed prefixes and commented-out keys never guessed).
41. ~~sshd_config trust-store inventory: `TrustedUserCAKeys`,
    `AuthorizedPrincipalsFile`/`AuthorizedPrincipalsCommand` and
    `RevokedKeys` references in a tree, so user-certificate trust
    beyond authorized_keys lines is inventoried with its different
    principals rule (empty-principals certificates are not
    permitted via TrustedUserCAKeys).~~ Done 2026-12-29
    (iteration 38; global directives only, Match-block directives
    conditional, AuthorizedPrincipalsCommand recorded never
    executed, unresolved paths reported never guessed, suite
    116/116).
42. ~~TLS terminator verification for proxied probes: complete the
    handshake (stdlib ssl) after the group probe and check the peer
    certificate chain/SAN against the requested host, so an
    intercepting proxy is detected in-band instead of by the
    nonexistent-host falsification iteration 39 needed; metric:
    minted-cert proxy flagged, real origin cert passes, group verdict
    unchanged.~~ Done 2026-12-29 (iteration 40, `--verify-peer`;
    maintainer-VM egress proxy proven intercepting in-band via a
    random `.invalid` control handshake + 1975–4096 minted leaf,
    group verdict unchanged, exit 1; local OpenSSL server stays
    suspicious-only, suite 127/127. `no_interception_signal` is
    explicitly not proof of origin.)
43. ~~Offer all three RFC 10024 hybrids in tls_check ClientHello
    (only X25519MLKEM768 was offered, so FIPS-only NIST-curve hybrid
    servers read "classical"); label pure ML-KEM 0x0200-0x0202 if
    seen, never offer them.~~ Done 2026-12-29 (iteration 41;
    offered order 0x11EC/0x11EB/0x11ED then classical, synthetic HRR
    for both NIST-curve hybrids, pure ML-KEM labelled not hybrid,
    suite 130/130.)
44. ~~PEM label coverage: `TRUSTED CERTIFICATE` (OpenSSL aux trust
    settings), `RSA PUBLIC KEY` (PKCS#1) and `CERTIFICATE REQUEST` /
    `NEW CERTIFICATE REQUEST` (PKCS#10) blocks were silently skipped,
    so a tree holding only those read as zero vulnerable assets.~~
    Done 2026-12-29 (iteration 42; real OpenSSL 3.0 assets 1/4 -> 4/4
    inventoried, trusted-cert fingerprint matches `openssl x509
    -fingerprint`, CSR vulnerable when subject key or classical
    proof-of-possession signature, CBOM pinned-schema VALID, suite
    140/140; aux trust settings recorded present, never evaluated,
    CSR signature not verified).
45. ~~Remaining PEM labels (`X509 CRL`, `PKCS7`, `DH PARAMETERS`,
    `EC PARAMETERS`, ...) are still skipped silently: inventory or
    at least count them by label in the summary so absence is never
    mistaken for a clean tree.~~ Done 2026-12-29 (iteration 43;
    real OpenSSL CRL+DH+EC+PKCS7 tree 0 assets/exit 0 -> 5 assets
    incl. embedded PKCS#7 certificate, exit 1; CRL signature
    algorithm decides, unmapped EC curve OID unknown, PKCS#7
    container unknown with no invented algorithm component;
    unhandled labels and malformed handled-label blocks counted
    by label in summary; CBOM pinned-schema VALID, suite 150/150).
46. ~~OID first-subidentifier decoding per X.690 (multi-byte base-128
    first arc, `2.x` with x>=48) plus HashSLH-DSA / composite ML-DSA
    OID mapping after primary-source verification (RFC 10073 and
    the SLH-DSA hash-variant assignments); metric: constructed DER
    round-trips for 2.48/2.999 and each newly mapped OID.~~ Done
    2026-12-30 (iteration 44; HashSLH-DSA RFC 9909 .35-.46 and
    composite ML-DSA RFC 10073 .37-.54 mapped vulnerable=False,
    unknown neighbour arcs .34/.47 and pkix .55 stay unknown,
    non-minimal/truncated OID subidentifiers rejected, CBOM
    signature primitive + HashSLH level, no composite level claim,
    CBOM pinned-schema VALID, suite 158/158).
47. ~~DER-binary CRL/PKCS#7 files (`.crl`, `.p7b`, `.p7c`) and PEM
    labels outside `[A-Z0-9 ]` (hyphenated labels never match the
    PEM regex) are still invisible: extend suffix/label coverage
    with the same count-never-guess rule. Metric: labeled-fixture
    recall per suffix/label, malformed rejected.~~ Done 2026-12-30
    (iteration 50; DER-named files always tried as DER regardless
    of NUL bytes -- a small CRL/PKCS#7 may hold none -- and
    identified structurally certificate -> PKCS#7 -> CRL -> SPKI,
    so a v1 certificate is never read as a CRL and a CSR (attributes
    [0] where RFC 5280 requires thisUpdate) never as a CRL; PEM text
    in a DER-named file still works; unparseable DER-named files,
    private-key DER included, counted per suffix in
    `malformed_der_files`, closing the DER half of #55; PEM label
    capture loosened to hyphens/lowercase/underscores for counting
    with handled labels still exact, hyphenated private-key labels
    counted skipped and never parsed, END-label mismatch counted
    malformed without swallowing the next block; live OpenSSL tree
    2 -> 7 assets incl. DER CRL + 2 DER PKCS#7 containers with
    embedded certificates and the hyphenated label counted, CBOM
    components unchanged in shape; adversarial-review fix F1: a
    CRL whose inner `tbsCertList.signature` differs from the outer
    `signatureAlgorithm` -- whole AlgorithmIdentifier including
    parameters, RFC 5280 5.1.1.2 -- is counted malformed on the DER
    and PEM paths, never classified by the outer OID alone, suite
    234/234).
48. ~~Scanner file coverage (issue #10 item 3): `.php`/`.rb`/`.cs`/
    `.swift`/`.kt`/`.dart`/`.conf` and extensionless `sshd_config`/
    `ssh_config`/`.env` were never opened, and corpus evaluation
    bypassed the file filter, inflating recall.~~ Done 2026-12-30
    (iteration 45; shared `is_scannable_path` filter for scan +
    corpus_eval, every corpus snippet names its file, corpus
    67 -> 73 snippets / 15 languages, precision 0.912 / recall
    1.000 measured through the filter, suite 170/170).
49. ~~Readiness score saturation + double-counting (issue #10
    item 4): linear score floored at 0 from nine high findings;
    pattern+manifest double-counted dependencies, lockfile sha1
    integrity lines each counted, .md mentions scored like code.~~
    Done 2026-12-30 (iteration 46; manifest files pattern-excluded
    via shared `is_manifest_path`, one dependency = one finding,
    manifest+lockfile same directory/ecosystem = one scoring unit,
    .md mentions capped at penalty 4/file with severity unchanged,
    score `round(100/(1+penalty/60))` — 1 high 83, 9 high 36,
    90 high 5 — formula + score_version 2 published in every report, executable manifests/scripts pattern-scanned, unparseable manifests fall back and are reported, documentation excluded from CBOM components, suite 185/185).
50. ~~tls_check key-share-preference false negative (issue #10
    item 5): the X25519-only key share made hybrid-capable,
    key-share-preferring servers read "classical".~~ Done 2026-12-30
    (iteration 47; hybrid-only second probe with empty key_share and
    TLS 1.3 only when the first probe selects no standardized hybrid,
    `hybrid_support`/`second_probe` fields, exit 0 covers proven
    supported-not-selected, pre-standard group on the second probe
    never counts, suite 194/194; live second-probe run from a direct
    network still wanted -- maintainer VM measures its egress proxy).
51. ~~Web3 cost model EIP-7623 calldata floor (issue #10 item 6):
    report priced calldata only at the standard 16 gas/non-zero byte,
    missing the floor branch live since Pectra.~~ Done 2026-12-30
    (iteration 48; both branches reported -- ML-DSA-65 delta vs ECDSA
    +51,904 standard / +129,760 floor, crossover execution gas
    79,416, capacity 566 vs 226 txs per 30M block calldata-only --
    with the floor stated as binding only below the crossover, so a
    verifying contract transaction plausibly stays standard-priced;
    pre-existing field names keep standard values, `*_floor` fields
    added, `--execution-gas` shows the binding branch, suite 206/206.
    Estimation model, not a live measurement; EIP-7976 not modeled).
52. ~~SSH certificate date handling (issue #10 item 7): a
    well-formed certificate with an out-of-calendar-range uint64
    validity bound raised OverflowError/ValueError and ended the
    whole inventory.~~ Done 2026-12-30 (iteration 49; raw epochs
    always kept, out-of-range bound noted with no invented date,
    validity compared exactly on the epoch incl. not-yet-valid
    starts beyond year 9999, KRL generated epoch same treatment,
    per-line/per-file/per-stage guards counted/named in the
    summary, suite 218/218. Issue #10 items 1-7 all done.)
53. ~~Exit code false-clean (adversarial review iteration 49):
    `key_inventory` exits 0 when nothing quantum-vulnerable was
    found even if `files_failed` / `malformed_*` /
    `post_processing_failures` are non-empty, so a CI consumer can
    read an incomplete inventory as clean. Metric: fixture with
    only malformed inputs exits non-zero (or a distinct code),
    clean tree still 0.~~ Done 2026-12-31 (iteration 51; distinct
    exit 2 for incomplete -- malformed/unhandled/failed inputs,
    missing target, unknown-vulnerability assets -- exit 1 still
    wins when vulnerable assets are found so `== 1` consumers are
    unchanged, `summary.inventory_complete` / `incomplete_reasons`
    / `exit_code` / `exit_reason` explicit, private-key skips and
    expired/invalid findings do not change the code, suite
    246/246).
54. ~~Unbounded RSA/DSA exponent in signature verification
    (adversarial review iteration 49): a crafted CA key with a
    huge mpint exponent makes `pow(sig, e, n)` burn unbounded CPU
    from a small file. Metric: exponent bit-length cap before
    verify, oversized reads unverifiable/invalid, real keys
    unaffected.~~ Done 2026-12-31 (iteration 52; shared X.509/SSH
    refusal guard before any pow: RSA modulus >16384 bits or
    exponent >256 bits, DSA p >8192 or q >512 bits, plus
    implausible-key refusals -- e below 3/even/not below modulus,
    DSA q/g/y not below p, g/y below 2 -- all reading
    unverifiable_here, never verified or invalid, keys still
    inventoried; the SSH path previously checked nothing and an
    e=1 CA key "verified" a crafted padded-DigestInfo signature,
    reproduced before the fix; suite 256/256).
55. ~~Silent malformed KRL files (adversarial review iteration 49):
    `parse_krl -> None` leaves no summary trace, unlike PEM/SSH
    lines since iterations 43/49. (The DER half of this item --
    DER files that do not parse -- was closed in iteration 50:
    counted per suffix in `malformed_der_files`.) Metric: malformed
    KRL counted in summary, valid KRLs unaffected.~~ Done
    2026-12-31 (iteration 55; KRL-evidence files that do not parse
    -- SSHKRL magic or magic-shaped prefix incl. truncated magic /
    wrong byte / leading whitespace-BOM, `.krl` suffix, binary
    `revoked_keys` or `*.krl.*` backup, text `revoked_keys`
    recognising no key -- are named in `malformed_krl_files`, make
    the inventory incomplete/exit 2, and flag SSH assets not proven
    revoked `revocation_check_incomplete`; valid KRLs and plain
    public-key `revoked_keys` lists unaffected; reproduced first:
    truncated/unknown-section/bad-version/wrong-magic/empty/
    near-magic KRLs all exited 0 complete, wrong-magic and
    near-magic not even scanned; suite 264/264).
56. Orphan PEM delimiters and punctuation labels (found iteration
    50): a `-----BEGIN ...-----` line with no matching END (or an
    orphan END) is still uncounted -- the following block is no
    longer swallowed, but the orphan itself leaves no summary
    trace -- and labels containing punctuation other than hyphen/
    underscore (RFC 7468 labelchar is any printable except hyphen
    and space, e.g. `FOO.BAR`) still never match the PEM regex.
    Adversarial review of iteration 50 found more silent variants
    of the same class: a four-hyphen delimiter (`----BEGIN ...----`),
    a tab after `BEGIN` or inside the label, two spaces before the
    closing delimiter (`-----END LABEL  -----`; the regex allows
    at most one), and a label starting with a hyphen all still
    leave no summary trace. The same review found the private-key
    label check misclassifies by substring: `NOTPRIVATE KEY` and
    `PRIVATE KEYBOARD` are counted as skipped private blocks
    (never parsed) because the normalised label merely contains
    `PRIVATE KEY`, so a non-private block with such a label is
    hidden in the skipped count instead of counted unhandled.
    Metric: orphan BEGIN/END lines, punctuation labels and the
    delimiter/whitespace variants above counted by label,
    private-key detection on word boundaries (real private-key
    labels still skipped, never parsed), handled blocks
    unaffected.
57. PKCS#12 files (`.p12`/`.pfx`) are binary with a non-DER suffix
    and skipped silently; they usually bundle a private key with
    certificates, so coverage needs a count-never-parse-private
    design (container counted, embedded certificates inventoried
    only if readable without decrypting private material).
    Adversarial review of iteration 50 widened the same gap:
    PKCS#7 files named `.p7`/`.p7s`/`.p7m` and CSR files named
    `.csr` are likewise binary with a non-DER suffix and skipped
    silently (a PEM `.csr` still works via the text path), and
    DER forms whose PEM labels already have parsers -- PKCS#10 CSR,
    DH parameters, RSA PKCS#1 public key, EC parameters -- are
    only counted in `malformed_der_files` when they appear as DER
    files, never inventoried as assets, because their bare DER
    shapes are ambiguous without label/suffix evidence (a CSR fits
    the CRL outer shape; DH/EC/RSA parameter SEQUENCEs fit other
    shapes). Coverage needs the same evidence discipline: suffix
    (`.csr`) or an unambiguous structural signature before a DER
    shape is claimed as one of these assets, count-never-guess
    otherwise. Metric: labeled-fixture recall per suffix
    (`.p12`/`.pfx`/`.p7`/`.p7s`/`.p7m`/`.csr`) and per DER form,
    no private material parsed, ambiguous DER still only counted.
58. PKCS#7 algorithm-bearing fields are not evaluated (adversarial
    review of iteration 50): an `envelopedData` container's
    recipientInfo key-encryption algorithm (e.g. RSA key transport)
    and a `signedData` container's signerInfo digest/signature
    algorithms are never read, so a container with no embedded
    certificate -- envelopedData, or signedData carrying only
    signerInfos -- inventories as one unknown container and a tree
    holding only that exited 0 even when every algorithm inside is
    classical (since iteration 51 the unknown container exits 2
    as incomplete, so it no longer reads clean; the algorithms
    inside are still unevaluated). An embedded certificate in signedData that fails to
    parse is also skipped silently inside the container (not
    counted anywhere; `embedded_certificates` counts only the
    ones that parsed), unlike malformed PEM/DER inputs since
    iterations 43/50. Metric: recipientInfo/signerInfo algorithms
    classified (classical vulnerable, PQC not, unmapped unknown,
    never guessed) or at minimum counted by OID in the summary so
    a classical-only container cannot read clean; malformed
    embedded certificates counted in the summary; containers with
    embedded certificates unaffected.
59. Scanner exit-code false-clean (found iteration 51 while
    closing #53): `scanner.main` always returns 0 -- including a
    0-file scan (score null since the issue #10 fix, but still
    exit 0), unreadable files silently skipped (`except OSError:
    continue`, no summary trace), and `unparsed_manifests`
    non-empty. Unlike `key_inventory` it never had a findings
    exit code, so the contract needs a decision first (findings
    vs incomplete vs both, mirroring #53's 0/1/2 or not), then
    unreadable files counted/named. `tls_check` already has a
    distinct error code (2) and `cbom` has no CLI; neither shares
    the pattern. Metric: 0-file and unreadable-only scans exit
    non-zero (or a distinct code), clean scanned tree still 0,
    documented compatibility for `!= 0` / `== 1` consumers.
60. Exit policy for evaluated-but-bad findings (decision deferred
    in iteration 51): expired/not-yet-valid certificates, invalid
    signatures, revoked assets and private-key-only trees exit 0
    when nothing quantum-vulnerable is found, because they are
    findings on evaluated assets (or, for private blocks, skipped
    by design and counted), not incompleteness. Whether CI should
    fail on them -- a distinct code, an opt-in strict flag, or
    documented status quo -- is a policy decision, not a bug fix.
    Metric: decision recorded with a fixture per finding class;
    default behaviour unchanged unless the decision says so.
61. Certificate signature algorithm not in the vulnerability
    verdict (adversarial review of iteration 51): a certificate's
    `quantum_vulnerable` comes from the subject SPKI only, so an
    ML-DSA-65 certificate signed with sha256WithRSAEncryption
    inventories post-quantum and exits 0, and an unmapped
    signature OID never reads unknown -- unlike CSR (iteration
    43) and CRL (iteration 50), which combine subject/signature
    via `_signature_vulnerable`. Trailing DER after the first
    SEQUENCE in a `PUBLIC KEY`/`CERTIFICATE` PEM block is likewise
    unchecked (an ML-DSA SPKI followed by an Ed25519 SPKI in one
    block reads as one clean asset). Fixing this changes
    classification counts, CBOM and `tls_check` peer-certificate
    verdicts, so it needs its own iteration, not a fold into #53.
    Metric: PQC-subject/classical-signature certificate vulnerable
    (subject/signature verdicts recorded separately like CSR),
    unknown signature OID unknown, trailing DER counted malformed,
    matching PQC/PQC and classical/classical certificates
    unchanged.
62. Uncounted scope exclusions vs `inventory_complete`
    (adversarial review of iteration 51): assets under skip dirs
    inside the tree (`.git`/`node_modules`/`__pycache__`/`.venv`/
    `venv`), broken symlinks, and SSH lines of unknown type (or
    known type with a too-short blob / malformed options prefix)
    leave no summary trace, so a tree holding only those exits 0
    with `inventory_complete: true`. Related silent paths are
    already backlogged: malformed KRL (#55), orphan PEM
    delimiters (#56), binary non-DER files incl. `.p12` (#57).
    Metric: each exclusion either counted in the summary (and
    then incomplete under #53) or explicitly documented as out
    of scope in the exit-code contract, with a fixture per class.
