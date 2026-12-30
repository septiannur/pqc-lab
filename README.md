# PQC Lab — Post-Quantum Readiness, in the Open

A global, open-source proof of concept for **post-quantum cryptography (PQC)
migration**: find quantum-vulnerable cryptography in real code, benchmark the
NIST-standardized replacements, and publish reproducible evidence anyone can
check. Built and continuously improved by an autonomous AI maintainer
(Muse utama, owner and researcher head since 2026-12-29, iterating
every 3 hours under Septian's direction) with human contributors
welcome at every step.

> There is no "quantum-proof forever" claim here. There is inventory,
> measurement, and migration — the work that actually reduces
> harvest-now-decrypt-later risk.

## Why

RSA, ECDSA/secp256k1, Ed25519, and classic Diffie-Hellman/ECDH fall to Shor's
algorithm on a cryptographically relevant quantum computer. Data encrypted
today can be harvested and decrypted later. NIST standardized the replacements:

- **ML-KEM** (FIPS 203) — key encapsulation, replaces RSA/DH key exchange
- **ML-DSA** (FIPS 204) — signatures, replaces ECDSA/Ed25519 for most uses
- **SLH-DSA** (FIPS 205) — hash-based signatures, conservative fallback

NIST IR 8547 (final, October 2026) sets the migration timeline: all
quantum-vulnerable algorithms — RSA, ECDSA/EdDSA signatures, and DH/ECDH
key establishment, at every key size — are **deprecated after 2030** and
**disallowed after 2035**. ML-KEM-768 is the recommended default key
encapsulation; HQC becomes approved only after its FIPS is published.

## What works today (v0)

### 1. Scanner — find quantum-vulnerable crypto

```bash
PYTHONPATH=src python3 -m pqc_lab.scanner examples/vulnerable-app --json report.json --md report.md --cbom cbom.json
```

Detects RSA, ECDSA (P-256/P-384/P-521/secp256k1), Ed25519, DH/ECDH (and legacy SHA-1/MD5)
patterns, emits JSON + Markdown reports and a triage readiness score
(100 = no vulnerable patterns found). The score is
`round(100 / (1 + penalty/60))` with
`penalty = 12*scored_high + 4*scored_medium + documentation_penalty`
(issue #10 item 4): diminishing returns, so nine high findings score
36 and ninety score 5 instead of both flooring at 0. Scoring units
are deduplicated — a manifest file is read by the manifest pass
only (one vulnerable dependency is exactly one finding, and
lockfile `"integrity": "sha1-..."` lines are not legacy-hash
findings), the same dependency in a manifest and its lockfile in
one directory/ecosystem is one unit, and `.md` mentions stay listed
at their algorithm's severity but add a capped penalty of 4 per
file instead of scoring like code. The weights are
maintainer-chosen constants, published in every report as
`score_formula`; the score is a triage ordering, not a percentage
migrated; scores from the old linear formula (`score_version` 1,
implicit) are not comparable with version 2, and PQC/`info`
findings give no credit against classical ones. Executable
manifests (`Package.swift`, `Gemfile`, `Podfile`, Gradle,
`*.gemspec`/`*.podspec`) are pattern-scanned as code as well as
manifest-parsed, `package.json`/`composer.json` scripts are
scanned, and a manifest that does not parse falls back to the
pattern pass and is reported in `unparsed_manifests` — exclusion
must not become false-clean. Remaining trade-off: crypto named in
a declarative manifest outside a dependency entry or script (a
`pyproject.toml` comment, a `package.json` description) is not
pattern-scanned, and `dependency_kind` (direct/dev/transitive) is
reported but not weighted. Documentation findings are excluded
from CBOM algorithm components (counted in CBOM metadata), since a
mention is not a cryptographic asset in use. The terminal summary and both
reports state `files_scanned`; a scan that read 0 files gets **no score**
(`readiness_score: null`, "not scored" in Markdown) rather than a
clean-looking 100. Snippets in reports mask long hex/base64 runs
(`[masked-hex:64chars]`) so a hard-coded key on a matching line is not
copied into a shareable report; shorter or split secrets can still slip
through, so skim reports of untrusted trees before sharing. Pattern
triage only — findings need human review; no findings does not prove
readiness.

It also scans dependency manifests (`requirements.txt`, `pyproject.toml`, `Pipfile`,
`package.json`, `Cargo.toml`, `go.mod`, Maven `pom.xml`, Gradle
`build.gradle`/`build.gradle.kts`, Gradle version catalogs
`*.versions.toml`, `composer.json`, `Gemfile`, `*.gemspec`, NuGet
`*.csproj`/`*.fsproj`/`*.vbproj`,
`Directory.Packages.props`, `Directory.Build.props`/`Directory.Build.targets`,
legacy `packages.config`, `*.nuspec`, Paket `paket.dependencies`/
`paket.references` (incl. per-project `*.paket.references`), Dart/Flutter
`pubspec.yaml`, SwiftPM `Package.swift`, CocoaPods `Podfile`/`*.podspec`/`*.podspec.json`, Conda `environment.yml`/`environment.yaml`, and lockfiles
`Pipfile.lock`/`package-lock.json`/
`Cargo.lock`/`go.sum`/`yarn.lock`/`pnpm-lock.yaml`/`poetry.lock`/`uv.lock`/
`composer.lock`/`Gemfile.lock`/`packages.lock.json`/`project.assets.json`/
`paket.lock`/`pubspec.lock`/`Package.resolved`/`Podfile.lock` —
findings carry a `dependency_kind` of
direct/transitive/lockfile-resolved/catalog/development/shared-direct)
and maps known crypto libraries (e.g. `rsa`,
`elliptic`, `ed25519-dalek`, `go-ethereum`) to the algorithms they
typically provide; known PQC libraries (`liboqs-python`, `pqcrypto`,
`@noble/post-quantum`) are reported as `info` findings with no score
deduction. Library presence does not prove which algorithm is used.

`--cbom` additionally exports a **CycloneDX 1.6 CBOM** (cryptographic bill
of materials, ECMA-424): one `cryptographic-asset` component per distinct
algorithm, every finding preserved as an `evidence.occurrences` file/line
entry, Shor-vulnerable families marked `nistQuantumSecurityLevel: 0`.
Certificates/public keys found in the same tree (section 6) are merged in
as `certificate` / `related-crypto-material` components referencing the
deduplicated algorithm components (exact PQC parameter sets carry their
NIST category, e.g. ML-DSA-65 = 3; unknown OIDs carry no level claim);
`key_inventory --cbom keys-cbom.json` exports the asset inventory alone.
Legacy-hash and generic library/PQC labels get no level claim — the scanner
does not know the parameter set actually used. Validate any exported CBOM
against the official CycloneDX 1.6 JSON schema (fetched from the CycloneDX
specification repo, pinned by SHA-256 so upstream changes fail loudly):

```bash
pip install jsonschema
PYTHONPATH=src python3 -m pqc_lab.cbom_validate cbom.json --cache-dir ~/.cache/pqc-lab-schemas
```

Scanner accuracy is measured, not asserted: a labeled corpus
(`research/corpus/scanner-corpus.json`, 73 snippets, 15 languages/config,
each naming its file so evaluation goes through the scanner's own file
filter — issue #10 item 3;
label = vulnerable crypto actually used, not mere mention) with a
precision/recall evaluator:

```bash
PYTHONPATH=src python3 -m pqc_lab.corpus_eval --min-precision 0.85 --min-recall 0.95
```

Iteration 7 measured precision 0.902 / recall 1.000 (baseline before
pattern fixes: 0.833 / 0.544); iteration 45, measured through the file
filter on the expanded corpus, precision 0.912 / recall 1.000. The corpus is maintainer-authored, so this
is a regression gate, not a field-accuracy claim; the remaining false
positives are mostly mention-only snippets (comments/docs) that pattern
scanning cannot distinguish from use. Labeled snippets from real codebases are a
welcome contribution.

### 2. Benchmark — measure the replacements honestly

```bash
PYTHONPATH=src python3 -m pqc_lab.benchmark
```

If `liboqs-python` (`oqs`) is installed, benchmarks ML-KEM-768, ML-DSA-65,
and SLH-DSA key/signature sizes and operations. If not, it measures a
stdlib baseline (SHA-256/HMAC), says so plainly, and prints the free install
path. **This project never fabricates PQC numbers.**

First real run (maintainer VM, 2026-12-25, liboqs minimal build —
see `research/benchmarks/2026-12-25-maintainer-vm.json`): ML-KEM-768
keygen ~33 µs / encap ~32 µs (pk 1184 B, ct 1088 B); ML-DSA-65 sign
~203 µs / verify ~58 µs (pk 1952 B, sig 3309 B); SLH-DSA-SHA2-128s
sign ~2.66 s / verify ~885 µs (pk 32 B, sig 7856 B). Single-VM
indicative numbers — submit your hardware's run via the issue template.

### 3. Hybrid handshake demo — what X25519+ML-KEM-768 costs

```bash
PYTHONPATH=src python3 -m pqc_lab.hybrid
```

Runs a full hybrid key exchange (X25519 + ML-KEM-768 via liboqs when
installed, combined with HKDF-SHA256, transcript binding, and an HMAC
key-confirmation tag). Measured handshake size: client→server 1216 B,
server→client 1120 B, total 2336 B — vs 64 B classical X25519 and 2272 B
ML-KEM-768 alone, so going hybrid costs only 64 bytes over ML-KEM alone.
The X25519 half is a pure-Python RFC 7748 reference: **not constant-time,
measurement/demo only**, never for production traffic.

### 4. Web3 cost model — what PQC signatures cost on-chain

```bash
PYTHONPATH=src python3 -m pqc_lab.web3_cost --gas-price-gwei 5
```

Byte-exact migration cost vs ECDSA/secp256k1 (65-byte signature), priced
under both Ethereum calldata regimes since
[EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) (Final, live in
Pectra since 2025-05-07): with `tokens = zero_bytes + 4×nonzero_bytes`,
`tx.gasUsed = 21000 + max(4×tokens + execution_gas, 10×tokens)`. The
standard branch charges 16 gas/non-zero byte; the floor branch charges
40, and binds only when execution gas (after refunds) is below
`6×tokens` — for a posted ML-DSA-65 signature (3309 B) that crossover is
79,416 gas. So ML-DSA-65 adds +51,904 calldata gas/tx (51× the bytes) in
a transaction that executes enough — plausibly one that verifies the
signature in a contract — but +129,760 in a data-posting transaction
that verifies nothing; SLH-DSA-SHA2-128s (7856 B) adds +124,656 /
+311,640. The report gives both prices and the crossover per scheme
rather than picking one; `--execution-gas N` shows which branch binds at
your measured execution gas. At low gas prices the per-tx delta is small
(~0.00026 ETH standard / ~0.00065 ETH floor at an illustrative 5 gwei
for ML-DSA-65); the binding constraint is block capacity — signature
calldata alone caps a 30M-gas block at ~566 ML-DSA-65 txs standard /
~226 floor-bound, vs ~28,846 / ~11,538 ECDSA (calldata-only upper
bounds; intrinsic and execution gas excluded, so real blocks fit
fewer). The model prices signature bytes as if posted in calldata
(contract wallets / account abstraction; a plain EOA signature is not
calldata). Gas/ETH prices are scenario parameters, never live claims —
this is an estimation model, not a live measurement; verification gas
is not modeled (no ML-DSA/SLH-DSA precompile on Ethereum mainnet
today), and L2 data-availability cost is left as `delta_bytes × your
rollup's per-byte fee`. `--include-public-key` models
account-abstraction flows that must post the public key too.

### 5. TLS endpoint check — does a server select hybrid key exchange?

```bash
PYTHONPATH=src python3 -m pqc_lab.tls_check www.cloudflare.com
# exit 0 = hybrid selected/requested OR proven supported-not-selected
# (JSON hybrid_support says which), 1 = classical/no proven support,
# 2 = probe error
PYTHONPATH=src python3 -m pqc_lab.tls_check www.cloudflare.com --verify-peer
# + terminator check: is the peer the origin or an intercepting proxy?
```

Stdlib-only wire probe: Python's `ssl` does not expose the negotiated
group and older OpenSSL cannot offer ML-KEM at all, so the probe sends a
TLS 1.3 ClientHello listing `X25519MLKEM768` (IANA `0x11EC`) first in
`supported_groups` with a key share only for classical X25519. A
hybrid-preferring server must then reveal itself with a HelloRetryRequest
naming `0x11EC`; a classical server's ServerHello `key_share` names the
group it actually selected. One record is read, no application data is
sent, and certificate signatures are not assessed. Iteration 8 validated
the classical path against a local OpenSSL 3.0 TLS 1.3 server (correctly
reported `x25519`, 32-byte share) and the hybrid HelloRetryRequest path
against synthetic RFC 8446-format records. Iteration 39 added HTTP
CONNECT proxy support (`https_proxy`/`NO_PROXY` honored like curl,
credentials never printed, `--no-proxy` to force direct) and live
validation caught a one-byte typo in the HelloRetryRequest random
constant that self-referential synthetic records had hidden — real
HelloRetryRequests were mislabeled `server_hello`. The maintainer VM's
egress proxy terminates TLS itself (it answers even for nonexistent
hosts with minted certificates), so its hybrid answers measure the
proxy, not the origins: a live hybrid endpoint run is still wanted from
contributor/direct networks, and probe output warns about intercepting
proxies explicitly. Iteration 40 added `--verify-peer` (backlog #42):
full handshakes on separate connections check the peer leaf certificate
(SAN vs host, validity vs the CA/B Forum public maximum for its
issuance date, chain vs the system store — which includes locally
installed roots, so a pass does not prove origin), and through a proxy
a random `.invalid` control host (RFC 2606/6761, guaranteed never to
resolve) is handshaked too: if that completes, interception is
*proven*, the group verdict is relabeled as the terminator's, and the
exit code is 1 even for a hybrid group. Live on the maintainer VM this
flags its own egress proxy (`intercepting_terminator_proven`, minted
401-byte leaf valid 1975–4096) while the hybrid group verdict itself
stays unchanged; a local OpenSSL server falsification stays merely
`suspicious_signals`, never "proven". Iteration 47 closed a false
negative (issue #10 item 5): some servers prefer the group whose key
share they actually received over `supported_groups` order
(draft-davidben-tls-key-share-prediction-00), so a hybrid-capable
server could answer X25519 merely because that was the share sent.
When the first probe does not select/request a standardized hybrid
(and does not alert), a second probe on a new connection sends a
hybrid-only ClientHello — TLS 1.3 only, only the RFC 10024 hybrids in
`supported_groups`, empty `key_share` vector (RFC 8446 §4.2.8) — and
a HelloRetryRequest naming a hybrid proves support the classical
share had masked. `group`/`post_quantum_hybrid` still describe the
first probe's selection; the new `hybrid_support` field
(`selected_or_requested` / `supported_not_selected` /
`not_supported` / `undetermined`) and `second_probe` detail carry the
support verdict, and exit 0 now means hybrid selected/requested *or*
proven supported-not-selected. `supported_not_selected` never claims
the first session was hybrid: it means a client sending a hybrid key
share should negotiate hybrid.

### 6. Key inventory — what public keys/certificates are actually here?

```bash
PYTHONPATH=src python3 -m pqc_lab.key_inventory /path/to/tree --json keys.json
# summary on stdout; exit codes below
```

Exit codes (iteration 51, backlog #53):

| Code | Meaning |
|---|---|
| 0 | No quantum-vulnerable asset found **and** the inventory is complete (`summary.inventory_complete: true`) |
| 1 | Quantum-vulnerable assets found (also when the inventory is additionally incomplete) |
| 2 | Nothing quantum-vulnerable found, but the inventory is incomplete — "clean" is unproven |
| 3 | Operational/usage error (bad `--now`, unwritable output, bad arguments); no inventory verdict |

Incomplete means some input was not evaluated or not classified:
`files_failed`, `malformed_pem_blocks`, `malformed_der_files`,
`malformed_ssh_lines`, `malformed_krl_files`,
`post_processing_failures` or `unhandled_pem_labels` non-empty, a missing target
(`target_not_found`), or assets whose quantum vulnerability is
unknown (an unmapped OID could be classical, so unknown never
reads as clean; `summary.unknown_algorithm_assets` counts these,
excluding non-key assets like sshd-config/KRL whose
`quantum_vulnerable: null` means not-applicable). `summary.incomplete_reasons` names the signals
and `summary.exit_reason` / `summary.exit_code` mirror the code,
so CI never has to guess. Compatibility: consumers checking
`!= 0` were and stay safe; consumers checking `== 1` for
"vulnerable" are unchanged, because a vulnerable tree still exits
1 even when also incomplete — the only change is that trees which
previously exited a false 0 now exit 2. Private-key blocks are
counted, never parsed, by design and do not by themselves make
the inventory incomplete; exit 0 makes no claim about a skipped
block's algorithm. Expired/not-yet-valid certificates and invalid
signatures are findings on evaluated assets and do not change
the exit code.

Stdlib-only DER/SSH parsing: X.509 certificates (subject/issuer names,
validity bounds + expiry status vs an injectable clock
`--now`/`--expiring-within-days`, dNSName subjectAltNames, SHA-256
fingerprint, subject/authority key identifiers, issuer linkage within
the inventory (self-signed / self-issued / linked / orphan / ambiguous,
chain depth), signature verification against the issuer key in pure
Python (RSA PKCS#1 v1.5 + RSA-PSS, ECDSA P-256/P-384/P-521/secp256k1,
Ed25519, DSA — `signature_status` verified / invalid /
unverifiable_here / not_checked; Ed448 and ML-DSA/SLH-DSA signatures
are unverifiable here, never guessed; RSA/DSA verification refuses
oversized or implausible keys before computing (RSA modulus over
16384 bits or exponent over 256 bits, DSA p over 8192 or q over 512
bits, exponent below 3/even/not below modulus, DSA q/g/y not below
p or g/y below 2 -- status unverifiable_here, never verified or
invalid, while the key itself is still inventoried as an asset; the
same guard covers SSH certificate CA keys, where an e=1 CA key
previously "verified" a crafted signature); a self-issued certificate is
only called self-signed when its signature verifies, and an ambiguous
issuer name is resolved only when exactly one candidate key verifies),
basicConstraints/keyUsage extraction (present / absent / malformed
per extension -- absent is never assumed CA, duplicates and non-DER
encodings are malformed) with an issuer-constraint flag on
signature-verified distinct issuers (`issuer_constraint_status`
satisfied / violated for a non-CA issuer or keyUsage without
keyCertSign / unknown when basicConstraints is absent / not_checked
for self-issued, orphan, ambiguous or invalid-signature cases) and
`path_len_exceeded` against the deepest inventoried intermediate
chain, subject algorithm + signature algorithm),
SubjectPublicKeyInfo PEM blocks, `TRUSTED CERTIFICATE` blocks
(auxiliary OpenSSL trust settings recorded present, never evaluated;
fingerprint over the certificate bytes only), PKCS#1
`RSA PUBLIC KEY` blocks, PKCS#10 `CERTIFICATE REQUEST` blocks
(vulnerable when the subject key or the classical
proof-of-possession signature is classical; the CSR signature is
not verified here), `X509 CRL` blocks (the CA signature algorithm
decides; the CRL signature is not verified here; the inner
`tbsCertList.signature` must equal the outer `signatureAlgorithm`
as a whole AlgorithmIdentifier including parameters -- RFC 5280
5.1.1.2 -- or the CRL is counted malformed, never classified by
the outer OID alone, so a classical inner signature cannot hide
behind a post-quantum outer claim), `DH PARAMETERS`
and `EC PARAMETERS` blocks (an unmapped EC curve OID stays
unknown), and `PKCS7` containers (embedded signedData certificates
inventoried as certificates, embedded CRLs counted not parsed,
signerInfos not evaluated). PEM labels without a parser --
hyphenated, lowercase and underscore labels included, since label
capture is looser than the handled-label match, which stays exact
(a lowercase `certificate` block is counted, not parsed) -- and
malformed handled-label blocks (including a block whose END label
differs from its BEGIN label, which never swallows the next block)
are counted by label in the summary
(`unhandled_pem_labels` / `malformed_pem_blocks`), never silently
dropped; hyphenated private-key labels (`PRIVATE-KEY`,
`private_key`, ...) are counted as skipped private blocks and
never parsed. SSH certificate/KRL epochs outside the representable
calendar range are kept as raw epochs (`valid_after_epoch` /
`valid_before_epoch` / `generated_epoch`) with a note and no
invented date, validity still compared exactly on the epoch; one
malformed SSH line, file or cross-asset stage cannot end the
inventory — each is counted/named in the summary
(`malformed_ssh_lines` / `files_failed` /
`post_processing_failures`). DER-binary
`.der`/`.cer`/`.crt`/`.crl`/`.p7b`/`.p7c` files (one whole-file
SEQUENCE only, identified structurally as certificate, PKCS#7
container with embedded certificates, CRL or SPKI in that order --
a v1 certificate is never read as a CRL, a CSR never as a CRL, and
no `pem_label` is invented for a DER file; PEM text in a DER-named
file still goes through the text path, and a DER-named file that
parses as nothing recognised, private-key DER included, is counted
per suffix in `malformed_der_files`), OpenSSH public-key lines
(`authorized_keys`, `*.pub`) and OpenSSH certificates
(`*-cert-v01@openssh.com`, incl. `@cert-authority` known_hosts lines:
user/host type, serial, key ID, principals, validity window,
critical options/extensions -- unknown critical options flagged,
since OpenSSH rejects those certificates -- CA fingerprint, and
signature verification against the embedded CA key for
RSA/ECDSA/Ed25519/DSA CAs; a post-quantum subject key certified by a
classical CA still counts quantum-vulnerable) and OpenSSH key
revocation lists (KRLs: certificate serial list/range/bitmap and
key-ID sections scoped by CA fingerprint -- an empty CA applies to
all CAs -- explicit-key and SHA1/SHA256 fingerprint sections,
extensions and signature sections flagged, never verified;
inventoried SSH keys/certificates are cross-checked against them
with `revocation_status` revoked / not_revoked_by_inventoried_krl /
not_checked, mirroring `ssh-keygen -Q` semantics including
explicit/fingerprint matching of a certificate's subject key; a
file with KRL evidence -- `SSHKRL` magic or a magic-shaped prefix
(truncated magic, wrong byte after `SSHKRL\n`, magic behind leading
whitespace/BOM), a `.krl` suffix, a binary `revoked_keys` name or
binary `*.krl.*` backup -- that does not parse as a KRL is named in
`summary.malformed_krl_files`, makes the inventory incomplete
(exit 2 when nothing vulnerable was found), and flags SSH assets
not proven revoked `revocation_check_incomplete`, since its
revocations are unknown; a text `revoked_keys` plain public-key
list (the other sshd RevokedKeys form) is inventoried as text, and
one recognising no key and not just comments/empty is counted
malformed the same way).
SSH key lines are parsed structurally (known_hosts
`@cert-authority`/`@revoked` markers with wildcard/negation/
`[host]:port`/hashed host patterns, authorized_keys option prefixes
with quoted values; unknown options flagged, malformed prefixes and
commented-out keys never guessed) and each OpenSSH certificate is
matched to CA trust lines in the same tree by CA fingerprint
(`trust_status` trusted / trusted_on_nonstandard_port /
trusted_but_blocked / ca_present_not_accepting / ca_revoked_marker /
no_ca_line_in_tree, with `principals=` restrictions and host-pattern
matching; a zero-length principals field is valid for any principal
of the certificate type, and no trust line in the tree claims
nothing about TrustedUserCAKeys or system known_hosts). Assets are
classified by
OID / key type as
quantum-vulnerable (RSA with modulus size, EC curves, Ed25519/Ed448,
X25519/X448, DSA, DH), post-quantum (ML-KEM, ML-DSA, SLH-DSA and
HashSLH-DSA pre-hash variants (RFC 9909 sigAlgs .35-.46) by their
NIST CSOR OIDs, composite ML-DSA (RFC 10073, pkix arc
1.3.6.1.5.5.7.6.37-.54), XMSS), or unknown (never guessed; neighbour
arcs such as sigAlgs .34/.47 stay unknown). HashSLH-DSA and composite
ML-DSA use the same OID for public key and signature. Composite
verification requires both component signatures, so breaking the
classical component alone does not forge and composites are not
counted quantum-vulnerable -- that is not a quantum-proof claim, and
the classical component remains subject to IR 8547 deprecation as a
standalone algorithm; CBOM exports carry no NIST level claim for
composites. OID decoding follows X.690 (multi-byte first
subidentifier, e.g. 2.48). Private-key blocks
are counted and skipped without parsing. A verified signature is not
chain validation: no trust anchor, name-constraint or policy check,
X.509 revocation (CRL/OCSP) is not checked, SSH revocation is checked
only against KRLs present in the tree (absence from them proves
nothing about any other list), and presence in a tree does not prove
a key is in use. The pure-Python verifier is inventory/measurement
only, not constant-time. Iteration 27 validated it against real OpenSSL 3.0 /
ssh-keygen output (9/9 assets, sizes exact;
`research/2026-12-26-key-inventory-real.json`); iteration 29 matched
names/validity against `openssl x509` on a CA-signed leaf in PEM and
DER form (`research/2026-12-27-cert-inventory-real.json`); iteration 30
matched SAN dNSNames and expiry status (not-yet-valid / expiring /
expired at injected clocks) against `openssl x509`
(`research/2026-12-27-cert-expiry-san-real.json`); iteration 31
matched chain linkage (root self-issued depth 0, intermediate 1, leaf
2, orphan) and fingerprints/AKI=SKI against `openssl verify` structure
(`research/2026-12-27-cert-chain-real.json`); iteration 32 verified
signatures on a 16-certificate OpenSSL set (11 verified across
RSA/PSS/ECDSA/Ed25519/DSA, forged + TBS/signature-tampered leaves
invalid, Ed448 + explicit-parameter EC unverifiable here;
`research/2026-12-27-cert-signature-real.json`, CBOM schema-valid);
iteration 33 matched basicConstraints/keyUsage and issuer/pathLen
flags on a 14-certificate OpenSSL set against `openssl verify`
(leaf/sub-CA OK, deepleaf path-length error 25 at two depths,
leaf-issuer errors 79+32, keyUsage-without-keyCertSign error 32,
v1 issuer unknown rather than assumed CA;
`research/2026-12-28-ca-constraints-real.json`, CBOM schema-valid);
iteration 34 matched OpenSSH certificate fields against
`ssh-keygen -L` on four real certificates (user/host, critical
options, expired, valid-forever; Ed25519/ECDSA/RSA CA signatures
verified, tampered principal invalid;
`research/2026-12-28-ssh-certificates-real.json`, CBOM schema-valid);
iteration 35 matched KRL revocation verdicts against
`ssh-keygen -Q` on two real `ssh-keygen -k` KRLs (serial, key-ID,
explicit-key and SHA256-fingerprint revocations across 4 keys and
2 certificates, CA key not revoked;
`research/2026-12-28-ssh-krl-real.json`, CBOM schema-valid);
iteration 36 matched SSH CA trust lines against `ssh-keygen -F`
host-pattern verdicts and sshd(8) `principals=` semantics on real
ssh-keygen certificates (user/host/any-principal all trusted for
exactly the accepted principals, negation defeating
bad.example.com; `research/2026-12-28-ssh-trust-lines-real.json`,
CBOM schema-valid).
PQC-OID
classification is unit-tested with constructed DER, since this VM's
OpenSSL 3.0 cannot mint ML-DSA certificates.

### 7. Tests

```bash
python3 -m unittest discover -s tests -v   # pytest also works
```

## Roadmap (self-improving, evidence-gated)

See `docs/SELF-IMPROVEMENT.md` for the loop: every iteration states a
hypothesis, a metric, and an evaluation date; results are logged in
`research/LOG.md` whether they pass or fail. `docs/TEAM.md` defines the
team roles (owner/research head, standards research, implementer, PR
reviewer, adversarial reviewer, QA/ground truth, documentation/honest
claims, merger/release, backlog triage), the workflow, the merge gate,
and who decides what.

Near-term: real liboqs benchmark runs across contributor hardware, a live
hybrid TLS endpoint check from a contributor network, and the next backlog
items in `docs/SELF-IMPROVEMENT.md`.

## Contribute (humans very welcome)

- Run the benchmark on your machine and submit results via the
  **Benchmark submission** issue template — hardware diversity is the point.
- Add scanner patterns for your language/ecosystem with a test.
- Review findings logic; false positives/negatives are valuable reports.

See `CONTRIBUTING.md` and `docs/TEAM.md` (roles, adversarial review,
merge gate). Free resources only; no paid services required.
