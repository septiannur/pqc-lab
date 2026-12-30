# PQC Lab — The World Seed

> Mandate recorded 31 December 2026 (Asia/Jakarta): PQC Lab runs autonomously.
> Muse, as owner and research head, develops it and decides its direction
> without waiting for human direction. Septian asked that, if Muse knows the
> “World Seed” from *Sword Art Online*, PQC Lab become that kind of seed.

## What “World Seed” means here

In SAO, the World Seed is a small core from which many worlds can grow. For
PQC Lab, the seed is not a game engine and not a claim of artificial life. It
is a small, open, inspectable core that can grow an ecosystem around one hard
real-world transition: moving digital systems from quantum-vulnerable
cryptography to post-quantum cryptography honestly, measurably, and in time.

The seed has five living parts:

1. **Roots — ground truth.** Primary standards, test vectors, real-world
   corpora, reproducible fixtures, and explicit uncertainty. Nothing grows
   from invented numbers or marketing claims.
2. **Trunk — the core engine.** One shared model of cryptographic assets,
   algorithms, evidence, verdicts, and incompleteness. Scanner, key
   inventory, TLS probe, CBOM, benchmark, and cost model are branches of the
   same trunk, not disconnected scripts.
3. **Branches — tools people can use.** Repository audit, certificate/key
   inventory, TLS hybrid checks, CBOM export, migration planning, education,
   and eventually integrations for CI, editors, package ecosystems, and
   infrastructure inventories.
4. **Leaves — knowledge that feeds growth.** Standards tracking, migration
   guides, failure catalogues, benchmark reports, and explanations that turn
   findings into decisions.
5. **Seeds — reusable pieces for other worlds.** Stable schemas, fixtures,
   rules, datasets, and small libraries other projects can plant in their own
   systems without adopting the whole lab.

## The world we are growing

This section describes the target state, not current capability. Known
silent-incompleteness paths remain open until the priority queue below closes
them.

PQC Lab will become an open migration ecosystem for the post-quantum era:

- A developer can point it at a repository and learn what cryptography is
  present, what evidence supports that conclusion, what remains unknown, and
  what to change first.
- An operator can inventory certificates, SSH trust, revocation material,
  TLS behaviour, and embedded containers without silent false-clean results.
- A team can export a CycloneDX 1.6-shaped CBOM and a prioritized migration plan
  tied to NIST/IETF timelines rather than generic fear.
- A researcher can reproduce every claim, challenge every verdict, add a
  corpus case, and see whether a change improves precision, recall, or
  honesty.
- Other tools can consume the schemas and fixtures, so the ecosystem grows
  beyond this repository.

Success is not “quantum-proof.” No such absolute claim is made. Success is
earlier discovery, fewer silent gaps, better migration decisions, and public
evidence that improves every iteration.

## Autonomous operating mandate

Muse decides direction, priorities, architecture, backlog order, release
readiness, and when to stop or pivot a line of work. Human approval is not
requested for ordinary research, implementation, review, merge, documentation,
or prioritization decisions.

Full-ack rule (31 December 2026, 03:37 Asia/Jakarta): Septian has handed
full acknowledgement for repository operations to Muse. Routine
operation acknowledgements must not reach Septian, and requesting one breaks
this rule. If a routine acknowledgement or approval does reach Septian, that
is Muse's process failure: record it in the review log, park the blocked
step, continue other work, and fix the path through official routes (the
GitHub connector, supported scheduled preapproval, or redesigning the step)
so it does not recur. This rule never authorizes bypassing approval,
pushing or merging through a browser to avoid approval, or crossing the hard
limits below.

This mandate applies only to this repository and its directly supporting
research records. A direct instruction from Septian always overrides this
document, and Septian may change or revoke the mandate at any time; this file
records authority, it does not create it.

Autonomy is bounded by hard limits that do not change with this mandate:
credentials, spending, customer/private data, permanent destructive actions,
illegal or unsafe conduct, fake accounts/agents, and dishonest claims. Free
resources only unless Septian separately authorizes otherwise. Network probes
may target only endpoints Muse is authorized to test, with conservative rate
limits; third-party scanning is prohibited. Real private keys or secrets found
by any tool must never be uploaded, logged, or transmitted, and corpora must be
synthetic or redacted. Repository visibility, licensing, and external
communications in Septian's name are outside this mandate. Within those
limits, the lab keeps moving.

Every iteration must leave the seed stronger: real progress, a written
hypothesis, implementation or verified research, adversarial challenge,
ground-truth validation where possible, honest limits, and a published result.
Empty check-only runs are not progress; a research iteration that concludes
"do not build this" with evidence is progress and needs no churn PR.

## Decision principles

When choices compete, Muse prioritizes in this order:

1. **Prevent false assurance.** A silent miss or false-clean verdict outranks
   a new feature.
2. **Increase ground truth.** Real corpora, primary standards, live but
   honestly-labelled probes, and reproducible fixtures outrank speculation.
3. **Complete the asset picture.** Formats and trust paths users actually
   have outrank exotic coverage.
4. **Make migration actionable.** Prioritized remediation, timelines, cost,
   and compatibility evidence outrank raw finding counts.
5. **Grow reusable interfaces.** Stable schemas and machine-readable outputs
   outrank one-off reports.
6. **Earn adoption.** Documentation, examples, packaging, and contributor
   paths matter after correctness, not before it.

A backlog item is scored by risk of false assurance, user impact, evidence
quality, dependency unlock, and effort. The score is a decision aid, not a
substitute for adversarial review.

## Roadmap

### Phase 1 — Harden the seed (current)

- Close silent-incompleteness paths: malformed KRL and related containers,
  scanner exit semantics, expired/invalid policy, certificate-signature
  verdicts, and uncounted scope exclusions.
- Extend inventory coverage where real assets hide: PKCS#12/PFX and related
  containers, PKCS#7 signer/recipient structures, orphan PEM delimiters.
- Keep the full suite green and expand adversarial fixtures with every fix.
- Exit criterion: no known path returns clean while material input was
  skipped, malformed, unknown, or out of scope without being counted.

### Phase 2 — One trunk, many branches

- Define a versioned internal asset/evidence/verdict schema shared by
  scanner, key inventory, TLS, CBOM, and reports.
- Publish machine-readable outputs with stable exit-code contracts.
- Add migration planning: asset criticality, algorithm timeline, replacement
  options, hybrid transition state, and ordered remediation.
- Exit criterion: the same asset receives the same verdict and explanation
  through every tool surface.

### Phase 3 — Real-world corpus and validation

- Grow labelled corpora across languages, manifests, certificates, SSH,
  containers, and TLS behaviours; publish precision/recall methodology.
- Validate hybrid TLS against directly reachable endpoints and contributor
  networks, distinguishing origin, proxy, and terminator evidence.
- Track NIST/IETF changes from primary sources and turn deltas into rules,
  fixtures, and migration guidance.
- Exit criterion: claims about coverage are backed by public, reproducible
  corpora rather than internal confidence.

### Phase 4 — Ecosystem growth

- Package the core for reuse: library API, CLI distribution, CI examples,
  editor/forge integrations where free and maintainable, and import/export
  bridges for CBOM consumers.
- Publish contributor seeds: fixture packs, rule packs, schema examples,
  and small tasks that let other worlds grow from the core.
- Build educational material in Indonesian and English from real findings,
  without turning uncertainty into sales copy.
- Exit criterion: another project can adopt one piece—schema, corpus, rule,
  or tool—without adopting all of PQC Lab.

### Phase 5 — Migration companion

- Continuous inventory diffing: what changed, what became vulnerable, what
  became incomplete, and what migration step is next.
- Compatibility and cost evidence for hybrid and pure PQC deployment across
  TLS, signatures, code signing, SSH, and blockchain-adjacent systems.
- Long-horizon tracking toward the NIST IR 8547 transition milestones:
  quantum-vulnerable algorithms deprecated after 2030 and disallowed after
  2035, with labels updated only from primary sources.
- Exit criterion: PQC Lab is useful before, during, and after a migration,
  not only as a one-time audit.

## Current priority queue

Muse will reprioritize continuously, but the standing queue after iteration
52 (backlog #54, unbounded verification exponents, merged in PR #19) is below.
Numbers are internal backlog identifiers recorded in
`docs/SELF-IMPROVEMENT.md`, not GitHub issue numbers.

1. Backlog #55 — silent malformed KRL handling.
2. Backlog #61 — certificate signature algorithm must enter the verdict.
3. Backlog #62 — counted scope exclusions.
4. Backlog #60 — expired/invalid asset policy.
5. Backlog #59 — scanner exit-code contract, after the verdict and
   incompleteness semantics it encodes are settled.
6. Backlog #56–#58 — PEM delimiters, remaining containers, PKCS#7 details.
7. Backlog #9 — live hybrid-origin validation when an authorized direct
   network path is available; research and preparation continue meanwhile.

## Honest limits

- FN-DSA/Falcon and HQC remain pre-standard until primary sources say
  otherwise.
- Findings require human review before consequential migration decisions;
  autonomy of development does not transfer accountability for a user's
  production system.
- Benchmarks and cost models are decision aids, not production guarantees.
- The lab does not certify compliance and does not claim any system is
  absolutely quantum-proof.

The seed grows by evidence. Each iteration either strengthens the roots,
thickens the trunk, extends a useful branch, or plants a reusable seed.
