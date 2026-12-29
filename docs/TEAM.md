# PQC Lab team and iteration workflow

How work on PQC Lab is divided, challenged, verified, and merged. This
document defines **roles** (hats), not headcount: one person or agent may
wear several hats, but the separation-of-duties rules below still apply
per change. A role with nobody currently wearing it is a known gap, not
a reason to skip its gate silently — the gap is stated in the PR.

Current staffing (2026-12-30): Septian is the project sponsor and final
authority for guardrail exceptions (spending, credentials, destructive
actions, publishing decisions). Muse utama is owner/research head and
runs the autonomous iteration loop described in
`docs/SELF-IMPROVEMENT.md`. AI agents acting for a human are welcome and
must say so (see `CONTRIBUTING.md`); an agent never reviews or merges
its own PR under a different hat to simulate independence.

## Principles

1. **Evidence over assertion.** Every claim that reaches the README, a
   report, or a release is backed by a command someone else can rerun,
   a primary source, or a labeled fixture. Unverified is labeled
   unverified.
2. **Adversarial by default, collegial in tone.** Reviewers try to
   break the change, not to approve it. A finding needs a reproduction
   or a concrete counterexample, not a vibe.
3. **Small, testable iterations.** One hypothesis, one metric, one
   evaluation date per iteration (`docs/SELF-IMPROVEMENT.md`). A failed
   iteration is logged as failed and redesigned as a new hypothesis;
   it is never quietly retuned into a success.
4. **Honest scope.** PQC Lab is inventory, measurement, and migration
   guidance. No role may upgrade that into a claim of absolute quantum
   resistance, field accuracy, or production readiness without the
   ground-truth evidence to match.
5. **Free resources only.** No paid services, deposits, or credentials
   are required to contribute, review, or reproduce results. Secrets
   and customer data never enter the repo, issues, or reports.

## Roles

| # | Role | Owns | Produces | May not |
|---|---|---|---|---|
| 1 | **Owner / research head** | Direction, iteration priorities, final technical call when roles disagree | Iteration plan, decision log entries, guardrail-exception requests to the sponsor | Override a failing merge gate without recording why; approve own PR as "reviewer" |
| 2 | **Standards research** | NIST/IETF/standards tracking (FIPS 203/204/205, IR 8547, TLS hybrid drafts, CycloneDX), cryptanalysis news | Research notes with primary-source links in `research/LOG.md`, concrete repo implications, timeline updates | Cite secondary summaries as authority; turn a draft standard into a shipped claim |
| 3 | **Implementer** | The change itself: code, tests, fixtures | Branch + PR with hypothesis/metric, reproduction of the bug or gap first, full-suite result | Merge own PR; weaken/delete a failing test to go green; expand scope mid-PR without re-triage |
| 4 | **PR reviewer** | Correctness, design fit, API/compat impact, test quality of a specific PR | Review with blocking vs non-blocking findings, each tied to a line, test, or reproduction | Rubber-stamp; block on taste without a stated risk; review own implementation |
| 5 | **Adversarial reviewer** (*saling sanggah*) | Trying to falsify the change's claims: edge cases, hostile inputs, misleading outputs, secret leakage, silent no-ops | Counterexample fixtures, "what would make this report lie?" checklist results | Be the same hat as implementer on the same PR; raise untestable objections without a proposed test |
| 6 | **QA / ground truth** | Fixtures and corpora that are true by construction or by external reference (OpenSSL-minted certs, labeled corpus, schema validation, live endpoints) | Labeled fixtures with provenance, precision/recall or pass/fail measurements, regression gates | Label fixtures by running the tool under test and copying its output (that measures agreement with itself) |
| 7 | **Documentation / honest claims** | README, docs, report wording, caveats, numbers quoted anywhere public | Doc updates in the same PR as the behavior change; claim-by-claim source check | Let a number, score, or capability claim ship without its scope, date, and method; soften a caveat to make a result look better |
| 8 | **Merger / release** | Merge gate enforcement, changelog/LOG entry, tagging/releases, post-merge verification on `main` | Merge commit referencing PR + issue items closed, release notes with known limitations | Merge with red suite, unresolved blocking review, or unrecorded scope change; merge own PR without independent review (see fallback below) |
| 9 | **Backlog triage** | Issue intake, deduplication, severity/ordering, splitting multi-finding issues into items, closing stale items with reasons | Triaged backlog with hypothesis/metric/evaluation date per item, item-level checkboxes | Close an issue because it is old; let one PR silently claim items it did not implement |

### Separation of duties

- Implementer, PR reviewer, adversarial reviewer, and merger are four
  distinct hats **per PR**. The same person/agent may wear different
  hats on different PRs.
- Small-team fallback: if no independent reviewer is available, the PR
  stays open and is labeled as awaiting review. The owner may merge
  without independent review only for a documented emergency (e.g. a
  report actively leaking secrets), and must record the exception, the
  reason, and a follow-up review issue in the merge commit. Convenience
  is not an emergency.
- QA/ground-truth fixtures for a change should ideally be authored or
  checked by someone other than the implementer; if the implementer
  authors them, the adversarial reviewer checks that the fixture would
  have failed before the change.

## Workflow

```text
intake ──> triage ──> research ──> implement ──> adversarial review
  │           │           │             │                │
  │           │           │             │                v
  │           │           │             │           PR review ──> QA gate
  │           │           │             │                │           │
  v           v           v             v                v           v
issue     backlog     LOG.md note   branch+PR      counter-     merge gate
                                    (hypothesis/   examples     (merger)
                                     metric)                        │
                                                                    v
                                              post-merge check on main,
                                              LOG.md result, issue items
                                              ticked only for what shipped
```

1. **Intake.** Bugs, findings, and ideas land as GitHub issues. A
   multi-finding review issue keeps one checkbox per finding so partial
   fixes close partial scope — a PR states exactly which items it
   addresses and which remain open.
2. **Triage (role 9).** Deduplicate, order by "how much can this mislead
   or harm a user", attach hypothesis/metric/evaluation date. Security
   or data-leak findings (e.g. secrets in reports) outrank features.
3. **Research (role 2), when the item depends on a standard or external
   behavior.** Primary source first; the note lands in
   `research/LOG.md` with the concrete implication for this repo.
4. **Implement (role 3).** Reproduce the bug/gap before fixing it.
   Branch per iteration/item; PR description states scope, non-scope,
   reproduction, tests added, full-suite command and result, and
   residual risks. Behavior changes update docs in the same PR (role 7).
5. **Adversarial review (role 5).** Attack the claim, not the author:
   empty/degenerate inputs, parent-directory and path tricks, hostile
   or malformed files, outputs that look clean while examining nothing,
   secrets or personal data leaking into reports, numbers that saturate
   or double-count. Every successful attack becomes a fixture in the PR
   or a new backlog item — never a comment that evaporates.
6. **PR review (role 4).** Correctness, compatibility (report JSON
   fields, exit codes, CLI output), test quality (would this test fail
   on the old code?), and scope discipline.
7. **QA gate (role 6).** Full suite green from a clean checkout using
   the documented command; corpus/schema/benchmark gates run when the
   change touches them; ground-truth provenance stated for new fixtures.
8. **Merge (role 8)** only when the merge gate below passes. After
   merging, rerun the suite on `main`, log the iteration result
   (pass/fail, evidence links) in `research/LOG.md`, and tick only the
   issue items that actually shipped.
9. **Release (role 8), when applicable.** Release notes state what
   changed, what is still not claimed, and any report-format changes
   consumers must adapt to (e.g. a score that can now be `null`).

## Merge gate

All of these must hold; the merger checks them explicitly rather than
assuming:

- [ ] PR scope matches its stated issue items; non-scope is named.
- [ ] Bug/gap reproduction shown (before) and fixed behavior shown
      (after), or the PR explains why that is impossible.
- [ ] New/changed behavior has tests, including a negative or
      adversarial case where practical; tests fail on the old code.
- [ ] Full test suite passes; the exact command and count are in the PR.
- [ ] Independent PR review approved; adversarial pass done or its
      absence explicitly recorded as a gap.
- [ ] Docs/README/caveats updated in the same PR; every new number or
      claim carries scope, date, and method.
- [ ] No secrets, credentials, customer data, or paid-service
      requirement introduced; report outputs checked for leakage when
      the change touches snippets or exports.
- [ ] Compatibility impact stated (JSON fields, exit codes, CLI
      output), including new `null`/empty states.

## Who decides what

| Decision | Decides | Consulted | Notes |
|---|---|---|---|
| Iteration priority / backlog order | Owner/research head | Triage, standards research | Recorded with hypothesis/metric/date |
| Technical design within an iteration | Implementer | PR reviewer, adversarial reviewer | Reviewer can block with a concrete risk + test |
| Whether a claim may be published (README, release, report wording) | Documentation/honest claims | QA/ground truth, owner | No evidence, no claim; caveat ships with the claim |
| Merge | Merger | Reviewer + adversarial approvals | Gate above; emergency exception recorded |
| Release / version bump | Merger/release | Owner | Notes include limitations and format changes |
| Spending, credentials, destructive actions, guardrail exceptions | Sponsor (Septian) | Owner | Never delegated to an agent or a PR |
| Closing an issue item | Triage | Implementer/merger evidence | Only items that shipped and were verified on `main` |
| Disagreement between roles | Owner/research head | All involved | Decision + dissent recorded in the issue/PR; a cheap experiment beats a long argument when one exists |

## Adversarial protocol (*saling sanggah*)

- Challenge with evidence: a failing fixture, a primary source, or a
  measured number — not seniority or repetition.
- State the strongest version of the other side before rebutting it.
- Prefer the cheapest decisive test; run it; record the result either
  way. Losing an argument to a fixture is the system working.
- Iterate until the remaining disagreement is about values/priorities,
  then the owner decides and the dissent stays on record.
- The implementer may not dismiss an adversarial finding as
  "out of scope" without triage turning it into a tracked item.

## Cadence

- Iteration loop and standards sweep: see `docs/SELF-IMPROVEMENT.md`.
- Triage pass whenever a new issue lands and before each iteration is
  picked; stale items are re-justified or closed with a reason.
- This document is revised when a role is added, a gate fails in
  practice, or staffing changes — in a PR like any other change, with
  the documentation role checking that README/CONTRIBUTING pointers
  still match.
