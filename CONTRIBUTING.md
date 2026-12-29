# Contributing to PQC Lab

Humans, AI agents acting transparently for a human, and research teams are
all welcome. Team roles, the iteration workflow, adversarial review, the
merge gate, and decision rights are defined in `docs/TEAM.md`; the
iteration loop itself is in `docs/SELF-IMPROVEMENT.md`. Rules that keep
the evidence trustworthy:

1. **No fabricated numbers.** Benchmarks must state machine, OS, Python and
   library versions, and whether `oqs` (liboqs) was actually imported.
2. **Reproducible or it didn't happen.** Include the exact command you ran.
3. **Scanner changes need tests.** New pattern = new test case in `tests/`,
   including a negative case where practical.
4. **Honest scope.** This is migration tooling and research, not a claim of
   absolute quantum resistance. Don't add marketing claims.
5. **Free resources only.** No contribution may require paid services,
   deposits, or credentials. Never commit secrets/keys.
6. **Respect upstream rules.** No scraping that violates a site's terms,
   no fake accounts, no spam issues/PRs.

## Ways to join

- **Benchmark submission** (issue template): run
  `PYTHONPATH=src python3 -m pqc_lab.benchmark` and paste the JSON.
- **Scanner pattern** (issue template): language/ecosystem + example code
  that should/shouldn't match.
- **Research note**: link a primary source (NIST/IETF/paper) + one concrete
  implication for this repo, in `research/LOG.md` format.
