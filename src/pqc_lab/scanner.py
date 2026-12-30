"""Quantum-vulnerable cryptography scanner (stdlib only).

Detects textual patterns for RSA, ECDSA (NIST P-256/P-384/P-521 and
secp256k1), Ed25519, and classic
Diffie-Hellman / ECDH usage in a target directory. This is a triage tool:
a finding means "review this", not proof of exploitability. Absence of
findings is not proof of post-quantum readiness.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

# Pattern notes (iteration 7, corpus-measured): algorithm names routinely
# appear glued to other identifiers (Ed25519PrivateKey, ed25519_dalek,
# id_ed25519, SHA256withECDSA, RsaPrivateKey, createDiffieHellman), so a
# trailing \b misses real usage; guards below block only digit/underscore
# continuations that change meaning (rsa_count, sha10). X25519MLKEM768 is
# the hybrid target state, not a classical-only finding.
PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    ("RSA", "high", "Replace key exchange/encryption with ML-KEM (FIPS 203); signatures with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). NIST IR 8547: deprecated after 2030, disallowed after 2035.",
     re.compile(r"(?<![A-Za-z])(RSA|rsa_(?:encrypt|sign|generate)|generate_private_key\s*\(.*rsa|PKCS1|OAEP)(?![0-9_])", re.I)),
    ("ECDSA (P-256/P-384/P-521/secp256k1)", "high", "Plan migration to ML-DSA/SLH-DSA signatures; consider hybrid ECDSA+ML-DSA during transition. NIST IR 8547: quantum-vulnerable signatures deprecated after 2030, disallowed after 2035.",
     re.compile(r"(ECDSA|ecrecover|\b(?:secp256k1|secp256r1|secp384r1|secp521r1|prime256v1|P-256|P-384|P-521|elliptic\.|ec\.generate_private_key|signTypedData|personal_sign)\b)", re.I)),
    ("Ed25519", "high", "Ed25519 is broken by Shor's algorithm; plan ML-DSA/SLH-DSA migration for long-lived signatures. NIST IR 8547: deprecated after 2030, disallowed after 2035.",
     re.compile(r"(Ed25519|EdDSA)(?![0-9])", re.I)),
    ("Diffie-Hellman/ECDH", "high", "Use hybrid key exchange X25519+ML-KEM-768 (or ML-KEM alone where policy allows). NIST IR 8547: classical key establishment deprecated after 2030, disallowed after 2035.",
     re.compile(r"\b(DiffieHellman|diffie[-_ ]hellman|ECDH|ECDHE|X25519(?!MLKEM)|Curve25519|X448|Curve448|createECDH|createDiffieHellman|dh\.generate_parameters)(?![0-9])", re.I)),
    ("SHA-1/MD5 (legacy)", "medium", "Legacy hashes: migrate to SHA-256/SHA-3 family; quantum Grover impact is secondary to classical weakness.",
     re.compile(r"\b(SHA1|SHA-1|MD5)(?![0-9])", re.I)),
]

# File coverage (issue #10 item 3): the pattern pass must open the
# source/config files where classical crypto is actually configured.
# The original list missed whole ecosystems (.php/.rb/.cs/.swift/.kt/
# .dart) and config suffixes (.conf/.cfg/.ini/.properties), and every
# extensionless config file (sshd_config, ssh_config, .env) was
# silently skipped -- so a tree could read clean while its SSH/TLS
# config named RSA/Ed25519 outright. is_scannable_path is the single
# filter shared by scan() and the corpus evaluator, so measured
# recall can never again bypass the file filter the scanner applies.
TEXT_SUFFIXES = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".go", ".rs", ".java", ".kt", ".kts", ".scala",
    ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".cs",
    ".php", ".rb", ".swift", ".dart", ".sol", ".sh",
    ".md", ".txt", ".json", ".yaml", ".yml", ".toml",
    ".conf", ".cfg", ".ini", ".properties", ".env",
    # Executable manifests (issue #10 item 4): Gradle/Gemspec/
    # Podspec files are code/DSL and are pattern-scanned as well as
    # manifest-parsed.
    ".gradle", ".gemspec", ".podspec",
}
# Extensionless (or dotfile) names that carry crypto configuration.
TEXT_FILENAMES = {"sshd_config", "ssh_config", ".env",
                  "gemfile", "podfile"}


def is_scannable_path(path: str | Path) -> bool:
    """True when the pattern pass would open this file name.

    Name-based only (no filesystem access): suffix in TEXT_SUFFIXES,
    an exact extensionless config name, or a ``.env.<variant>`` file
    (``.env.local`` has suffix ``.local``, so it needs the prefix rule).
    """
    name = Path(path).name.lower()
    if name in TEXT_FILENAMES or name.startswith(".env."):
        return True
    return Path(name).suffix in TEXT_SUFFIXES
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

# Snippet masking (issue #10 item 2): a matching line can itself carry the
# secret (``ed25519_secret: <64 hex>``), and reports get shared. Mask long
# hex / base64(-url) runs before the snippet is stored or rendered, so
# neither the JSON nor the Markdown report can contain the key material.
# 32 chars = 16 bytes hex-encoded, the smallest common key size; shorter
# runs stay readable. This is not a secret scanner: a secret split across
# lines, quoted fragments, or encoded in another alphabet can still slip
# through, so reports of untrusted trees still deserve a skim before
# sharing.
_GROUPED_HEX_RUN = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}[:-]){15,}[0-9a-fA-F]{2}(?![0-9A-Za-z])")
_HEX_RUN = re.compile(
    r"(?<![0-9A-Za-z])(?:0[xX])?[0-9a-fA-F]{32,}(?![0-9A-Za-z])")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/=_-]{32,}")


def mask_snippet(text: str) -> str:
    """Replace long hex/base64 runs with ``[masked-<kind>:<n>chars]``."""
    text = _GROUPED_HEX_RUN.sub(
        lambda m: f"[masked-hex:{len(m.group())}chars]", text)
    text = _HEX_RUN.sub(
        lambda m: f"[masked-hex:{len(m.group())}chars]", text)
    return _BASE64_RUN.sub(
        lambda m: f"[masked-base64:{len(m.group())}chars]", text)


@dataclass
class Finding:
    algorithm: str
    severity: str
    file: str
    line: int
    snippet: str
    recommendation: str
    # "code" (source/config), "documentation" (.md mention), or
    # "manifest" (dependency finding). Severity stays the algorithm's
    # own severity in every context -- a documentation mention of RSA
    # is still RSA in the CBOM -- context only changes score weight.
    context: str = "code"
    source: str = "pattern"
    # Uniform schema with manifest findings (None for pattern ones).
    dependency: str | None = None
    ecosystem: str | None = None


# --- Scoring (issue #10 item 4) -------------------------------------
# The old linear score (100 - 12*high - 4*medium, floored at 0) hit 0
# at nine high findings, so a project with 9 and one with 90 looked
# identical, and double-counted lines (pattern + manifest on the same
# dependency, sha1 integrity lines in lockfiles, .md mentions scored
# like code) reached 0 even faster. The score is now:
#
#   penalty = 12*scored_high + 4*scored_medium + documentation_penalty
#   score   = round(100 / (1 + penalty/60))
#
# scored_* count deduplicated scoring units (see _scoring_units):
# manifest files are pattern-excluded, the same dependency in a
# manifest and its lockfile in one directory/ecosystem is one unit,
# and documentation mentions contribute a capped penalty of 4 per
# .md file instead of 12 per mention. Examples: clean 100, one high
# 83, nine high 36, ninety high 5, one medium 94, one .md file full
# of mentions 94. The curve has diminishing returns and never quite
# reaches 0, so larger exposures stay distinguishable. It is a triage
# ordering, not a percentage migrated or a probability: the weights
# (12/4/60) are maintainer-chosen constants, published here and in
# every report (score_formula), not measured quantities.
SCORE_FORMULA = ("round(100 / (1 + penalty/60)); "
                 "penalty = 12*scored_high + 4*scored_medium "
                 "+ documentation_penalty (4 per .md file with "
                 "mentions, capped per file)")
DOCUMENTATION_PENALTY_PER_FILE = 4
_SEVERITY_WEIGHT = {"high": 12, "medium": 4, "info": 0}


def _algorithm_families(algorithm: str) -> set[str]:
    """Coarse families in an algorithm label, for overlap dedupe."""
    label = algorithm.lower()
    families = set()
    if "rsa" in label:
        families.add("rsa")
    if "ecdsa" in label or "secp256k1" in label:
        families.add("ecdsa")
    if "ed25519" in label or "eddsa" in label:
        families.add("ed25519")
    if any(token in label for token in
           ("x25519", "x448", "ecdh", "diffie-hellman")):
        families.add("key-agreement")
    if "sha-1" in label or "sha1" in label or "md5" in label:
        families.add("legacy-hash")
    return families


def _dedupe_findings(findings: list[dict]) -> list[dict]:
    """One finding per file/line/algorithm family (issue #10 item 4).

    Exact duplicates (same file, line, algorithm, snippet -- e.g. a
    dependency listed in two package.json sections resolving to the
    same line) collapse to one. A pattern finding whose family
    overlaps a manifest finding on the same file and line also
    collapses, keeping the manifest finding (it names the dependency).
    Manifest files are already excluded from the pattern pass, so the
    overlap rule is a safety net, not the primary mechanism. Distinct
    families on one line (RSA + Ed25519) and distinct dependencies on
    one line both survive.
    """
    seen_exact: set[tuple] = set()
    deduped: list[dict] = []
    for finding in findings:
        key = (finding["file"], finding["line"], finding["algorithm"],
               finding["snippet"])
        if key in seen_exact:
            continue
        seen_exact.add(key)
        deduped.append(finding)
    manifest_at: dict[tuple, set[str]] = {}
    for finding in deduped:
        if finding.get("source") == "manifest":
            key = (finding["file"], finding["line"])
            manifest_at.setdefault(key, set()).update(
                _algorithm_families(finding["algorithm"]))
    return [finding for finding in deduped
            if finding.get("source") == "manifest"
            or not (_algorithm_families(finding["algorithm"])
                    & manifest_at.get((finding["file"],
                                       finding["line"]), set()))]


def _scoring_units(findings: list[dict]) -> tuple[int, int, int]:
    """(scored_high, scored_medium, documentation_penalty).

    Pattern findings in code/config count one unit each. Manifest
    findings count once per (directory, ecosystem, dependency): the
    same library in requirements.txt and its lockfile is one
    exposure, while the same name in another directory or ecosystem
    is a separate deployment. The highest severity wins for a unit.
    Documentation (.md) findings count no units; each .md file with
    mentions adds the capped documentation penalty instead, so docs
    are visible in the score without a mention scoring like use.
    Info findings (PQC libraries present) never deduct.
    """
    units: dict[tuple, str] = {}
    documentation_files: set[str] = set()
    for finding in findings:
        severity = finding["severity"]
        if severity not in ("high", "medium"):
            continue
        if finding.get("context") == "documentation":
            documentation_files.add(finding["file"])
            continue
        if finding.get("source") == "manifest":
            directory = str(Path(finding["file"]).parent)
            # Same normalization as manifests._norm, so PyNaCl and
            # eth_keys/eth-keys resolve to one scoring unit.
            dependency = ((finding.get("dependency")
                           or finding["snippet"])
                          .strip().lower().replace("_", "-"))
            key = ("manifest", directory,
                   finding.get("ecosystem", "manifest"), dependency)
        else:
            key = ("pattern", finding["file"], finding["line"],
                   finding["algorithm"])
        current = units.get(key)
        if current is None or (_SEVERITY_WEIGHT[severity]
                               > _SEVERITY_WEIGHT[current]):
            units[key] = severity
    scored_high = sum(1 for sev in units.values() if sev == "high")
    scored_medium = sum(1 for sev in units.values() if sev == "medium")
    return (scored_high, scored_medium,
            DOCUMENTATION_PENALTY_PER_FILE * len(documentation_files))



def _manifest_parse_failed(path: Path, text: str) -> bool:
    """True when a structured manifest does not parse at all.

    A malformed package.json/pyproject.toml yields no manifest
    findings; without a pattern-pass fallback the tree would score a
    clean 100 for a file nobody actually parsed. Only formats with a
    real parser (JSON/TOML) are checked; line-based manifests are
    tolerant by construction.
    """
    name = path.name.lower()
    if name.endswith(".json"):
        try:
            json.loads(text)
        except ValueError:
            return True
    if name.endswith(".toml") or name in ("uv.lock", "poetry.lock",
                                          "cargo.lock"):
        try:
            import tomllib
            tomllib.loads(text)
        except Exception:
            return True
    return False


def _script_findings(path: Path, relative: Path, text: str) -> list[Finding]:
    """Pattern findings in package.json/composer.json ``scripts``.

    Scripts are executed commands (``openssl genpkey -algorithm
    RSA``), so a declarative manifest still gets its scripts scanned
    even though the rest of the file belongs to the manifest pass.
    """
    if path.name.lower() not in ("package.json", "composer.json"):
        return []
    try:
        scripts = json.loads(text).get("scripts")
    except (ValueError, AttributeError):
        return []
    if not isinstance(scripts, dict):
        return []
    lines = text.splitlines()
    out: list[Finding] = []
    for key, command in scripts.items():
        if not isinstance(command, str):
            continue
        lineno = next((i for i, line in enumerate(lines, 1)
                       if f'"{key}"' in line), 1)
        for algo, sev, rec, pat in PATTERNS:
            if pat.search(command):
                out.append(Finding(
                    algo, sev, str(relative), lineno,
                    mask_snippet(f"script {key}: {command}")[:160], rec))
    return out


def scan(root: str | Path) -> dict:
    from .manifests import (_scan_manifests, is_manifest_path,
                            manifest_pattern_scanned)

    root = Path(root)
    findings: list[Finding] = []
    unparsed_manifests: list[str] = []
    # Distinct files actually read, across the pattern pass and the
    # manifest pass (a manifest file is read by the manifest pass).
    files_read: set[str] = set()
    for path in sorted(root.rglob("*")):
        # Filter on the path *inside* the scan root only (issue #10
        # item 1): path.parts also contains the root's parent folders,
        # so scanning e.g. /home/a/build/app used to skip every file
        # and report a clean 100 without reading anything. A build/ or
        # node_modules/ directory inside the tree is still skipped.
        relative = path.relative_to(root)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if not path.is_file() or not is_scannable_path(path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_read.add(str(relative))
        if is_manifest_path(path) and not manifest_pattern_scanned(path):
            # Declarative manifest files belong to the manifest pass
            # alone (issue #10 item 4): pattern-scanning them
            # double-counts dependencies (rsa>=4.9 = pattern high +
            # manifest high) and turns every lockfile
            # "integrity": "sha1-..." line into a legacy-hash
            # finding. Executable manifests (Package.swift, Gemfile,
            # Podfile, Gradle, *.gemspec/*.podspec) fall through to
            # the pattern pass below, with family-overlap dedupe.
            # Two fallbacks keep exclusion from becoming false-clean:
            # a manifest that does not parse is pattern-scanned and
            # reported in unparsed_manifests, and package.json /
            # composer.json scripts (executed commands) are scanned.
            if _manifest_parse_failed(path, text):
                unparsed_manifests.append(str(relative))
            else:
                findings.extend(_script_findings(path, relative, text))
                continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for algo, sev, rec, pat in PATTERNS:
                if pat.search(line):
                    # Mask before truncating: truncating first could
                    # leave a partial secret at the snippet's edge.
                    snippet = mask_snippet(line.strip())[:160]
                    context = ("documentation"
                               if relative.suffix.lower() == ".md"
                               else "code")
                    findings.append(Finding(algo, sev, str(relative),
                                            lineno, snippet, rec,
                                            context=context))
    manifest_findings, manifest_files = _scan_manifests(root)
    files_read |= manifest_files
    files_scanned = len(files_read)
    raw_findings = [asdict(f) for f in findings] + manifest_findings
    all_findings = _dedupe_findings(raw_findings)
    high = sum(1 for f in all_findings if f["severity"] == "high")
    medium = sum(1 for f in all_findings if f["severity"] == "medium")
    info = sum(1 for f in all_findings if f["severity"] == "info")
    documentation = sum(1 for f in all_findings
                        if f.get("context") == "documentation")
    scored_high, scored_medium, documentation_penalty = \
        _scoring_units(all_findings)
    penalty = (12 * scored_high + 4 * scored_medium
               + documentation_penalty)
    # Readiness score: 100 = no vulnerable patterns found (triage
    # only; see SCORE_FORMULA above for the diminishing-returns curve
    # and its maintainer-chosen weights). A scan that read 0 files
    # gets no score at all (None, JSON null) instead of a
    # clean-looking 100: nothing was examined, so nothing was proven.
    score = (round(100 / (1 + penalty / 60)) if files_scanned else None)
    by_algo: dict[str, int] = {}
    for f in all_findings:
        by_algo[f["algorithm"]] = by_algo.get(f["algorithm"], 0) + 1
    return {
        "target": str(root),
        "files_scanned": files_scanned,
        "findings": all_findings,
        "summary": {"total": len(all_findings), "high": high, "medium": medium, "info": info,
                    "manifest_findings": sum(
                        1 for f in all_findings
                        if f.get("source") == "manifest"),
                    "documentation_findings": documentation,
                    "scored_high": scored_high,
                    "scored_medium": scored_medium,
                    "documentation_penalty": documentation_penalty,
                    "score_penalty": penalty,
                    "findings_before_dedupe": len(raw_findings),
                    "duplicates_removed": (len(raw_findings)
                                           - len(all_findings)),
                    "unparsed_manifests": unparsed_manifests,
                    "by_algorithm": by_algo},
        "readiness_score": score,
        # Version 2 = diminishing-returns formula (iteration 46);
        # scores from the old linear formula are not comparable.
        "score_version": 2,
        "score_formula": SCORE_FORMULA,
        "nist_ir_8547_timeline": "NIST IR 8547 (final, Oct 2026): quantum-vulnerable algorithms (RSA, ECDSA/EdDSA, DH/ECDH) deprecated after 2030 and disallowed after 2035.",
        "caveat": "Pattern triage only. No findings does not prove post-quantum readiness; findings require human review of context, key lifetimes, and harvest-now-decrypt-later exposure.",
    }


def to_markdown(report: dict) -> str:
    lines = [
        "# PQC Readiness Scan",
        "",
        f"- Target: `{report['target']}`",
        f"- Files scanned: {report['files_scanned']}",
        f"- Findings: {report['summary']['total']} (high {report['summary']['high']}, medium {report['summary']['medium']})",
        ("- Readiness score (triage): **not scored — 0 files were read**, "
         "so no readiness claim is made"
         if report["readiness_score"] is None else
         f"- Readiness score (triage): **{report['readiness_score']}/100**"),
    ]
    summary = report.get("summary", {})
    if summary.get("documentation_findings"):
        lines.append(
            f"- Documentation mentions: "
            f"{summary['documentation_findings']} finding(s) in .md "
            f"files, capped penalty "
            f"{summary.get('documentation_penalty', 0)} (listed below "
            f"at full severity, not scored like code)")
    if summary.get("unparsed_manifests"):
        lines.append(
            "- Unparsed manifests (pattern-scanned as fallback): "
            + ", ".join(summary["unparsed_manifests"]))
    if report.get("score_formula"):
        lines.append(f"- Score formula: `{report['score_formula']}` "
                     "(triage ordering, not a percentage migrated)")
    lines += [
        "",
        f"> {report['caveat']}",
        "",
        "| Algorithm | Severity | Location | Snippet | Recommendation |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        snippet = mask_snippet(f["snippet"]).replace("|", "\\|")
        lines.append(f"| {f['algorithm']} | {f['severity']} | {f['file']}:{f['line']} | `{snippet}` | {f['recommendation']} |")
    if not report["findings"]:
        lines.append("| — | — | — | No vulnerable patterns found | Keep inventory current; re-scan on dependency changes. |")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse

    p = argparse.ArgumentParser(description="Scan a directory for quantum-vulnerable crypto patterns.")
    p.add_argument("target", help="Directory to scan")
    p.add_argument("--json", dest="json_out", help="Write JSON report to this path")
    p.add_argument("--md", dest="md_out", help="Write Markdown report to this path")
    p.add_argument("--cbom", dest="cbom_out", help="Write CycloneDX 1.6 CBOM JSON to this path")
    args = p.parse_args(argv)
    report = scan(args.target)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(to_markdown(report), encoding="utf-8")
    if args.cbom_out:
        from .cbom import to_cbom
        from .key_inventory import inventory

        Path(args.cbom_out).write_text(
            json.dumps(to_cbom(report, inventory=inventory(args.target)),
                       indent=2), encoding="utf-8")
    # files_scanned is printed next to the score so a 0-file scan is
    # visible in the terminal, not only in the JSON report file.
    print(json.dumps({"files_scanned": report["files_scanned"],
                      "readiness_score": report["readiness_score"],
                      **report["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
