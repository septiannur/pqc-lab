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
}
# Extensionless (or dotfile) names that carry crypto configuration.
TEXT_FILENAMES = {"sshd_config", "ssh_config", ".env"}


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


def scan(root: str | Path) -> dict:
    from .manifests import _scan_manifests

    root = Path(root)
    findings: list[Finding] = []
    # Distinct files actually read, across the pattern pass and the
    # manifest pass (a requirements.txt is read by both, counted once).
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
        for lineno, line in enumerate(text.splitlines(), 1):
            for algo, sev, rec, pat in PATTERNS:
                if pat.search(line):
                    # Mask before truncating: truncating first could
                    # leave a partial secret at the snippet's edge.
                    snippet = mask_snippet(line.strip())[:160]
                    findings.append(Finding(algo, sev, str(relative),
                                            lineno, snippet, rec))
    manifest_findings, manifest_files = _scan_manifests(root)
    files_read |= manifest_files
    files_scanned = len(files_read)
    all_findings = [asdict(f) for f in findings] + manifest_findings
    high = sum(1 for f in all_findings if f["severity"] == "high")
    medium = sum(1 for f in all_findings if f["severity"] == "medium")
    info = sum(1 for f in all_findings if f["severity"] == "info")
    # Readiness score: 100 = no vulnerable patterns found (triage only).
    # Info findings (PQC libraries present) do not deduct. A scan that
    # read 0 files gets no score at all (None, JSON null) instead of a
    # clean-looking 100: nothing was examined, so nothing was proven.
    score = (max(0, 100 - high * 12 - medium * 4)
             if files_scanned else None)
    by_algo: dict[str, int] = {}
    for f in all_findings:
        by_algo[f["algorithm"]] = by_algo.get(f["algorithm"], 0) + 1
    return {
        "target": str(root),
        "files_scanned": files_scanned,
        "findings": all_findings,
        "summary": {"total": len(all_findings), "high": high, "medium": medium, "info": info,
                    "manifest_findings": len(manifest_findings), "by_algorithm": by_algo},
        "readiness_score": score,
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
