"""Quantum-vulnerable cryptography scanner (stdlib only).

Detects textual patterns for RSA, ECDSA/secp256k1, Ed25519, and classic
Diffie-Hellman / ECDH usage in a target directory. This is a triage tool:
a finding means "review this", not proof of exploitability. Absence of
findings is not proof of post-quantum readiness.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    ("RSA", "high", "Replace key exchange/encryption with ML-KEM (FIPS 203); signatures with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
     re.compile(r"\b(RSA|rsa_(?:encrypt|sign|generate)|generate_private_key\s*\(.*rsa|PKCS1|OAEP)\b", re.I)),
    ("ECDSA/secp256k1", "high", "Plan migration to ML-DSA/SLH-DSA signatures; consider hybrid ECDSA+ML-DSA during transition.",
     re.compile(r"\b(ECDSA|secp256k1|secp256r1|prime256v1|P-256|P-384|elliptic\.|ec\.generate_private_key|signTypedData|personal_sign)\b", re.I)),
    ("Ed25519", "high", "Ed25519 is broken by Shor's algorithm; plan ML-DSA/SLH-DSA migration for long-lived signatures.",
     re.compile(r"\b(Ed25519|ed25519|EdDSA)\b")),
    ("Diffie-Hellman/ECDH", "high", "Use hybrid key exchange X25519+ML-KEM-768 (or ML-KEM alone where policy allows).",
     re.compile(r"\b(DiffieHellman|diffie[-_ ]hellman|ECDH|X25519|Curve25519|createECDH)\b", re.I)),
    ("SHA-1/MD5 (legacy)", "medium", "Legacy hashes: migrate to SHA-256/SHA-3 family; quantum Grover impact is secondary to classical weakness.",
     re.compile(r"\b(SHA1|SHA-1|MD5)\b")),
]

TEXT_SUFFIXES = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".h", ".cpp", ".sol", ".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".sh"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


@dataclass
class Finding:
    algorithm: str
    severity: str
    file: str
    line: int
    snippet: str
    recommendation: str


def scan(root: str | Path) -> dict:
    from .manifests import scan_manifests

    root = Path(root)
    findings: list[Finding] = []
    files_scanned = 0
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        for lineno, line in enumerate(text.splitlines(), 1):
            for algo, sev, rec, pat in PATTERNS:
                if pat.search(line):
                    findings.append(Finding(algo, sev, str(path.relative_to(root)), lineno, line.strip()[:160], rec))
    manifest_findings = scan_manifests(root)
    all_findings = [asdict(f) for f in findings] + manifest_findings
    high = sum(1 for f in all_findings if f["severity"] == "high")
    medium = sum(1 for f in all_findings if f["severity"] == "medium")
    info = sum(1 for f in all_findings if f["severity"] == "info")
    # Readiness score: 100 = no vulnerable patterns found (triage only).
    # Info findings (PQC libraries present) do not deduct.
    score = max(0, 100 - high * 12 - medium * 4)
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
        "caveat": "Pattern triage only. No findings does not prove post-quantum readiness; findings require human review of context, key lifetimes, and harvest-now-decrypt-later exposure.",
    }


def to_markdown(report: dict) -> str:
    lines = [
        "# PQC Readiness Scan",
        "",
        f"- Target: `{report['target']}`",
        f"- Files scanned: {report['files_scanned']}",
        f"- Findings: {report['summary']['total']} (high {report['summary']['high']}, medium {report['summary']['medium']})",
        f"- Readiness score (triage): **{report['readiness_score']}/100**",
        "",
        f"> {report['caveat']}",
        "",
        "| Algorithm | Severity | Location | Snippet | Recommendation |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        snippet = f["snippet"].replace("|", "\\|")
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

        Path(args.cbom_out).write_text(json.dumps(to_cbom(report), indent=2), encoding="utf-8")
    print(json.dumps({"readiness_score": report["readiness_score"], **report["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
