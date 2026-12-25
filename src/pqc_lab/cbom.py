"""CycloneDX CBOM export from a pqc-lab scan report (stdlib only).

CycloneDX 1.6 (ECMA-424) models cryptographic assets as components of
type ``cryptographic-asset`` with a ``cryptoProperties`` object. This
module turns scanner findings into that shape: one component per
distinct algorithm label, every finding preserved as an
``evidence.occurrences`` entry (file + line), so the inventory stays a
work list instead of a lossy summary.

Honest scoping: ``nistQuantumSecurityLevel: 0`` is set only for the
Shor-vulnerable public-key families the scanner flags ``high`` (0 =
meets no NIST PQC security category). Legacy hashes and generic
library/PQC-signal labels get no level claim, because the scanner does
not know the parameter set actually used.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

# algorithm label -> CycloneDX algorithmProperties.primitive
PRIMITIVES: dict[str, str] = {
    "RSA": "pke",
    "ECDSA/secp256k1": "signature",
    "Ed25519": "signature",
    "Diffie-Hellman/ECDH": "key-agree",
    "SHA-1/MD5 (legacy)": "hash",
}

_SEVERITY_RANK = {"info": 0, "medium": 1, "high": 2}


def _slug(algorithm: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", algorithm.lower()).strip("-") or "unknown"


def _primitive(algorithm: str) -> str:
    if algorithm in PRIMITIVES:
        return PRIMITIVES[algorithm]
    if "(PQC)" in algorithm:
        return "kem" if algorithm.startswith("ML-KEM") and "/" not in algorithm else "other"
    return "other"


def to_cbom(report: dict, *, timestamp: str | None = None) -> dict:
    """Convert a ``scanner.scan()`` report dict to a CycloneDX 1.6 CBOM."""
    grouped: dict[str, list[dict]] = {}
    for finding in report.get("findings", []):
        grouped.setdefault(finding["algorithm"], []).append(finding)

    components = []
    for algorithm in sorted(grouped):
        findings = sorted(grouped[algorithm], key=lambda f: (f["file"], f["line"]))
        severity = max((f["severity"] for f in findings), key=lambda s: _SEVERITY_RANK.get(s, 0))
        quantum_vulnerable = severity == "high"
        algo_props: dict = {"primitive": _primitive(algorithm)}
        if quantum_vulnerable:
            algo_props["nistQuantumSecurityLevel"] = 0
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/algorithm/{_slug(algorithm)}",
            "name": algorithm,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": algo_props,
            },
            "evidence": {
                "occurrences": [
                    {"location": f["file"], "line": f["line"]} for f in findings
                ]
            },
            "properties": [
                {"name": "pqc-lab:severity", "value": severity},
                {"name": "pqc-lab:quantum-vulnerable", "value": str(quantum_vulnerable).lower()},
                {"name": "pqc-lab:occurrences", "value": str(len(findings))},
                {"name": "pqc-lab:recommendation", "value": findings[0]["recommendation"]},
            ],
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "bom-ref": "pqc-lab/scan-target",
                "name": str(report.get("target", "scan-target")),
            },
            "properties": [
                {"name": "pqc-lab:readiness-score", "value": str(report.get("readiness_score", ""))},
                {"name": "pqc-lab:caveat", "value": str(report.get("caveat", ""))},
            ],
        },
        "components": components,
        "dependencies": [
            {
                "ref": "pqc-lab/scan-target",
                "dependsOn": [c["bom-ref"] for c in components],
            }
        ],
    }
