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

Iteration 28: a ``key_inventory.inventory()`` report can be merged in
(``to_cbom(report, inventory=...)``) or exported alone
(``inventory_to_cbom(...)``). Each inventoried certificate becomes a
``certificate`` component and each public/SSH key a
``related-crypto-material`` component of type ``public-key``, both
referencing a deduplicated ``algorithm`` component, so asset counts in
the CBOM match the inventory exactly and every ref resolves. Exact
PQC parameter sets (ML-KEM-768, ML-DSA-65, SLH-DSA-...-128s, ...) carry
their NIST security category; unknown OIDs carry no level claim.
Iteration 29: inventoried subject/issuer/validity fill
``certificateProperties.subjectName``/``issuerName``/
``notValidBefore``/``notValidAfter`` when present, and stay absent
rather than invented when the inventory could not parse them.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

# algorithm label -> CycloneDX algorithmProperties.primitive
PRIMITIVES: dict[str, str] = {
    "RSA": "pke",
    "ECDSA/secp256k1": "signature",
    "ECDSA (P-256/P-384/P-521/secp256k1)": "signature",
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


# Exact PQC parameter set -> NIST security category (FIPS 203/204/205).
_PQC_LEVELS: dict[str, int] = {
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5,
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
}


def _asset_primitive(algorithm: str) -> str:
    if algorithm.startswith("ML-KEM"):
        return "kem"
    if algorithm.startswith(("ML-DSA", "SLH-DSA", "HashSLH-DSA",
                             "MLDSA", "XMSS", "Ed25519",
                             "Ed448", "ECDSA", "DSA")):
        # "MLDSA..." is a composite ML-DSA label (RFC 10073);
        # "HashSLH-DSA..." is RFC 9909. Both are signatures.
        return "signature"
    if algorithm in ("RSA",):
        return "pke"
    if algorithm in ("RSA-PSS", "RSASSA-PSS") or "WithRSA" in algorithm \
            or algorithm.startswith("ecdsa-with"):
        return "signature"
    if algorithm.startswith(("X25519", "X448", "DH")):
        return "key-agree"
    if algorithm.startswith("EC "):
        return "other"  # EC key: ECDSA vs ECDH use is not recorded
    return _primitive(algorithm)


def _asset_level(algorithm: str, vulnerable) -> int | None:
    if vulnerable is True:
        return 0
    if algorithm in _PQC_LEVELS:
        return _PQC_LEVELS[algorithm]
    if algorithm.startswith(("SLH-DSA", "HashSLH-DSA")):
        # HashSLH-DSA parameter sets carry the same NIST categories
        # as pure SLH-DSA (128->1, 192->3, 256->5). Match the
        # parameter-set token (-128s/-192f/...) explicitly so the
        # pre-hash suffix (-with-SHA256) cannot be mistaken for it.
        match = re.search(r"-(128|192|256)[sf](?:-|$)", algorithm)
        if match:
            return {"128": 1, "192": 3, "256": 5}[match.group(1)]
    # Composite ML-DSA ("MLDSA44-... (composite)"): deliberately no
    # level claim. The ML-DSA component's category is not stated as
    # the composite's NIST category here, and inventing one silently
    # would overclaim; quantum-vulnerable=false is the only verdict.
    return None  # unknown / unparameterised: no level claim


def _algorithm_component(algorithm: str, vulnerable) -> dict:
    props: dict = {"primitive": _asset_primitive(algorithm)}
    level = _asset_level(algorithm, vulnerable)
    if level is not None:
        props["nistQuantumSecurityLevel"] = level
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/algorithm/{_slug(algorithm)}",
        "name": algorithm,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": props,
        },
        "properties": [
            {"name": "pqc-lab:quantum-vulnerable",
             "value": {True: "true", False: "false", None: "unknown"}[vulnerable]},
            {"name": "pqc-lab:source", "value": "key-inventory"},
        ],
    }


def _signature_vulnerable(name: str, asset: dict):
    """Quantum vulnerability of a certificate signature algorithm.

    Derived from the signature algorithm itself, never the subject
    key: an ML-DSA subject certified with sha256WithRSAEncryption is
    still exposed through the issuer signature. Unknown names carry
    no claim.
    """
    if asset.get("ca_quantum_vulnerable") is not None:
        return asset["ca_quantum_vulnerable"]
    lowered = name.lower()
    # HashSLH-DSA / composite ML-DSA first: their labels contain the
    # classical tokens "dsa"/"ecdsa"/"rsa" checked below, but
    # composite verification requires both component signatures, so
    # breaking the classical component alone does not forge.
    if lowered.startswith(("ml-dsa", "slh-dsa", "hashslh-dsa",
                           "mldsa")) or "xmss" in lowered:
        return False
    if any(token in lowered for token in (
            "rsa", "ecdsa", "ed25519", "ed448", "dsa")):
        return True
    return None


def _asset_components(inventory: dict, existing_refs: dict[str, str]) -> list[dict]:
    """Certificate/key components + any algorithm components not present.

    ``existing_refs`` maps algorithm name -> bom-ref already emitted
    (e.g. from scanner findings); it is updated in place.
    """
    components: list[dict] = []

    def algorithm_ref(algorithm: str, vulnerable) -> str:
        if algorithm not in existing_refs:
            comp = _algorithm_component(algorithm, vulnerable)
            existing_refs[algorithm] = comp["bom-ref"]
            components.append(comp)
        return existing_refs[algorithm]

    for i, asset in enumerate(inventory.get("assets", [])):
        algorithm = asset["algorithm"]
        vulnerable = asset.get("quantum_vulnerable")
        kind = asset.get("kind", "public-key")
        # A KRL is revocation data, not an algorithm or key: it gets
        # no algorithm component (that would invent one).
        # A PKCS#7 container likewise: content type is not an
        # algorithm, so no algorithm component is invented for it.
        ref = None if kind in ("ssh-krl", "sshd-config", "pkcs7") \
            else algorithm_ref(algorithm, vulnerable)
        properties = [
            {"name": "pqc-lab:kind", "value": kind},
            {"name": "pqc-lab:algorithm", "value": algorithm},
            {"name": "pqc-lab:quantum-vulnerable",
             "value": {True: "true", False: "false", None: "unknown"}[vulnerable]},
            {"name": "pqc-lab:file", "value": str(asset.get("file", ""))},
        ]
        for field in ("oid", "ssh_type", "subject_ssh_type", "cert_type",
                      "key_id", "serial", "ca_algorithm", "ca_ssh_type",
                      "ca_fingerprint_sha256",
                      "subject_key_fingerprint_sha256", "validity_status",
                      "curve", "key_bits",
                      "public_key_bytes", "signature_algorithm",
                      "signature_oid", "subject", "issuer",
                      "not_valid_before", "not_valid_after",
                      "valid_after_epoch", "valid_before_epoch",
                      "generated_epoch", "days_until_expiry",
                      "chain_status", "signature_status",
                      "basic_constraints_status",
                      "basic_constraints_critical", "is_ca",
                      "path_len_constraint",
                      "max_intermediate_certificates_below",
                      "path_len_exceeded", "key_usage_status",
                      "key_usage_critical",
                      "issuer_constraint_status", "revocation_status",
                      "pem_label", "openssl_trust_settings_present",
                      "public_exponent", "content_type",
                      "embedded_certificates", "embedded_crls",
                      "revoked_certificates", "this_update",
                      "next_update", "prime_bits", "curve_oid",
                      "fingerprint_sha256",
                      "subject_quantum_vulnerable",
                      "signature_quantum_vulnerable",
                      "ssh_line_kind", "ssh_marker",
                      "cert_authority_line", "revoked_marker",
                      "principals_any", "trust_status", "sshd_trust_status",
                      "format_version", "krl_version", "generated_date",
                      "comment", "revoked_explicit_keys",
                      "revoked_fingerprints",
                      "revoked_certificate_serials",
                      "revoked_certificate_key_ids",
                      "signature_sections"):
            if field in asset:
                value = asset[field]
                properties.append({"name": f"pqc-lab:{field.replace('_', '-')}",
                                   "value": str(value).lower()
                                   if isinstance(value, bool)
                                   else str(value)})
        for field in ("key_usage", "issuer_constraint_issues",
                      "constraint_notes", "principals", "critical_options",
                      "extensions", "unknown_critical_options",
                      "certificate_notes", "validity_notes",
                      "revocation_reasons",
                      "revoked_by", "krl_notes",
                      "explicit_key_fingerprints_sha256",
                      "host_patterns", "authorized_keys_options",
                      "unknown_authorized_keys_options",
                      "principals_restriction", "line_notes",
                      "trusted_principals", "sshd_trusted_principals",
                      "sshd_trust_blockers", "sshd_trust_conditions",
                      "trust_blockers",
                      "trust_conditions"):
            if asset.get(field):
                properties.append({
                    "name": f"pqc-lab:{field.replace('_', '-')}",
                    "value": ",".join(str(v) for v in asset[field])})
        if kind in ("certificate", "ssh-certificate"):
            # The subject key is its own related-crypto-material
            # component so subjectPublicKeyRef points at key material,
            # not at the algorithm component.
            key_ref = f"crypto/certificate-subject-key/{i}-{_slug(algorithm)}"
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": f"{algorithm} subject public key "
                        f"({asset.get('file', '')})",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key", "algorithmRef": ref},
                },
                "evidence": {"occurrences": [
                    {"location": str(asset.get("file", ""))}]},
                "properties": properties,
            })
            cert_props: dict = {
                "certificateFormat":
                    "OpenSSH" if kind == "ssh-certificate" else "X.509",
                "subjectPublicKeyRef": key_ref}
            for asset_field, prop in (
                    ("subject", "subjectName"), ("issuer", "issuerName"),
                    ("not_valid_before", "notValidBefore"),
                    ("not_valid_after", "notValidAfter")):
                if asset.get(asset_field):
                    cert_props[prop] = asset[asset_field]
            suffix = str(asset.get("file", "")).rsplit(".", 1)
            if len(suffix) == 2 and suffix[1] and "/" not in suffix[1]:
                cert_props["certificateExtension"] = suffix[1]
            if asset.get("signature_algorithm"):
                cert_props["signatureAlgorithmRef"] = algorithm_ref(
                    asset["signature_algorithm"],
                    _signature_vulnerable(asset["signature_algorithm"],
                                          asset))
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/certificate/{i}-{_slug(algorithm)}",
                "name": f"{algorithm} certificate ({asset.get('file', '')})",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": cert_props,
                },
                "evidence": {"occurrences": [
                    {"location": str(asset.get("file", ""))}]},
                "properties": properties,
            })
        elif kind == "sshd-config":
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/sshd-config/{i}",
                "name": f"sshd_config trust store ({asset.get('file', '')})",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "other",
                    },
                },
                "evidence": {"occurrences": [
                    {"location": str(asset.get("file", ""))}]},
                "properties": properties,
            })
        elif kind == "ssh-krl":
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/ssh-krl/{i}",
                "name": f"OpenSSH KRL ({asset.get('file', '')})",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "other",
                    },
                },
                "evidence": {"occurrences": [
                    {"location": str(asset.get("file", ""))}]},
                "properties": properties,
            })
        elif kind in ("certificate-revocation-list", "dh-parameters",
                      "ec-parameters", "pkcs7"):
            # Revocation lists, domain parameters and PKCS#7
            # containers are not certificates and not bare key
            # material: related material of type "other". The
            # algorithm ref (signature algorithm for a CRL, DH/EC
            # for parameters) carries the classification; a PKCS#7
            # container gets none.
            props = {"type": "other"}
            if ref is not None:
                props["algorithmRef"] = ref
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/{kind}/{i}-{_slug(algorithm)}",
                "name": f"{algorithm} {kind} "
                        f"({asset.get('file', '')})",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": props,
                },
                "evidence": {"occurrences": [
                    {"location": str(asset.get("file", ""))}]},
                "properties": properties,
            })
        elif kind == "certificate-request":
            # A PKCS#10 request is not a certificate and not bare key
            # material: related material of type "other", with the
            # subject algorithm ref and kind property carrying detail.
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/certificate-request/{i}-{_slug(algorithm)}",
                "name": f"{algorithm} certificate request "
                        f"({asset.get('file', '')})",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "other",
                        "algorithmRef": ref,
                    },
                },
                "evidence": {"occurrences": [
                    {"location": str(asset.get("file", ""))}]},
                "properties": properties,
            })
        else:
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/public-key/{i}-{_slug(algorithm)}",
                "name": f"{algorithm} public key ({asset.get('file', '')})",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key",
                        "algorithmRef": ref,
                    },
                },
                "evidence": {"occurrences": [
                    {"location": str(asset.get("file", ""))}]},
                "properties": properties,
            })
    return components


def to_cbom(report: dict, *, timestamp: str | None = None,
            inventory: dict | None = None) -> dict:
    """Convert a ``scanner.scan()`` report dict to a CycloneDX 1.6 CBOM.

    With ``inventory`` (a ``key_inventory.inventory()`` report), each
    certificate/key asset is emitted alongside the algorithm
    components; algorithm components are deduplicated by name.
    """
    grouped: dict[str, list[dict]] = {}
    documentation_excluded = 0
    for finding in report.get("findings", []):
        if finding.get("context") == "documentation":
            # A .md mention is not a cryptographic asset in use
            # (issue #10 item 4): listing it as an RSA component
            # would claim an asset the scan never saw. Counted in
            # metadata below so the exclusion is visible, not silent.
            documentation_excluded += 1
            continue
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

    if inventory is not None:
        existing = {c["name"]: c["bom-ref"] for c in components}
        components.extend(_asset_components(inventory, existing))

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
                # None = not scored (0 files read, issue #10 item 1);
                # say so instead of serializing the literal "None".
                {"name": "pqc-lab:readiness-score",
                 "value": ("not-scored (0 files scanned)"
                           if report.get("readiness_score") is None
                           else str(report.get("readiness_score", "")))},
                {"name": "pqc-lab:caveat", "value": str(report.get("caveat", ""))},
            ] + ([{"name": "pqc-lab:documentation-findings-excluded",
                   "value": str(documentation_excluded)}]
                 if documentation_excluded else [])
            + ([{"name": "pqc-lab:key-inventory-summary",
                   "value": ", ".join(
                       f"{k}={v}" for k, v in
                       inventory.get("summary", {}).items())},
                  {"name": "pqc-lab:key-inventory-caveat",
                   "value": str(inventory.get("caveat", ""))}]
                 if inventory is not None else []),
        },
        "components": components,
        "dependencies": [
            {
                "ref": "pqc-lab/scan-target",
                "dependsOn": [c["bom-ref"] for c in components],
            }
        ],
    }


def inventory_to_cbom(inventory: dict, *, timestamp: str | None = None) -> dict:
    """Export a ``key_inventory.inventory()`` report alone as a CBOM."""
    return to_cbom(
        {"target": inventory.get("target", "key-inventory"),
         "findings": [], "readiness_score": "", "caveat": ""},
        timestamp=timestamp, inventory=inventory)
