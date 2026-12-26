"""Public-key / certificate inventory (stdlib only).

Pattern scanning finds crypto *mentions* in code; this module inventories
crypto *assets* actually present in a tree: X.509 certificates and
SubjectPublicKeyInfo PEM blocks, plus OpenSSH public-key lines
(``authorized_keys`` / ``*.pub``). Each asset is classified by algorithm
OID / SSH key type as quantum-vulnerable (RSA, ECDSA/ECDH curves,
Ed25519/Ed448, X25519/X448, DSA, DH), post-quantum (ML-KEM, ML-DSA,
SLH-DSA, XMSS), or unknown.

Private-key PEM blocks are counted and skipped without parsing their
contents: an inventory never needs private material.

Honest scope: this reads algorithm identifiers and key sizes only. It
does not validate certificate chains, expiry, revocation, or whether a
key is actually in use; an unknown OID is reported as unknown, never
guessed.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import struct
from pathlib import Path

# OID -> (label, quantum_vulnerable). PQC OIDs: NIST CSOR arcs
# 2.16.840.1.101.3.4.3 (signatures) and .4.4 (KEMs), as used by
# RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA) and RFC 9935 (ML-KEM) X.509
# profiles; cross-checked against Red Hat's RHEL 10 PQC interop table
# 2026-12-26.
_ALGORITHMS: dict[str, tuple[str, bool]] = {
    "1.2.840.113549.1.1.1": ("RSA", True),
    "1.2.840.113549.1.1.10": ("RSA-PSS", True),
    "1.2.840.10045.2.1": ("EC", True),
    "1.2.840.10040.4.1": ("DSA", True),
    "1.2.840.113549.1.3.1": ("DH", True),
    "1.3.101.110": ("X25519", True),
    "1.3.101.111": ("X448", True),
    "1.3.101.112": ("Ed25519", True),
    "1.3.101.113": ("Ed448", True),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", False),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", False),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", False),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", False),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", False),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", False),
}
_SLH_DSA = [
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
]
for _i, _name in enumerate(_SLH_DSA):
    _ALGORITHMS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = (_name, False)

_CURVES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}

# Certificate signature-algorithm OIDs worth naming in an inventory.
_SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

_SSH_TYPES: dict[str, tuple[str, bool]] = {
    "ssh-rsa": ("RSA", True),
    "ssh-dss": ("DSA", True),
    "ecdsa-sha2-nistp256": ("ECDSA P-256", True),
    "ecdsa-sha2-nistp384": ("ECDSA P-384", True),
    "ecdsa-sha2-nistp521": ("ECDSA P-521", True),
    "ssh-ed25519": ("Ed25519", True),
    "sk-ssh-ed25519@openssh.com": ("Ed25519 (security key)", True),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA P-256 (security key)", True),
    "ssh-xmss@openssh.com": ("XMSS", False),
}

_PEM_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
_SSH_RE = re.compile(
    r"^(?:\S+\s+)?(ssh-rsa|ssh-dss|ssh-ed25519|ssh-xmss@openssh\.com|"
    r"ecdsa-sha2-nistp(?:256|384|521)|sk-[\w.@-]+)\s+([A-Za-z0-9+/=]{20,})",
    re.M)


# --- minimal DER reader -------------------------------------------------
def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Return (tag, content, next_offset) for one DER TLV."""
    if offset + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag: not needed for SPKI/certs
        raise ValueError("multi-byte DER tag unsupported")
    first_len = data[offset]
    offset += 1
    if first_len & 0x80:
        n = first_len & 0x7F
        if n == 0 or n > 4 or offset + n > len(data):
            raise ValueError("bad DER length")
        length = int.from_bytes(data[offset:offset + n], "big")
        offset += n
    else:
        length = first_len
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER value")
    return tag, data[offset:end], end


def _children(content: bytes) -> list[tuple[int, bytes]]:
    out, offset = [], 0
    while offset < len(content):
        tag, value, offset = _read_tlv(content, offset)
        out.append((tag, value))
    return out


def _decode_oid(content: bytes) -> str:
    if not content:
        raise ValueError("empty OID")
    arcs = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    if content[-1] & 0x80:
        raise ValueError("truncated OID arc")
    return ".".join(str(a) for a in arcs)


def _algorithm_of(spki_content: bytes) -> dict:
    """Classify one SubjectPublicKeyInfo SEQUENCE content."""
    parts = _children(spki_content)
    if len(parts) != 2 or parts[0][0] != 0x30 or parts[1][0] != 0x03:
        raise ValueError("not a SubjectPublicKeyInfo")
    alg_parts = _children(parts[0][1])
    if not alg_parts or alg_parts[0][0] != 0x06:
        raise ValueError("SPKI without algorithm OID")
    oid = _decode_oid(alg_parts[0][1])
    label, vulnerable = _ALGORITHMS.get(oid, (f"unknown ({oid})", None))
    asset: dict = {"algorithm": label, "oid": oid,
                   "quantum_vulnerable": vulnerable}
    bit_string = parts[1][1]
    if bit_string:
        asset["public_key_bytes"] = len(bit_string) - 1  # minus unused-bits
    if oid == "1.2.840.10045.2.1" and len(alg_parts) > 1 \
            and alg_parts[1][0] == 0x06:
        curve_oid = _decode_oid(alg_parts[1][1])
        asset["curve"] = _CURVES.get(curve_oid, curve_oid)
        if asset["curve"] in _CURVES.values():
            asset["algorithm"] = f"EC {asset['curve']}"
    if oid == "1.2.840.113549.1.1.1" and len(bit_string) > 1:
        try:  # RSAPublicKey ::= SEQUENCE { modulus INTEGER, exponent }
            tag, seq, _ = _read_tlv(bit_string, 1)
            if tag == 0x30:
                modulus = _children(seq)[0][1].lstrip(b"\x00")
                asset["key_bits"] = int.from_bytes(modulus, "big").bit_length()
        except (ValueError, IndexError):
            pass  # size is best-effort; the OID classification stands
    return asset


def _certificate_asset(der: bytes) -> dict:
    tag, cert, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("certificate is not a SEQUENCE")
    parts = _children(cert)
    if len(parts) != 3 or parts[0][0] != 0x30:
        raise ValueError("not an X.509 certificate")
    tbs = _children(parts[0][1])
    idx = 1 if tbs and tbs[0][0] == 0xA0 else 0  # [0] version, optional
    # tbs: serial, signature, issuer, validity, subject, SPKI, ...
    if len(tbs) < idx + 6:
        raise ValueError("truncated TBSCertificate")
    spki = tbs[idx + 5]
    if spki[0] != 0x30:
        raise ValueError("certificate without SPKI")
    asset = _algorithm_of(spki[1])
    asset["kind"] = "certificate"
    sig_parts = _children(parts[1][1]) if parts[1][0] == 0x30 else []
    if sig_parts and sig_parts[0][0] == 0x06:
        sig_oid = _decode_oid(sig_parts[0][1])
        asset["signature_algorithm"] = _SIGNATURE_ALGORITHMS.get(
            sig_oid, _ALGORITHMS.get(sig_oid, (sig_oid,))[0])
        asset["signature_oid"] = sig_oid
    return asset


def _ssh_asset(key_type: str, blob_b64: str) -> dict | None:
    try:
        blob = base64.b64decode(blob_b64, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(blob) < 4:
        return None
    (name_len,) = struct.unpack(">I", blob[:4])
    if 4 + name_len > len(blob) \
            or blob[4:4 + name_len].decode("ascii", "replace") != key_type:
        return None  # blob must self-describe as the claimed type
    label, vulnerable = _SSH_TYPES.get(key_type, (key_type, None))
    asset: dict = {"kind": "ssh-public-key", "algorithm": label,
                   "ssh_type": key_type, "quantum_vulnerable": vulnerable}
    if key_type == "ssh-rsa":  # string type, mpint e, mpint n
        offset = 4 + name_len
        try:
            for _ in range(2):
                (field_len,) = struct.unpack(">I", blob[offset:offset + 4])
                offset += 4
                field = blob[offset:offset + field_len]
                offset += field_len
            asset["key_bits"] = int.from_bytes(
                field.lstrip(b"\x00"), "big").bit_length()
        except (struct.error, IndexError):
            pass
    return asset


def inventory_text(text: str, source: str) -> tuple[list[dict], int]:
    """Assets in one file's text; returns (assets, private_blocks_skipped)."""
    assets: list[dict] = []
    private_skipped = 0
    for match in _PEM_RE.finditer(text):
        label, body = match.group(1).strip(), match.group(2)
        if "PRIVATE KEY" in label:
            private_skipped += 1
            continue
        if label not in ("CERTIFICATE", "PUBLIC KEY"):
            continue
        try:
            der = base64.b64decode(re.sub(r"\s+", "", body), validate=True)
            if label == "CERTIFICATE":
                asset = _certificate_asset(der)
            else:
                tag, content, _ = _read_tlv(der, 0)
                if tag != 0x30:
                    continue
                asset = _algorithm_of(content)
                asset["kind"] = "public-key"
        except (ValueError, binascii.Error, IndexError):
            continue  # malformed block: not an asset, never guessed
        asset["file"] = source
        assets.append(asset)
    for match in _SSH_RE.finditer(text):
        asset = _ssh_asset(match.group(1), match.group(2))
        if asset:
            asset["file"] = source
            assets.append(asset)
    return assets, private_skipped


_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}


def inventory(root: str | Path) -> dict:
    root = Path(root)
    paths = [root] if root.is_file() else sorted(
        p for p in root.rglob("*")
        if p.is_file() and not any(part in _SKIP_DIRS for part in p.parts))
    assets: list[dict] = []
    private_skipped = 0
    files_scanned = 0
    for path in paths:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue  # binary (DER files are out of scope for now)
        files_scanned += 1
        found, skipped = inventory_text(
            raw.decode("utf-8", "ignore"),
            str(path.relative_to(root)) if root.is_dir() else path.name)
        assets.extend(found)
        private_skipped += skipped
    vulnerable = sum(1 for a in assets if a["quantum_vulnerable"] is True)
    pqc = sum(1 for a in assets if a["quantum_vulnerable"] is False)
    unknown = sum(1 for a in assets if a["quantum_vulnerable"] is None)
    return {
        "target": str(root),
        "files_scanned": files_scanned,
        "assets": assets,
        "summary": {"total": len(assets), "quantum_vulnerable": vulnerable,
                    "post_quantum": pqc, "unknown": unknown,
                    "private_key_blocks_skipped": private_skipped},
        "caveat": "Algorithm inventory only: no chain/expiry/revocation "
                  "validation, and presence in a tree does not prove a "
                  "key is in use. Private-key blocks are counted, never "
                  "parsed.",
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    p = argparse.ArgumentParser(
        description="Inventory X.509/SSH public-key assets and classify "
                    "them quantum-vulnerable vs post-quantum.")
    p.add_argument("target", help="File or directory to inventory")
    p.add_argument("--json", dest="json_out", help="Write JSON report here")
    p.add_argument("--cbom", dest="cbom_out",
                   help="Write CycloneDX 1.6 CBOM (certificate/key assets) here")
    args = p.parse_args(argv)
    report = inventory(args.target)
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(report, indent=2), encoding="utf-8")
    if args.cbom_out:
        from .cbom import inventory_to_cbom

        Path(args.cbom_out).write_text(
            json.dumps(inventory_to_cbom(report), indent=2), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    for asset in report["assets"]:
        flag = {True: "VULNERABLE", False: "PQC", None: "UNKNOWN"}[
            asset["quantum_vulnerable"]]
        print(f"{flag:10} {asset['algorithm']:28} {asset['kind']:15} "
              f"{asset['file']}")
    return 1 if report["summary"]["quantum_vulnerable"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
