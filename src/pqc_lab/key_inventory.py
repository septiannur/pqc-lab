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

Certificates also yield subject/issuer names (rendered in DER order,
``CN=..., O=...``), validity bounds as ISO-8601 UTC (so a CBOM export
can fill ``certificateProperties``), subjectAltName dNSNames, and --
when a clock is supplied -- a validity status (``valid`` /
``expiring`` / ``expired`` / ``not_yet_valid``). DER-binary files are read
only for ``.der``/``.cer``/``.crt``/``.crl``/``.p7b``/``.p7c`` names and
only when one DER SEQUENCE consumes the whole file and parses
structurally as a certificate, PKCS#7 container, CRL or SPKI (in that
order), so random binaries and private-key DER are never guessed at.
PEM text in a DER-named file (a ``.crt`` holding PEM is common) still
goes through the text path; a DER-named file that yields nothing
recognised at all is counted per suffix in ``malformed_der_files``
instead of passing silently. PEM labels are captured loosely
(hyphens, lowercase, underscores) so unhandled labels are counted,
never invisible; handled labels still match exactly, and a block
whose END label differs from its BEGIN label is counted malformed
without swallowing the next block.

Certificates also carry a SHA-256 fingerprint and subject/authority
key identifiers, and ``link_chains`` matches each issuer to the
inventoried certificates (self-issued / linked / orphan / ambiguous)
and then verifies the certificate signature over the exact
TBSCertificate DER against the issuer's public key where stdlib
arithmetic allows it honestly: RSA PKCS#1 v1.5 and RSA-PSS, ECDSA on
P-256/P-384/P-521/secp256k1, Ed25519 and DSA, all in pure Python
(inventory/measurement only -- not constant-time, not a production
verifier). A self-issued certificate whose signature verifies is
upgraded to ``self_signed``; a linked one gains
``signature_status: verified``. Ed448, ML-DSA, SLH-DSA and unknown
signature algorithms are reported ``unverifiable_here``, never
guessed, and a signature that does not verify is ``invalid`` even
when name linkage linked it (a forged issuer name is exactly that).

Certificates also yield basicConstraints (cA / pathLenConstraint)
and keyUsage, each reported ``present`` / ``absent`` / ``malformed``
(absent is never assumed CA, a duplicate or non-DER extension is
malformed, never silently picked). When a distinct issuer's
signature verifies, the issuer is assessed against those two
extensions only: ``issuer_constraint_status`` is ``violated`` for a
non-CA issuer or a keyUsage without keyCertSign, ``unknown`` when
basicConstraints is absent/malformed, ``satisfied`` only for a CA
issuer whose keyUsage (if present) allows certificate signing, and
``not_checked`` for self-issued, orphan, ambiguous, invalid-signature
or unverifiable cases. A CA certificate's pathLenConstraint is
compared with the deepest inventoried chain of intermediate
certificates below it (``path_len_exceeded``); the deepest
certificate itself is a target and does not count, matching
``openssl verify``.

OpenSSH certificates (``*-cert-v01@openssh.com``) are parsed per
PROTOCOL.certkeys: user/host type, serial, key ID, principals,
validity window (0 / 2**64-1 bounds are always/forever and carry no
expiry flag), critical options and extensions (unknown critical
options are flagged -- OpenSSH rejects such certificates), the
embedded CA key and its fingerprint, and the CA signature, verified
in pure Python for RSA (ssh-rsa / rsa-sha2-256/512), ECDSA, Ed25519
and DSA CAs; security-key and XMSS CA signatures are
``unverifiable_here``. The asset is quantum-vulnerable when either
the subject key or the CA key is classical. A verified SSH
certificate signature proves only internal consistency -- anyone can
mint a CA -- never that the CA is trusted.

SSH key lines are parsed structurally, not just scanned for a key
blob: ``@cert-authority`` / ``@revoked`` known_hosts markers with
their host-pattern lists (wildcards, negation, ``[host]:port`` and
hashed ``|1|`` HMAC-SHA1 hostnames) and authorized_keys option
prefixes (comma-separated, quoted values may contain spaces;
unknown option names are flagged, a malformed prefix never guesses
a key). ``match_trust_lines`` then links each OpenSSH certificate to
trust lines in the same tree by CA fingerprint: a user certificate
against ``cert-authority`` authorized_keys lines (a ``principals=``
option restricts which certificate principals are accepted; without
it the line trusts the CA for the account owning the file, which an
inventory cannot name), a host certificate against
``@cert-authority`` known_hosts lines (host patterns matched against
the certificate's host principals). Signature-invalid,
unknown-critical-option, expired, KRL-revoked and
``@revoked``-marked certificates are reported
``trusted_but_blocked``, never simply trusted. A zero-length
principals field means the certificate is valid for *any* principal
of its type (PROTOCOL.certkeys), not for none. Trust lines outside
the tree (``TrustedUserCAKeys``, system known_hosts) are not seen,
so ``no_ca_line_in_tree`` claims nothing about acceptance anywhere.

OpenSSH key revocation lists (KRLs, PROTOCOL.krl) found in a tree are
parsed strictly (magic, format version 1, header, certificate /
explicit-key / SHA1 / SHA256 fingerprint / extension / signature
sections) and cross-checked against the inventoried SSH keys and
certificates, mirroring ``ssh-keygen -Q`` semantics as measured
against OpenSSH 9.6: explicit-key and fingerprint sections match a
plain key and also a certificate's subject key (never the certificate
blob itself), certificate sections match by CA fingerprint (an empty
CA applies to all CAs) plus serial list/range/bitmap or key ID, an
unknown section or a critical extension makes the KRL malformed
(OpenSSH refuses to load it), and a signature section is flagged,
never verified here. ``revocation_status`` is ``revoked``,
``not_revoked_by_inventoried_krl`` (only the KRLs in this tree were
checked -- absence from them is not proof a key is accepted
anywhere), or ``not_checked`` when no KRL was inventoried. A file
that carries KRL evidence -- the ``SSHKRL`` magic (or a magic-shaped
prefix: truncated magic, wrong byte after ``SSHKRL\n``, magic behind
leading whitespace/BOM), a ``.krl`` suffix, or a binary
``revoked_keys`` name -- but does not parse as a KRL is named in
``summary.malformed_krl_files`` and makes the inventory incomplete
(exit 2 when nothing vulnerable was found), never silently dropped:
a malformed KRL's revocations are unknown, so SSH assets it might
have revoked also carry ``revocation_check_incomplete``. A text
``revoked_keys`` file goes through the text path instead, since
sshd's RevokedKeys also accepts a plain public-key list; one that
recognises no key and is not just comments/empty is counted
malformed the same way.

Honest scope: a verified signature proves the issuer key signed
these exact bytes; it is NOT chain validation. Trust anchors,
name constraints, policy and revocation
are not checked, expiry is a separate clock comparison, and presence
in a tree does not prove a key is in use. An unknown OID is reported
as unknown, never guessed. Raw DER needed for verification is kept
as an attribute on the asset dict, never serialized; copying an
asset to a plain dict drops it and verification then honestly
reports ``unverifiable_here``.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import struct
from datetime import datetime, timedelta, timezone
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

# HashSLH-DSA (RFC 9909 section 3): pre-hash variants, sigAlgs
# 35-46 on the same NIST CSOR arc; same OID for public key and
# signature, parameters MUST be absent. HashSLH-DSA keys are not
# interchangeable with pure SLH-DSA (.20-.31) keys.
_HASH_SLH_DSA = [
    "HashSLH-DSA-SHA2-128s-with-SHA256",
    "HashSLH-DSA-SHA2-128f-with-SHA256",
    "HashSLH-DSA-SHA2-192s-with-SHA512",
    "HashSLH-DSA-SHA2-192f-with-SHA512",
    "HashSLH-DSA-SHA2-256s-with-SHA512",
    "HashSLH-DSA-SHA2-256f-with-SHA512",
    "HashSLH-DSA-SHAKE-128s-with-SHAKE128",
    "HashSLH-DSA-SHAKE-128f-with-SHAKE128",
    "HashSLH-DSA-SHAKE-192s-with-SHAKE256",
    "HashSLH-DSA-SHAKE-192f-with-SHAKE256",
    "HashSLH-DSA-SHAKE-256s-with-SHAKE256",
    "HashSLH-DSA-SHAKE-256f-with-SHAKE256",
]
for _i, _name in enumerate(_HASH_SLH_DSA):
    _ALGORITHMS[f"2.16.840.1.101.3.4.3.{35 + _i}"] = (_name, False)

# Composite ML-DSA (RFC 10073): pkix alg arc 1.3.6.1.5.5.7.6.37-.54;
# same OID for public key and signature, parameters MUST be absent.
# Verification requires BOTH component signatures, so breaking the
# classical component alone (Shor) does not forge -- hence
# vulnerable=False, the same verdict class as hybrid TLS groups.
# This is not a quantum-proof claim: the classical component remains
# subject to IR 8547 deprecation as a standalone algorithm.
# Prototype Entrust-arc composite OIDs from early drafts are NOT
# mapped; draft OIDs are never guessed.
_COMPOSITE_ML_DSA = [
    "MLDSA44-RSA2048-PSS-SHA256 (composite)",
    "MLDSA44-RSA2048-PKCS15-SHA256 (composite)",
    "MLDSA44-Ed25519-SHA512 (composite)",
    "MLDSA44-ECDSA-P256-SHA256 (composite)",
    "MLDSA65-RSA3072-PSS-SHA512 (composite)",
    "MLDSA65-RSA3072-PKCS15-SHA512 (composite)",
    "MLDSA65-RSA4096-PSS-SHA512 (composite)",
    "MLDSA65-RSA4096-PKCS15-SHA512 (composite)",
    "MLDSA65-ECDSA-P256-SHA512 (composite)",
    "MLDSA65-ECDSA-P384-SHA512 (composite)",
    "MLDSA65-ECDSA-brainpoolP256r1-SHA512 (composite)",
    "MLDSA65-Ed25519-SHA512 (composite)",
    "MLDSA87-ECDSA-P384-SHA512 (composite)",
    "MLDSA87-ECDSA-brainpoolP384r1-SHA512 (composite)",
    "MLDSA87-Ed448-SHAKE256 (composite)",
    "MLDSA87-RSA3072-PSS-SHA512 (composite)",
    "MLDSA87-RSA4096-PSS-SHA512 (composite)",
    "MLDSA87-ECDSA-P521-SHA512 (composite)",
]
for _i, _name in enumerate(_COMPOSITE_ML_DSA):
    _ALGORITHMS[f"1.3.6.1.5.5.7.6.{37 + _i}"] = (_name, False)

_CURVES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}

# Certificate signature-algorithm OIDs worth naming in an inventory.
_SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.3": "dsa-with-SHA1",
    "2.16.840.1.101.3.4.3.1": "dsa-with-SHA224",
    "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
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

# PEM block capture is deliberately looser than RFC 7468 section 3
# (label = labelchar *(["-"/SP] labelchar)): hyphenated, lowercase
# and underscore labels must be *counted* (unhandled / private-key
# skipped), never invisible, while handled labels still match
# exactly in inventory_text. The label must start and end with an
# alphanumeric so the "-----" delimiter is unambiguous against a
# hyphen inside the label. The body may not contain another BEGIN
# line, so a block with a missing/mismatched END cannot swallow the
# following block; the END label is captured separately and a
# mismatch is counted malformed instead of matching silently.
_PEM_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9 _-]*[A-Za-z0-9])?"
_PEM_RE = re.compile(
    r"-----BEGIN[ ]+(" + _PEM_LABEL + r")[ ]?-----"
    r"((?:(?!-----BEGIN ).)*?)"
    r"-----END[ ]+(" + _PEM_LABEL + r")[ ]?-----", re.S)

# OpenSSH certificate type -> subject key type (PROTOCOL.certkeys).
_SSH_CERT_TYPES: dict[str, str] = {
    "ssh-rsa-cert-v01@openssh.com": "ssh-rsa",
    "ssh-dss-cert-v01@openssh.com": "ssh-dss",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com": "ecdsa-sha2-nistp521",
    "ssh-ed25519-cert-v01@openssh.com": "ssh-ed25519",
    "sk-ssh-ed25519-cert-v01@openssh.com": "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com":
        "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-xmss-cert-v01@openssh.com": "ssh-xmss@openssh.com",
}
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


def _child_spans(content: bytes) -> list[tuple[int, bytes, bytes]]:
    """(tag, content, raw TLV bytes) per child; raw bytes are exact DER."""
    out, offset = [], 0
    while offset < len(content):
        start = offset
        tag, value, offset = _read_tlv(content, offset)
        out.append((tag, value, content[start:offset]))
    return out


class _CertificateAsset(dict):
    """Certificate asset dict carrying raw DER as attributes.

    Attributes are not dict items, so JSON/CBOM serialization sees
    only the inventory fields; verification needs the exact
    TBSCertificate/signature/SPKI bytes.
    """

    __slots__ = ("_tbs_der", "_signature", "_signature_params",
                 "_spki_der", "_inner_signature_oid")


def _decode_oid(content: bytes) -> str:
    """Decode OID content bytes per X.690.

    Every subidentifier is one base-128 value; the first encodes
    40*arc0+arc1 and may itself be multi-byte (arc0=2 allows
    arc1 >= 40, e.g. 2.48 encodes as 0x81 0x00). Non-minimal DER
    (leading 0x80 in a subidentifier), empty and truncated content
    are rejected, never guessed.
    """
    if not content:
        raise ValueError("empty OID")
    subidentifiers = []
    value = 0
    at_start = True
    for byte in content:
        if at_start and byte == 0x80:
            raise ValueError("non-minimal OID subidentifier")
        at_start = False
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            subidentifiers.append(value)
            value = 0
            at_start = True
    if not at_start:
        raise ValueError("truncated OID arc")
    first = subidentifiers[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    arcs.extend(subidentifiers[1:])
    return ".".join(str(a) for a in arcs)


# X.500 attribute OIDs worth naming; anything else renders as its OID.
_ATTR_NAMES = {
    "2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber",
    "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.4.12": "title", "2.5.4.17": "postalCode",
    "2.5.4.41": "name", "2.5.4.42": "GN", "2.5.4.43": "initials",
    "2.5.4.46": "dnQualifier", "2.5.4.65": "pseudonym",
    "2.5.4.72": "role", "2.5.4.97": "organizationIdentifier",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.1": "UID",
    "0.9.2342.19200300.100.1.25": "DC",
}

_STRING_TAGS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii",
                0x1A: "ascii", 0x14: "latin-1",  # TeletexString approx.
                0x1E: "utf-16-be", 0x1C: "utf-32-be"}


def _escape_dn(value: str) -> str:
    out = []
    for i, ch in enumerate(value):
        if ch in ',=+<>#;"\\' or (ch == " " and i in (0, len(value) - 1)):
            out.append("\\")
        out.append(ch)
    return "".join(out)


def _render_name(content: bytes) -> str | None:
    """RDNSequence content -> 'CN=..., O=...' in DER order, or None."""
    try:
        rdns = _children(content)
    except ValueError:
        return None
    rendered = []
    for tag, rdn in rdns:
        if tag != 0x31:  # SET OF AttributeTypeAndValue
            return None
        values = []
        try:
            for atv_tag, atv in _children(rdn):
                if atv_tag != 0x30:
                    return None
                parts = _children(atv)
                if len(parts) != 2 or parts[0][0] != 0x06:
                    return None
                oid = _decode_oid(parts[0][1])
                encoding = _STRING_TAGS.get(parts[1][0])
                if encoding is None:
                    value = "#" + parts[1][1].hex()
                else:
                    value = parts[1][1].decode(encoding, "replace")
                values.append(
                    f"{_ATTR_NAMES.get(oid, oid)}={_escape_dn(value)}")
        except ValueError:
            return None
        if values:
            rendered.append("+".join(values))
    return ", ".join(rendered) or None


_TIME_RE = re.compile(
    r"^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?"
    r"(?:\.\d+)?(Z|[+-]\d{4})$")


def _parse_time(tag: int, content: bytes) -> str | None:
    """UTCTime/GeneralizedTime content -> ISO-8601 UTC, or None."""
    match = _TIME_RE.match(content.decode("ascii", "replace"))
    if not match or tag not in (0x17, 0x18):
        return None
    year, month, day, hour, minute, second, zone = match.groups()
    if len(year) != (2 if tag == 0x17 else 4):
        return None
    year = int(year)
    if tag == 0x17:  # UTCTime: RFC 5280 pivot at 50
        if year > 99:
            return None
        year += 2000 if year < 50 else 1900
    offset = timedelta()
    if zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        offset = sign * timedelta(hours=int(zone[1:3]),
                                  minutes=int(zone[3:5]))
    try:
        moment = datetime(year, int(month), int(day), int(hour),
                          int(minute), int(second or 0),
                          tzinfo=timezone(offset))
        # A zone offset can push a year-9999 (or year-1) bound out
        # of the representable range in UTC; that bound is absent,
        # never a reason to lose the whole asset (issue #10 item 7
        # class, found in adversarial review of iteration 49).
        return moment.astimezone(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return None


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


def _extensions(tbs: list[tuple[int, bytes]], idx: int) -> dict[str, bytes]:
    """{extension OID: extnValue bytes} from the [3] extensions, or {}."""
    for tag, content in tbs[idx + 6:]:
        if tag != 0xA3:  # [3] EXPLICIT Extensions
            continue
        try:
            wrappers = _children(content)
            if len(wrappers) != 1 or wrappers[0][0] != 0x30:
                return {}
            extensions = _children(wrappers[0][1])
        except ValueError:
            return {}
        out: dict[str, bytes] = {}
        for ext_tag, ext in extensions:
            if ext_tag != 0x30:
                continue
            try:
                parts = _children(ext)
                if len(parts) < 2 or parts[0][0] != 0x06:
                    continue
                value = parts[-1]  # extnValue OCTET STRING (critical opt.)
                if value[0] == 0x04:
                    out.setdefault(_decode_oid(parts[0][1]), value[1])
            except ValueError:
                continue
        return out
    return {}


def _extensions_detailed(tbs: list[tuple[int, bytes]],
                         idx: int) -> dict[str, list[tuple[bytes, bool]]]:
    """{OID: [(extnValue bytes, critical), ...]} strict extension parse.

    Unlike :func:`_extensions` (lax, for SAN/key identifiers), an
    extension here must be exactly SEQUENCE { OID, [BOOLEAN critical],
    OCTET STRING } with a DER BOOLEAN (0x00/0xFF); anything else is
    recorded with value ``None``, which the caller treats as
    malformed. Duplicates
    are preserved so the caller can flag them (RFC 5280 forbids more
    than one instance of an extension).
    """
    for tag, content in tbs[idx + 6:]:
        if tag != 0xA3:
            continue
        try:
            wrappers = _children(content)
            if len(wrappers) != 1 or wrappers[0][0] != 0x30:
                return {}
            extensions = _children(wrappers[0][1])
        except ValueError:
            return {}
        out: dict[str, list] = {}
        for ext_tag, ext in extensions:
            if ext_tag != 0x30:
                continue
            try:
                parts = _children(ext)
            except ValueError:
                continue
            if len(parts) < 2 or parts[0][0] != 0x06:
                continue
            try:
                oid = _decode_oid(parts[0][1])
            except ValueError:
                continue
            critical, value, ok = False, None, True
            rest = parts[1:]
            if rest and rest[0][0] == 0x01:  # critical BOOLEAN
                if rest[0][1] not in (b"\x00", b"\xff"):
                    ok = False
                critical = rest[0][1] == b"\xff"
                rest = rest[1:]
            if len(rest) != 1 or rest[0][0] != 0x04:
                ok = False
            else:
                value = rest[0][1]
            out.setdefault(oid, []).append(
                (value if ok else None, critical))
        return out
    return {}


_KEY_USAGE_BITS = (
    "digital_signature", "non_repudiation", "key_encipherment",
    "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
    "encipher_only", "decipher_only",
)


def _ca_constraints(tbs: list[tuple[int, bytes]], idx: int) -> dict:
    """basicConstraints (2.5.29.19) + keyUsage (2.5.29.15) fields.

    Each extension is ``present`` / ``absent`` / ``malformed``;
    malformed covers duplicates, non-DER BOOLEAN/INTEGER/BIT STRING
    encodings, wrong tags, extra fields and trailing bytes. Values
    are reported as encoded (e.g. a pathLenConstraint without cA is
    kept and noted, not dropped or "fixed").
    """
    exts = _extensions_detailed(tbs, idx)
    fields: dict = {}
    notes: list[str] = []

    entries = exts.get("2.5.29.19")
    if not entries:
        fields["basic_constraints_status"] = "absent"
    elif len(entries) > 1 or entries[0][0] is None:
        fields["basic_constraints_status"] = "malformed"
        if len(entries) > 1:
            notes.append("duplicate_basic_constraints_extension")
    else:
        raw, critical = entries[0]
        try:
            tag, content, end = _read_tlv(raw, 0)
            if tag != 0x30 or end != len(raw):
                raise ValueError("basicConstraints is not one SEQUENCE")
            parts = _children(content)
            is_ca, path_len = False, None
            pos = 0
            if pos < len(parts) and parts[pos][0] == 0x01:
                if parts[pos][1] not in (b"\x00", b"\xff"):
                    raise ValueError("cA is not a DER BOOLEAN")
                is_ca = parts[pos][1] == b"\xff"
                pos += 1
            if pos < len(parts) and parts[pos][0] == 0x02:
                raw_int = parts[pos][1]
                if not raw_int:
                    raise ValueError("empty pathLenConstraint INTEGER")
                path_len = int.from_bytes(raw_int, "big", signed=True)
                if path_len < 0:
                    raise ValueError("negative pathLenConstraint")
                # DER minimal encoding: no redundant leading byte.
                if len(raw_int) > 1 and (
                        (raw_int[0] == 0x00 and not raw_int[1] & 0x80)
                        or (raw_int[0] == 0xFF and raw_int[1] & 0x80)):
                    raise ValueError("non-minimal pathLenConstraint")
                pos += 1
            if pos != len(parts):
                raise ValueError("extra basicConstraints fields")
        except ValueError:
            fields["basic_constraints_status"] = "malformed"
        else:
            fields["basic_constraints_status"] = "present"
            fields["basic_constraints_critical"] = critical
            fields["is_ca"] = is_ca
            if path_len is not None:
                fields["path_len_constraint"] = path_len
                if not is_ca:
                    notes.append("path_len_constraint_without_ca")

    entries = exts.get("2.5.29.15")
    if not entries:
        fields["key_usage_status"] = "absent"
    elif len(entries) > 1 or entries[0][0] is None:
        fields["key_usage_status"] = "malformed"
        if len(entries) > 1:
            notes.append("duplicate_key_usage_extension")
    else:
        raw, critical = entries[0]
        try:
            tag, content, end = _read_tlv(raw, 0)
            if tag != 0x03 or end != len(raw) or not content:
                raise ValueError("keyUsage is not one BIT STRING")
            unused, bits = content[0], content[1:]
            if unused > 7 or (unused and not bits):
                raise ValueError("bad keyUsage unused-bits count")
            if unused and bits[-1] & ((1 << unused) - 1):
                raise ValueError("keyUsage padding bits are not zero")
            total_bits = len(bits) * 8 - unused
            usages = []
            for bit in range(total_bits):
                if bits[bit // 8] & (0x80 >> (bit % 8)):
                    usages.append(_KEY_USAGE_BITS[bit]
                                  if bit < len(_KEY_USAGE_BITS)
                                  else f"unknown_bit_{bit}")
            # DER named-bit-list: trailing zero bits must be omitted.
            if bits and total_bits and not (
                    bits[(total_bits - 1) // 8]
                    & (0x80 >> ((total_bits - 1) % 8))):
                raise ValueError("keyUsage has trailing zero bits")
        except ValueError:
            fields["key_usage_status"] = "malformed"
        else:
            fields["key_usage_status"] = "present"
            fields["key_usage_critical"] = critical
            fields["key_usage"] = usages
            if not usages:
                notes.append("key_usage_empty")
            if ("encipher_only" in usages or "decipher_only" in usages) \
                    and "key_agreement" not in usages:
                notes.append("encipher_decipher_only_without_key_agreement")
    if notes:
        fields["constraint_notes"] = notes
    return fields


def _san_dns_names(tbs: list[tuple[int, bytes]], idx: int) -> list[str]:
    """dNSName subjectAltNames from the [3] extensions, or []."""
    raw = _extensions(tbs, idx).get("2.5.29.17")
    if raw is None:
        return []
    try:
        seq_tag, names, end = _read_tlv(raw, 0)
        if seq_tag != 0x30 or end != len(raw):
            return []
        out = []
        for name_tag, name in _children(names):
            if name_tag != 0x82:  # [2] dNSName, IA5String
                continue
            try:
                dns = name.decode("ascii").strip()
            except UnicodeDecodeError:
                continue
            if dns:
                out.append(dns)
        return out
    except ValueError:
        return []


def _key_identifiers(tbs: list[tuple[int, bytes]],
                     idx: int) -> tuple[str | None, str | None]:
    """(subjectKeyIdentifier, authorityKeyIdentifier) as hex, or None.

    SKI (2.5.29.14) wraps an OCTET STRING; AKI (2.5.29.35) is a SEQUENCE
    whose [0] keyIdentifier is the only field read here. Malformed
    extensions yield None, never a guess.
    """
    exts = _extensions(tbs, idx)
    ski = aki = None
    raw = exts.get("2.5.29.14")
    if raw is not None:
        try:
            tag, content, end = _read_tlv(raw, 0)
            if tag == 0x04 and end == len(raw) and content:
                ski = content.hex()
        except ValueError:
            pass
    raw = exts.get("2.5.29.35")
    if raw is not None:
        try:
            tag, content, end = _read_tlv(raw, 0)
            if tag == 0x30 and end == len(raw):
                for field_tag, field in _children(content):
                    if field_tag == 0x80 and field:  # [0] keyIdentifier
                        aki = field.hex()
                        break
        except ValueError:
            pass
    return ski, aki


def _coerce_now(now) -> datetime:
    if isinstance(now, datetime):
        moment = now
    else:
        moment = datetime.fromisoformat(str(now).replace("Z", "+00:00"))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _epoch_iso(value: int) -> str | None:
    """ISO date for an epoch second, or None when unrepresentable.

    OpenSSH validity/generated fields are uint64, so a well-formed
    blob can carry values no calendar here can name (year > 9999, or
    beyond the platform time_t). Those are kept as raw epochs by the
    callers, never guessed into a date and never allowed to raise.
    """
    try:
        return datetime.fromtimestamp(
            value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def evaluate_validity(asset: dict, now, expiring_within_days: int = 30) -> dict:
    """Annotate a certificate asset with validity_status vs ``now``.

    No flag is added when neither validity bound was extracted.
    Boundaries: ``now == not_valid_before`` is valid, ``now ==
    not_valid_after`` is expiring (0 days left), expired only after it,
    and expiring includes exactly ``expiring_within_days`` remaining.

    SSH certificates carry raw ``valid_after_epoch`` /
    ``valid_before_epoch`` (0 = from the epoch, 2**64-1 = forever);
    those are compared as integers so an out-of-calendar-range bound
    still decides not-yet-valid / expired correctly instead of
    vanishing from the string bounds.
    """
    if expiring_within_days < 0:
        raise ValueError("expiring_within_days must be >= 0")
    moment = _coerce_now(now)
    # Re-evaluation must not leave a stale verdict behind.
    asset.pop("validity_status", None)
    asset.pop("days_until_expiry", None)
    if "valid_after_epoch" in asset or "valid_before_epoch" in asset:
        start = asset.get("valid_after_epoch") or 0
        end = asset.get("valid_before_epoch")
        if end == 2 ** 64 - 1:
            end = None  # forever: no expiry bound
        if not start and end is None:
            return asset  # always:forever carries no flag
        # Exact integer microseconds: float timestamps would blur
        # sub-second boundaries and huge end values alike.
        delta = moment - datetime(1970, 1, 1, tzinfo=timezone.utc)
        now_us = ((delta.days * 86400 + delta.seconds) * 1_000_000
                  + delta.microseconds)
        if start and now_us < start * 1_000_000:
            status = "not_yet_valid"
        elif end is not None and now_us > end * 1_000_000:
            status = "expired"
        elif end is not None and end * 1_000_000 - now_us <= \
                expiring_within_days * 86400 * 1_000_000:
            status = "expiring"
        else:
            status = "valid"
        asset["validity_status"] = status
        if end is not None:
            asset["days_until_expiry"] = \
                (end * 1_000_000 - now_us) // (86400 * 1_000_000)
        return asset
    bounds = {}
    for field in ("not_valid_before", "not_valid_after"):
        if asset.get(field):
            bounds[field] = _coerce_now(asset[field])
    if not bounds:
        return asset
    before, after = bounds.get("not_valid_before"), bounds.get("not_valid_after")
    if before is not None and moment < before:
        status = "not_yet_valid"
    elif after is not None and moment > after:
        status = "expired"
    elif after is not None and after - moment <= timedelta(
            days=expiring_within_days):
        status = "expiring"
    else:
        status = "valid"
    asset["validity_status"] = status
    if after is not None:
        asset["days_until_expiry"] = int(
            (after - moment).total_seconds() // 86400)
    return asset


def _certificate_asset(der: bytes) -> dict:
    tag, cert, cert_end = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("certificate is not a SEQUENCE")
    spans = _child_spans(cert)
    parts = [(t, c) for t, c, _raw in spans]
    if len(parts) != 3 or parts[0][0] != 0x30:
        raise ValueError("not an X.509 certificate")
    tbs = _children(parts[0][1])
    tbs_spans = _child_spans(parts[0][1])
    idx = 1 if tbs and tbs[0][0] == 0xA0 else 0  # [0] version, optional
    # tbs: serial, signature, issuer, validity, subject, SPKI, ...
    if len(tbs) < idx + 6:
        raise ValueError("truncated TBSCertificate")
    spki = tbs[idx + 5]
    if spki[0] != 0x30:
        raise ValueError("certificate without SPKI")
    asset = _CertificateAsset(_algorithm_of(spki[1]))
    asset["kind"] = "certificate"
    asset._tbs_der = spans[0][2]
    asset._spki_der = tbs_spans[idx + 5][2]
    # signatureValue BIT STRING: unused-bits byte must be 0 for a
    # signature; anything else is kept and reported invalid later.
    sig_value = parts[2][1] if parts[2][0] == 0x03 else b""
    asset._signature = sig_value[1:] if sig_value[:1] == b"\x00" else None
    asset._signature_params = None
    asset._inner_signature_oid = None
    try:  # tbs.signature must equal the outer signatureAlgorithm
        inner = _children(tbs[idx + 1][1]) if tbs[idx + 1][0] == 0x30 else []
        if inner and inner[0][0] == 0x06:
            asset._inner_signature_oid = _decode_oid(inner[0][1])
    except ValueError:
        pass
    asset["fingerprint_sha256"] = hashlib.sha256(der).hexdigest()
    for field, pos in (("issuer", idx + 2), ("subject", idx + 4)):
        if tbs[pos][0] == 0x30:
            name = _render_name(tbs[pos][1])
            if name:
                asset[field] = name
    if tbs[idx + 3][0] == 0x30:  # validity ::= SEQUENCE { notBefore, notAfter }
        try:
            bounds = _children(tbs[idx + 3][1])
        except ValueError:
            bounds = []
        if len(bounds) == 2:
            for field, (tag, content) in zip(
                    ("not_valid_before", "not_valid_after"), bounds):
                parsed = _parse_time(tag, content)
                if parsed:
                    asset[field] = parsed
                else:
                    # Bound present but unrepresentable/unparseable:
                    # the asset stays, the gap is named.
                    asset.setdefault("validity_notes", []).append(
                        f"{field} present but not a representable "
                        "calendar date; bound omitted, not guessed")
    dns_names = _san_dns_names(tbs, idx)
    if dns_names:
        asset["subject_alt_names"] = dns_names
    ski, aki = _key_identifiers(tbs, idx)
    if ski:
        asset["subject_key_identifier"] = ski
    if aki:
        asset["authority_key_identifier"] = aki
    asset.update(_ca_constraints(tbs, idx))
    sig_spans = _child_spans(parts[1][1]) if parts[1][0] == 0x30 else []
    sig_parts = [(t, c) for t, c, _raw in sig_spans]
    if sig_parts and sig_parts[0][0] == 0x06:
        sig_oid = _decode_oid(sig_parts[0][1])
        if len(sig_spans) > 1:
            asset._signature_params = sig_spans[1][2]
        asset["signature_algorithm"] = _SIGNATURE_ALGORITHMS.get(
            sig_oid, _ALGORITHMS.get(sig_oid, (sig_oid,))[0])
        asset["signature_oid"] = sig_oid
    return asset


def parse_certificate_der(der: bytes) -> dict:
    """Parse one X.509 certificate DER into a plain asset dict.

    Public entry point for callers outside the inventory walk (e.g.
    ``tls_check`` inspecting a peer certificate): same fields as an
    inventoried certificate, without the private DER attributes the
    signature verifier keeps on the internal asset type.
    """
    return dict(_certificate_asset(der))


def _ssh_fingerprint(blob: bytes) -> str:
    """OpenSSH SHA256 fingerprint format, as printed by ssh-keygen."""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode()
    return "SHA256:" + digest.rstrip("=")


class _SshReader:
    """Strict reader for SSH wire format (RFC 4251 section 5)."""

    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def read_string(self) -> bytes:
        if self.offset + 4 > len(self.data):
            raise ValueError("truncated SSH string length")
        (length,) = struct.unpack(
            ">I", self.data[self.offset:self.offset + 4])
        self.offset += 4
        if self.offset + length > len(self.data):
            raise ValueError("truncated SSH string")
        field = self.data[self.offset:self.offset + length]
        self.offset += length
        return field

    def read_uint(self, size: int) -> int:
        if self.offset + size > len(self.data):
            raise ValueError("truncated SSH integer")
        value = int.from_bytes(
            self.data[self.offset:self.offset + size], "big")
        self.offset += size
        return value

    def done(self) -> bool:
        return self.offset == len(self.data)


def _ssh_mpint(field: bytes) -> int:
    """Positive SSH mpint value; negative/empty encodings rejected."""
    if not field or field[0] & 0x80:
        raise ValueError("SSH mpint is not positive")
    value = int.from_bytes(field, "big")
    if value == 0:
        raise ValueError("SSH mpint is zero")
    return value


# SSH curve name -> (curve OID, point coordinate bytes)
_SSH_CURVES = {
    "nistp256": ("1.2.840.10045.3.1.7", 32),
    "nistp384": ("1.3.132.0.34", 48),
    "nistp521": ("1.3.132.0.35", 66),
}


def _ssh_key_fields(reader: _SshReader, key_type: str):
    """Parse subject/CA key fields after the type string.

    Returns (info, key_tuple, raw_fields): info for the asset dict,
    key_tuple for signature verification where stdlib allows it
    (``None`` for security-key/XMSS keys), and the raw field bytes so
    a plain public-key blob can be reconstructed for fingerprinting.
    Raises ValueError on any malformed field.
    """
    raw: list[bytes] = []

    def take() -> bytes:
        field = reader.read_string()
        raw.append(field)
        return field

    if key_type == "ssh-rsa":  # mpint e, mpint n
        e, n = _ssh_mpint(take()), _ssh_mpint(take())
        return {"key_bits": n.bit_length()}, ("rsa", (n, e)), raw
    if key_type == "ssh-dss":  # mpint p, q, g, y
        p_, q, g, y = (_ssh_mpint(take()) for _ in range(4))
        return {"key_bits": p_.bit_length()}, ("dsa", (p_, q, g, y)), raw
    if key_type.startswith("ecdsa-sha2-") or \
            key_type.startswith("sk-ecdsa-sha2-"):
        curve = take().decode("ascii")
        expected = key_type.split("nistp")[1].split("-")[0].split("@")[0]
        if curve != "nistp" + expected or curve not in _SSH_CURVES:
            raise ValueError("ECDSA curve does not match key type")
        point = take()
        oid, coord = _SSH_CURVES[curve]
        if len(point) != 2 * coord + 1 or point[0] != 0x04:
            raise ValueError("ECDSA point is not uncompressed form")
        x = int.from_bytes(point[1:1 + coord], "big")
        y = int.from_bytes(point[1 + coord:], "big")
        p_, a, b, _gx, _gy, _n = _CURVE_PARAMS[oid]
        if not (0 <= x < p_ and 0 <= y < p_
                and (y * y - x * x * x - a * x - b) % p_ == 0):
            raise ValueError("ECDSA point is not on the curve")
        info = {"curve": curve, "key_bits": int(expected)}
        if key_type.startswith("sk-"):
            info["application"] = take().decode("utf-8", "replace")
            return info, None, raw
        return info, ("ec", (oid, x, y)), raw
    if key_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        public_key = take()
        if len(public_key) != 32:
            raise ValueError("Ed25519 public key is not 32 bytes")
        info = {"key_bits": 256}
        if key_type.startswith("sk-"):
            info["application"] = take().decode("utf-8", "replace")
            return info, None, raw
        return info, ("ed25519", public_key), raw
    if key_type == "ssh-xmss@openssh.com":
        public_key = take()
        if not public_key:
            raise ValueError("XMSS public key is empty")
        return {"public_key_bytes": len(public_key)}, None, raw
    raise ValueError(f"unknown SSH key type {key_type!r}")


def _ssh_plain_key(blob: bytes):
    """(key_type, info, key_tuple) for a plain public-key blob."""
    reader = _SshReader(blob)
    key_type = reader.read_string().decode("ascii")
    if key_type not in _SSH_TYPES:
        raise ValueError("not a plain SSH public key")
    info, key, _raw = _ssh_key_fields(reader, key_type)
    if not reader.done():
        raise ValueError("trailing bytes in SSH public key")
    return key_type, info, key


_KNOWN_CRITICAL_OPTIONS = {"force-command", "source-address"}


def _ssh_options(field: bytes) -> list[tuple[str, bytes]]:
    """Option sequence: repeated (string name, string value)."""
    reader = _SshReader(field)
    options = []
    while not reader.done():
        name = reader.read_string().decode("utf-8")
        options.append((name, reader.read_string()))
    return options


def _der_int(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _verify_ssh_cert_signature(ca_type: str, ca_key, sig_alg: str,
                               signed: bytes, signature: bytes):
    """(status, note) for an OpenSSH certificate signature.

    ``verified`` proves the embedded signature key signed these exact
    bytes; it says nothing about whether that CA is trusted.
    """
    if ca_key is None:
        return "unverifiable_here", \
            f"{ca_type} signature verification not implemented here"
    kind, key = ca_key
    try:
        if kind == "ed25519" and sig_alg == "ssh-ed25519":
            ok = _verify_ed25519(key, signed, signature)
        elif kind == "rsa" and sig_alg in (
                "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"):
            hash_name = {"ssh-rsa": "sha1", "rsa-sha2-256": "sha256",
                         "rsa-sha2-512": "sha512"}[sig_alg]
            ok = _verify_rsa_pkcs1(key[0], key[1], hash_name,
                                   signed, signature)
        elif kind == "ec" and sig_alg == ca_type:
            reader = _SshReader(signature)
            r = _ssh_mpint(reader.read_string())
            s = _ssh_mpint(reader.read_string())
            if not reader.done():
                return "invalid", "trailing bytes in ECDSA signature"
            hash_name = {"nistp256": "sha256", "nistp384": "sha384",
                         "nistp521": "sha512"}[
                             "nistp" + ca_type.rsplit("nistp", 1)[1]]
            body = _der_int(r) + _der_int(s)
            der_sig = b"\x30" + bytes([len(body)]) + body \
                if len(body) < 128 else None
            if der_sig is None:  # P-521 r/s can exceed short-form length
                raw_len = len(body).to_bytes(
                    (len(body).bit_length() + 7) // 8, "big")
                der_sig = b"\x30" + bytes([0x80 | len(raw_len)]) \
                    + raw_len + body
            ok = _verify_ecdsa(key, hash_name, signed, der_sig)
        elif kind == "dsa" and sig_alg == "ssh-dss":
            if len(signature) != 40:
                return "invalid", "DSA signature is not 40 bytes"
            r = int.from_bytes(signature[:20], "big")
            s = int.from_bytes(signature[20:], "big")
            body = _der_int(r) + _der_int(s)
            ok = _verify_dsa(key, "sha1", signed,
                             b"\x30" + bytes([len(body)]) + body)
        else:
            return "invalid", (f"signature algorithm {sig_alg!r} does "
                               f"not match CA key type {ca_type!r}")
    except _VerifyRefusal as exc:
        # We refuse to compute (oversized/implausible CA key); the
        # signature may be mathematically fine, so this is not
        # "invalid" -- and never "verified" (an e=1 CA key would
        # otherwise "verify" a crafted padded DigestInfo).
        return "unverifiable_here", str(exc)
    except (ValueError, IndexError):
        return "invalid", "malformed signature encoding"
    if ok:
        return "verified", "signature verifies under the embedded CA key"
    return "invalid", "signature does not verify under the embedded CA key"


def _ssh_certificate_asset(cert_type: str, blob: bytes) -> dict | None:
    """Parse an OpenSSH certificate blob (PROTOCOL.certkeys)."""
    base_type = _SSH_CERT_TYPES[cert_type]
    try:
        reader = _SshReader(blob)
        if reader.read_string().decode("ascii") != cert_type:
            return None
        reader.read_string()  # nonce
        info, _subject_key, raw_fields = _ssh_key_fields(reader, base_type)
        serial = reader.read_uint(8)
        cert_kind = reader.read_uint(4)
        if cert_kind not in (1, 2):
            return None  # 1 = user, 2 = host; anything else is malformed
        key_id = reader.read_string().decode("utf-8", "replace")
        principals_field = reader.read_string()
        principals_reader = _SshReader(principals_field)
        principals = []
        while not principals_reader.done():
            principals.append(
                principals_reader.read_string().decode("utf-8"))
        valid_after = reader.read_uint(8)
        valid_before = reader.read_uint(8)
        critical = _ssh_options(reader.read_string())
        extensions = _ssh_options(reader.read_string())
        if reader.read_string():
            return None  # reserved field must be empty
        ca_blob = reader.read_string()
        ca_type, _ca_info, ca_key = _ssh_plain_key(ca_blob)
        signed = blob[:reader.offset]
        signature_field = reader.read_string()
        if not reader.done():
            return None
        sig_reader = _SshReader(signature_field)
        sig_alg = sig_reader.read_string().decode("ascii")
        signature = sig_reader.read_string()
        if not sig_reader.done():
            return None
    except (ValueError, UnicodeDecodeError):
        return None  # malformed blob: not an asset, never guessed
    label, vulnerable = _SSH_TYPES[base_type]
    ca_label, ca_vulnerable = _SSH_TYPES[ca_type]
    # Authentication depends on both keys: a post-quantum subject key
    # certified by a classical CA (or vice versa) is still exposed.
    if vulnerable is True or ca_vulnerable is True:
        combined: bool | None = True
    elif vulnerable is None or ca_vulnerable is None:
        combined = None
    else:
        combined = False
    asset: dict = {
        "kind": "ssh-certificate", "algorithm": label,
        "ssh_type": cert_type, "subject_ssh_type": base_type,
        "quantum_vulnerable": combined,
        "subject_quantum_vulnerable": vulnerable,
        "ca_algorithm": ca_label, "ca_ssh_type": ca_type,
        "ca_quantum_vulnerable": ca_vulnerable,
        "ca_fingerprint_sha256": _ssh_fingerprint(ca_blob),
        "certificate_fingerprint_sha256":
            hashlib.sha256(blob).hexdigest(),
        "serial": serial,
        "cert_type": "user" if cert_kind == 1 else "host",
        "key_id": key_id, "principals": principals,
        "signature_algorithm": sig_alg,
    }
    asset.update(info)
    plain_blob = b"".join(
        struct.pack(">I", len(field)) + field
        for field in [base_type.encode()] + raw_fields)
    asset["subject_key_fingerprint_sha256"] = _ssh_fingerprint(plain_blob)
    asset["subject_key_fingerprint_sha1"] = hashlib.sha1(
        plain_blob).hexdigest()
    # 0 = valid from the epoch, 2**64-1 = forever (ssh-keygen -V
    # always:forever); neither bound is an expiry claim. Raw epochs
    # are always kept: a bound outside the representable calendar
    # range (issue #10 item 7) gets a note and no invented date, and
    # evaluate_validity still compares it exactly.
    notes: list[str] = []
    asset["valid_after_epoch"] = valid_after
    asset["valid_before_epoch"] = valid_before
    if valid_after:
        iso = _epoch_iso(valid_after)
        if iso is None:
            notes.append(
                f"valid_after epoch {valid_after} is outside the "
                "representable calendar range; raw epoch kept, no "
                "calendar date claimed")
        else:
            asset["not_valid_before"] = iso
    if valid_before != 2 ** 64 - 1:
        iso = _epoch_iso(valid_before)
        if iso is None:
            notes.append(
                f"valid_before epoch {valid_before} is outside the "
                "representable calendar range; raw epoch kept, no "
                "calendar date claimed")
        else:
            asset["not_valid_after"] = iso
    if valid_after and valid_before != 2 ** 64 - 1 \
            and valid_after > valid_before:
        notes.append("validity window is empty (after > before)")
    if not principals:
        # PROTOCOL.certkeys: a zero-length valid-principals field is
        # valid for any principal of the certificate's type. (An
        # earlier note here said the opposite; that was wrong.)
        asset["principals_any"] = True
        notes.append("no principals listed: valid for any principal "
                     "of this certificate type (PROTOCOL.certkeys)")
    for field_name, options in (("critical_options", critical),
                                ("extensions", extensions)):
        names = [name for name, _value in options]
        asset[field_name] = names
        if names != sorted(names):
            notes.append(f"{field_name} not in lexical order")
        if len(set(names)) != len(names):
            notes.append(f"duplicate {field_name}")
    critical_values = {}
    for name, value in critical:
        try:
            inner = _SshReader(value)
            critical_values[name] = inner.read_string().decode("utf-8")
            if not inner.done():
                raise ValueError("trailing bytes")
        except (ValueError, UnicodeDecodeError):
            notes.append(f"critical option {name!r} value is malformed")
    if critical_values:
        asset["critical_option_values"] = critical_values
    unknown_critical = [name for name, _v in critical
                        if name not in _KNOWN_CRITICAL_OPTIONS]
    if unknown_critical:
        # OpenSSH refuses certificates with unknown critical options.
        asset["unknown_critical_options"] = unknown_critical
        notes.append("unknown critical option: OpenSSH rejects this "
                     "certificate")
    if notes:
        asset["certificate_notes"] = notes
    status, note = _verify_ssh_cert_signature(
        ca_type, ca_key, sig_alg, signed, signature)
    asset["signature_status"] = status
    asset["signature_note"] = note
    return asset


def _ssh_asset(key_type: str, blob_b64: str) -> dict | None:
    try:
        blob = base64.b64decode(blob_b64, validate=True)
    except (binascii.Error, ValueError):
        return None
    if key_type in _SSH_CERT_TYPES:
        return _ssh_certificate_asset(key_type, blob)
    try:
        parsed_type, info, _key = _ssh_plain_key(blob)
    except (ValueError, UnicodeDecodeError):
        return None  # blob must self-describe as a well-formed key
    if parsed_type != key_type:
        return None  # blob must self-describe as the claimed type
    label, vulnerable = _SSH_TYPES[key_type]
    asset: dict = {"kind": "ssh-public-key", "algorithm": label,
                   "ssh_type": key_type, "quantum_vulnerable": vulnerable,
                   "fingerprint_sha256": _ssh_fingerprint(blob),
                   "fingerprint_sha1": hashlib.sha1(blob).hexdigest()}
    asset.update(info)
    return asset


# --- SSH key-line structure: trust lines and option prefixes ------------
# authorized_keys options supported by sshd(8); keywords are
# case-insensitive. A line carrying an option sshd does not know is
# ignored by sshd, so such a line is inventoried but never counted
# as a trust line here.
_AUTHORIZED_KEYS_OPTIONS = {
    "agent-forwarding", "cert-authority", "command", "environment",
    "expiry-time", "from", "no-agent-forwarding", "no-port-forwarding",
    "no-pty", "no-touch-required", "no-user-rc", "no-x11-forwarding",
    "permitlisten", "permitopen", "port-forwarding", "principals",
    "pty", "restrict", "tunnel", "user-rc", "verify-required",
    "x11-forwarding",
}
_SSH_KEY_TYPES = set(_SSH_TYPES) | set(_SSH_CERT_TYPES)


def _first_field(line: str) -> tuple[str, str] | None:
    """First whitespace-delimited field, honouring double quotes.

    authorized_keys options permit spaces only inside double quotes
    (a quote inside is backslash-escaped), so the options field can
    contain spaces. Returns (field, rest) or None on an unterminated
    quote -- a malformed prefix never guesses a key.
    """
    i, in_quotes = 0, False
    while i < len(line):
        char = line[i]
        if in_quotes:
            if char == "\\":
                i += 1
            elif char == '"':
                in_quotes = False
        elif char == '"':
            in_quotes = True
        elif char in " \t":
            break
        i += 1
    if in_quotes:
        return None
    return line[:i], line[i:].strip()


def _split_options(field: str) -> list[str] | None:
    """Comma-split an options field outside double quotes."""
    parts, current, in_quotes = [], [], False
    i = 0
    while i < len(field):
        char = field[i]
        if in_quotes and char == "\\" and i + 1 < len(field):
            current.append(field[i:i + 2])
            i += 2
            continue
        if char == '"':
            in_quotes = not in_quotes
        if char == "," and not in_quotes:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
        i += 1
    if in_quotes:
        return None
    parts.append("".join(current))
    return parts


def _parse_authorized_keys_options(field: str) -> list[dict] | None:
    """[{name, value|None}] or None when the prefix is malformed."""
    segments = _split_options(field)
    if segments is None:
        return None
    options = []
    for segment in segments:
        if not segment:
            return None  # empty option (,, or trailing comma)
        name, sep, raw_value = segment.partition("=")
        name = name.strip().lower()
        if not name or any(c in name for c in ' \t"'):
            return None
        value = None
        if sep:
            if raw_value.startswith('"'):
                if len(raw_value) < 2 or not raw_value.endswith('"'):
                    return None
                value = raw_value[1:-1].replace('\\"', '"') \
                    .replace("\\\\", "\\")
            elif '"' in raw_value:
                return None
            else:
                value = raw_value
        options.append({"name": name, "value": value})
    return options


def _looks_like_options(field: str) -> bool:
    """Options prefix vs known_hosts hostname-pattern field.

    A field carrying ``=`` or made only of known option names is an
    authorized_keys options prefix; anything else is a hostname
    pattern list. (A hostname pattern never contains ``=``.)
    """
    if "=" in field:
        return True
    segments = _split_options(field)
    return bool(segments) and all(
        segment.lower() in _AUTHORIZED_KEYS_OPTIONS
        for segment in segments)


def _annotate_line_context(asset: dict, context: dict) -> None:
    asset.update(context)
    notes = asset.setdefault("line_notes", [])
    options = context.get("_options") or []
    if options:
        asset["authorized_keys_options"] = [
            o["name"] if o["value"] is None
            else f"{o['name']}={o['value']}" for o in options]
        unknown = sorted({o["name"] for o in options
                          if o["name"] not in _AUTHORIZED_KEYS_OPTIONS})
        if unknown:
            asset["unknown_authorized_keys_options"] = unknown
            notes.append("unknown authorized_keys option(s) "
                         + ", ".join(unknown)
                         + ": sshd ignores such a key line")
        names = [o["name"] for o in options]
        asset["cert_authority_line"] = "cert-authority" in names
        principals = [o["value"] for o in options
                      if o["name"] == "principals"]
        if principals:
            if len(principals) > 1 or "cert-authority" in names \
                    and names.count("cert-authority") > 1:
                notes.append("duplicate principals/cert-authority "
                             "option: trust effect not guessed")
                asset["trust_line_malformed"] = True
            restriction: list[str] = []
            for value in principals:
                restriction.extend(
                    p for p in (value or "").split(",") if p)
            asset["principals_restriction"] = restriction
            if not asset["cert_authority_line"]:
                notes.append("principals option without cert-authority "
                             "is ignored by sshd")
            elif not restriction:
                notes.append("principals restriction is empty: no "
                             "certificate principal can match it")
    if context.get("ssh_marker") == "cert-authority":
        asset["cert_authority_line"] = True
    if context.get("ssh_marker") == "revoked":
        asset["revoked_marker"] = True
    if not notes:
        asset.pop("line_notes", None)
    asset.pop("_options", None)


def _parse_ssh_line(line: str) -> tuple[str, str, dict] | None:
    """(key_type, blob_b64, context) for one SSH key line, or None.

    Bare ``type blob``, known_hosts ``[@marker] patterns type blob``
    and authorized_keys ``options type blob`` forms. Comment and
    blank lines carry no asset (a commented-out key is not a key in
    use, however the old regex scan counted it).
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    first = _first_field(stripped)
    if first is None:
        return None
    field, rest = first
    context: dict = {}
    if field.startswith("@"):
        marker = field[1:]
        if marker not in ("cert-authority", "revoked"):
            return None  # unknown marker: OpenSSH ignores the line
        patterns_field, rest = (rest.split(None, 1) + [""])[:2] \
            if rest else ("", "")
        if not patterns_field:
            return None
        context = {"ssh_line_kind": "known_hosts", "ssh_marker": marker,
                   "host_patterns": patterns_field.split(",")}
    elif field not in _SSH_KEY_TYPES:
        # Prefix field: options or hostname patterns, then the type.
        if _looks_like_options(field):
            options = _parse_authorized_keys_options(field)
            if options is None:
                return None
            context = {"ssh_line_kind": "authorized_keys",
                       "_options": options}
        else:
            context = {"ssh_line_kind": "known_hosts",
                       "host_patterns": field.split(",")}
    parts = rest.split(None, 1) if context else stripped.split(None, 1)
    if len(parts) < 2:
        return None
    key_type, remainder = parts
    if key_type not in _SSH_KEY_TYPES:
        return None
    blob = remainder.split(None, 1)[0]
    if len(blob) < 20:
        return None
    return key_type, blob, context


def _match_pattern(pattern: str, value: str) -> bool:
    """OpenSSH match_pattern: ``*`` any run, ``?`` one character."""
    p = v = 0
    star_p = star_v = -1
    while v < len(value):
        if p < len(pattern) and pattern[p] in "?":
            p, v = p + 1, v + 1
        elif p < len(pattern) and pattern[p] == "*":
            star_p, star_v = p, v
            p += 1
        elif p < len(pattern) and pattern[p] == value[v]:
            p, v = p + 1, v + 1
        elif star_p >= 0:
            p, star_v = star_p + 1, star_v + 1
            v = star_v
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def _host_pattern_match(patterns: list[str], hostname: str) -> str:
    """Match a hostname against a known_hosts pattern list.

    Returns ``match``, ``port_restricted:<port>`` (only a
    ``[host]:port`` pattern matched, so acceptance depends on the
    connection port), or ``no_match``. Semantics measured against
    ``ssh-keygen -F`` (OpenSSH 9.6): ``*``/``?`` wildcards,
    case-insensitive, a negated match defeats the whole line, and a
    hashed ``|1|salt|hash`` entry is HMAC-SHA1 over the hostname
    exactly as written (case-sensitive).
    """
    if len(patterns) == 1 and patterns[0].startswith("|1|"):
        try:
            _empty, _ver, salt_b64, hash_b64 = patterns[0].split("|")
            salt = base64.b64decode(salt_b64, validate=True)
            expected = base64.b64decode(hash_b64, validate=True)
        except (ValueError, binascii.Error):
            return "no_match"
        digest = hmac.new(salt, hostname.encode(), hashlib.sha1).digest()
        return "match" if hmac.compare_digest(digest, expected) \
            else "no_match"
    # A "[host]:port" lookup name (the form ssh-keygen -F takes)
    # pins the port, so a port pattern then matches outright.
    lookup_port = None
    if hostname.startswith("[") and "]:" in hostname:
        hostname, _sep, lookup_port = hostname[1:].partition("]:")
    positive = port_restricted = None
    for pattern in patterns:
        negated = pattern.startswith("!")
        body = pattern[1:] if negated else pattern
        port = None
        if body.startswith("[") and "]:" in body:
            body, _sep, port = body[1:].partition("]:")
        if _match_pattern(body.lower(), hostname.lower()):
            if negated:
                if port is None or port == lookup_port:
                    return "no_match"
            elif port is None or port == lookup_port:
                positive = True
            elif lookup_port is None:
                port_restricted = port
    if positive:
        return "match"
    if port_restricted is not None:
        return f"port_restricted:{port_restricted}"
    return "no_match"


def _expiry_time_passed(value: str | None, moment: datetime) -> bool:
    """expiry-time option vs ``moment``; only Z (UTC) forms judged.

    Without the Z suffix sshd reads the time in the server's local
    timezone, which an inventory cannot know, so it is not judged.
    """
    if not value or not value.endswith("Z"):
        return False
    digits = value[:-1]
    for fmt in ("%Y%m%d%H%M%S", "%Y%m%d%H%M", "%Y%m%d"):
        try:
            expiry = datetime.strptime(digits, fmt) \
                .replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        return moment >= expiry
    return False


def match_trust_lines(assets: list[dict], now=None) -> list[dict]:
    """Link SSH certificates to CA trust lines present in the tree.

    Annotates each ssh-certificate with ``trust_status``
    (``trusted`` / ``trusted_on_nonstandard_port`` /
    ``trusted_but_blocked`` / ``ca_present_not_accepting`` /
    ``ca_revoked_marker`` / ``no_ca_line_in_tree``),
    ``trusted_principals``, ``trust_matches`` and any
    ``trust_blockers`` / ``trust_conditions``. Only lines in this
    inventory are considered: no match here proves nothing about
    TrustedUserCAKeys or system known_hosts acceptance.
    """
    moment = _coerce_now(now) if now is not None \
        else datetime.now(timezone.utc)
    plain = [a for a in assets if a.get("kind") == "ssh-public-key"]
    revoked_fingerprints = {
        a["fingerprint_sha256"] for a in plain if a.get("revoked_marker")}
    for asset in plain:
        if asset.get("fingerprint_sha256") in revoked_fingerprints \
                and not asset.get("revoked_marker"):
            asset["revoked_marker_elsewhere"] = True
    trust_lines = [
        a for a in plain if a.get("cert_authority_line")
        and not a.get("unknown_authorized_keys_options")
        and not a.get("trust_line_malformed")
        and not any(_expiry_time_passed(
            o.split("=", 1)[1] if "=" in o else None, moment)
            for o in a.get("authorized_keys_options", [])
            if o.startswith("expiry-time="))]
    for cert in (a for a in assets if a.get("kind") == "ssh-certificate"):
        blockers: list[str] = []
        if cert.get("signature_status") == "invalid":
            blockers.append("signature_invalid")
        if cert.get("unknown_critical_options"):
            blockers.append("unknown_critical_options")
        if cert.get("validity_status") in ("expired", "not_yet_valid"):
            blockers.append(cert["validity_status"])
        if cert.get("revocation_status") == "revoked":
            blockers.append("krl_revoked")
        if cert.get("ca_fingerprint_sha256") in revoked_fingerprints:
            blockers.append("ca_revoked_marker")
        if cert.get("subject_key_fingerprint_sha256") \
                in revoked_fingerprints:
            blockers.append("subject_key_revoked_marker")
        matches: list[dict] = []
        conditions: list[str] = []
        trusted: list[str] = []
        ca_lines = [a for a in trust_lines
                    if a.get("fingerprint_sha256")
                    == cert.get("ca_fingerprint_sha256")]
        for line in ca_lines:
            kind = line.get("ssh_line_kind")
            if cert.get("cert_type") == "user" \
                    and kind == "authorized_keys":
                restriction = line.get("principals_restriction")
                if restriction is None:
                    accepted = list(cert.get("principals") or ["*"])
                    basis = "cert_authority_no_principals_restriction"
                elif cert.get("principals_any"):
                    accepted = list(restriction)
                    basis = "any_principal_certificate"
                else:
                    accepted = [p for p in cert.get("principals", [])
                                if p in restriction]
                    basis = "principals_intersection"
                if not accepted:
                    continue
                line_options = line.get("authorized_keys_options", [])
                if any(o.startswith("from=") for o in line_options):
                    conditions.append("from_pattern_restriction")
                line_command = next(
                    (o.split("=", 1)[1] for o in line_options
                     if o.startswith("command=")), None)
                cert_command = (cert.get("critical_option_values")
                                or {}).get("force-command")
                if line_command is not None and cert_command is not None \
                        and line_command != cert_command:
                    blockers.append("forced_command_mismatch")
                elif line_command is not None:
                    conditions.append("forced_command_on_line")
                matches.append({"file": line.get("file", ""),
                                "line_kind": kind, "basis": basis,
                                "accepted_principals": accepted})
                trusted.extend(p for p in accepted if p not in trusted)
            elif cert.get("cert_type") == "host" \
                    and kind == "known_hosts":
                patterns = line.get("host_patterns", [])
                accepted, ports, plain_match = [], [], False
                candidates = cert.get("principals") or []
                for principal in candidates:
                    verdict = _host_pattern_match(patterns, principal)
                    if verdict == "match":
                        plain_match = True
                        accepted.append(principal)
                    elif verdict.startswith("port_restricted:"):
                        ports.append(verdict.split(":", 1)[1])
                        accepted.append(principal)
                if cert.get("principals_any"):
                    # Valid for any hostname: the pattern list itself
                    # decides which hostnames the line accepts.
                    accepted = ["*"]
                if not accepted:
                    continue
                entry = {"file": line.get("file", ""),
                         "line_kind": kind,
                         "basis": "host_pattern_match",
                         "host_patterns": patterns,
                         "accepted_principals": accepted}
                if ports and not plain_match \
                        and not cert.get("principals_any"):
                    entry["port_restricted"] = sorted(set(ports))
                if any("*" in p or "?" in p for p in candidates):
                    entry["wildcard_principal"] = True
                    conditions.append(
                        "wildcard_principal_exact_hostname_decides")
                matches.append(entry)
                trusted.extend(p for p in accepted if p not in trusted)
        cert["trust_matches"] = matches
        if trusted:
            cert["trusted_principals"] = trusted
        if conditions:
            cert["trust_conditions"] = sorted(set(conditions))
        if blockers:
            cert["trust_blockers"] = sorted(set(blockers))
        port_only = bool(matches) and all(
            m.get("port_restricted") for m in matches)
        if matches and blockers:
            status = "trusted_but_blocked"
        elif matches and port_only:
            status = "trusted_on_nonstandard_port"
        elif matches:
            status = "trusted"
        elif "ca_revoked_marker" in blockers \
                or "subject_key_revoked_marker" in blockers:
            status = "ca_revoked_marker"
        elif ca_lines or any(
                a.get("fingerprint_sha256")
                == cert.get("ca_fingerprint_sha256") for a in plain):
            status = "ca_present_not_accepting"
        else:
            status = "no_ca_line_in_tree"
        cert["trust_status"] = status
    return assets


# --- sshd_config trust-store inventory (backlog #41) --------------------
_SSHD_TRUST_DIRECTIVES = {
    "trustedusercakeys": "trusted_user_ca_keys",
    "authorizedprincipalsfile": "authorized_principals_file",
    "authorizedprincipalscommand": "authorized_principals_command",
    "revokedkeys": "revoked_keys",
    "include": "include",
}

def _is_sshd_config_name(source: str) -> bool:
    name = source.rsplit("/", 1)[-1]
    return name == "sshd_config" or (
        "sshd_config.d/" in source and name.endswith(".conf"))

def parse_sshd_config(text: str, source: str) -> dict | None:
    """Trust-store directives in one sshd_config; None if not named so.

    Global directives only count as trust configuration. Directives
    inside a Match block are recorded as conditional and never treated
    as global trust. AuthorizedPrincipalsCommand is recorded, never
    executed. Paths are not resolved here.
    """
    if not _is_sshd_config_name(source):
        return None
    asset = {"kind": "sshd-config",
             "algorithm": "sshd_config trust store",
             "quantum_vulnerable": None, "file": source,
             "trusted_user_ca_keys": [], "authorized_principals_file": [],
             "authorized_principals_command": [], "revoked_keys": [],
             "include": [], "match_conditional_directives": []}
    in_match = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.+)$", line)
        if not m:
            continue
        keyword, value = m.group(1).lower(), m.group(2).strip()
        if keyword == "match":
            in_match = value.lower() != "all"
            continue
        field = _SSHD_TRUST_DIRECTIVES.get(keyword)
        if field is None:
            continue
        if in_match:
            asset["match_conditional_directives"].append(
                {"directive": keyword, "value": value})
        else:
            # sshd takes the first obtained value for most keywords;
            # keep every occurrence so duplicates stay visible.
            asset[field].append(value)
    return asset

def _resolve_in_tree(value: str, config_source: str,
                     texts: dict[str, str]) -> dict:
    """Resolve a config path against files present in the tree.

    Exact/relative in-tree paths resolve plainly. An absolute system
    path resolves only when exactly one in-tree file shares its
    basename, and is labelled as such -- never silently assumed to
    be the same file. %u/%h token paths match in-tree files by
    pattern. Anything else is unresolved, never guessed.
    """
    if "%" in value:
        pattern = re.escape(value.replace("%%", "\x00"))
        pattern = pattern.replace("%u", r"(?P<user>[^/]+)")
        pattern = pattern.replace("%h", r"[^/]+").replace("\x00", "%")
        rx = re.compile("^" + pattern + "$")
        hits = []
        for src in sorted(texts):
            for cand in (src, "/" + src):
                m = rx.match(cand)
                if m:
                    hits.append({"file": src,
                                 "user": m.groupdict().get("user")})
                    break
        return {"value": value, "resolution": "token_pattern",
                "files": hits}
    candidates = [value.lstrip("/")]
    config_dir = config_source.rsplit("/", 1)[0] if "/" in config_source else ""
    if config_dir and not value.startswith("/"):
        candidates.append(f"{config_dir}/{value}")
    for cand in candidates:
        if cand in texts:
            return {"value": value, "resolution": "in_tree",
                    "files": [{"file": cand}]}
    base = value.rsplit("/", 1)[-1]
    hits = [src for src in texts if src.rsplit("/", 1)[-1] == base]
    if len(hits) == 1:
        return {"value": value, "resolution": "in_tree_by_basename",
                "files": [{"file": hits[0]}]}
    return {"value": value, "resolution": "unresolved", "files": []}

def match_sshd_config(assets: list[dict],
                      texts: dict[str, str]) -> list[dict]:
    """Link user certificates to sshd_config TrustedUserCAKeys trust.

    Annotates sshd-config assets with resolved references and each
    user ssh-certificate with ``sshd_trust_status``. Rules that differ
    from authorized_keys cert-authority lines: a zero-length
    principals field is NOT permitted via TrustedUserCAKeys, and an
    AuthorizedPrincipalsFile restricts accepted principals to its
    list. AuthorizedPrincipalsCommand is never executed, so trust
    depending on it is conditional. Only config/files in this tree
    are considered; absence proves nothing about a live sshd.
    """
    configs = [a for a in assets if a.get("kind") == "sshd-config"]
    plain_by_file: dict[str, list[dict]] = {}
    for a in assets:
        if a.get("kind") == "ssh-public-key":
            plain_by_file.setdefault(a.get("file", ""), []).append(a)
    ca_fingerprints: set[str] = set()
    principals_allowed: set[str] | None = None
    principals_by_user: dict[str, set[str]] = {}
    has_principals_command = False
    revoked_plain_fingerprints: set[str] = set()
    for cfg in configs:
        refs = {}
        for field in ("trusted_user_ca_keys",
                      "authorized_principals_file", "revoked_keys",
                      "include"):
            refs[field] = [_resolve_in_tree(v, cfg["file"], texts)
                           for v in cfg.get(field, [])]
        cfg["resolved_references"] = refs
        if cfg.get("authorized_principals_command"):
            has_principals_command = True
        for ref in refs["trusted_user_ca_keys"]:
            fps = []
            for hit in ref["files"]:
                for key in plain_by_file.get(hit["file"], []):
                    fps.append(key["fingerprint_sha256"])
            ref["ca_fingerprints_sha256"] = sorted(set(fps))
            ca_fingerprints.update(fps)
        for ref in refs["authorized_principals_file"]:
            for hit in ref["files"]:
                listed = {ln.strip() for ln in
                          texts.get(hit["file"], "").splitlines()
                          if ln.strip() and not ln.strip().startswith("#")}
                hit["principals"] = sorted(listed)
                if hit.get("user"):
                    principals_by_user.setdefault(
                        hit["user"], set()).update(listed)
                else:
                    if principals_allowed is None:
                        principals_allowed = set()
                    principals_allowed.update(listed)
        for ref in refs["revoked_keys"]:
            fps = []
            for hit in ref["files"]:
                for key in plain_by_file.get(hit["file"], []):
                    fps.append(key["fingerprint_sha256"])
            ref["revoked_key_fingerprints_sha256"] = sorted(set(fps))
            revoked_plain_fingerprints.update(fps)
    for cert in (a for a in assets if a.get("kind") == "ssh-certificate"):
        if cert.get("cert_type") != "user":
            continue
        blockers = list(cert.get("trust_blockers", []))
        if cert.get("subject_key_fingerprint_sha256") \
                in revoked_plain_fingerprints:
            blockers.append("revoked_keys_plain_key")
        ca_match = cert.get("ca_fingerprint_sha256") in ca_fingerprints
        accepted: list[str] = []
        conditions: list[str] = []
        if ca_match:
            if cert.get("principals_any"):
                blockers.append(
                    "empty_principals_not_permitted_via_"
                    "trusted_user_ca_keys")
            else:
                allowed = principals_allowed
                if principals_by_user:
                    per_user = set()
                    for user, listed in principals_by_user.items():
                        if user in cert.get("principals", []):
                            per_user.update(listed)
                    allowed = per_user if allowed is None \
                        else allowed | per_user
                if allowed is None:
                    accepted = list(cert.get("principals", []))
                else:
                    accepted = [p for p in cert.get("principals", [])
                                if p in allowed]
                if has_principals_command:
                    conditions.append(
                        "authorized_principals_command_not_executed")
        if accepted:
            cert["sshd_trusted_principals"] = accepted
        if conditions:
            cert["sshd_trust_conditions"] = conditions
        extra = sorted(set(blockers) - set(cert.get("trust_blockers", [])))
        if extra:
            cert["sshd_trust_blockers"] = extra
        if ca_match and accepted and blockers:
            status = "trusted_but_blocked"
        elif ca_match and accepted and conditions:
            status = "trusted_conditional_on_principals_command"
        elif ca_match and accepted:
            status = "trusted_via_sshd_config"
        elif ca_match:
            status = "ca_present_not_accepting"
        elif configs:
            status = "no_sshd_config_ca_in_tree"
        else:
            status = "no_sshd_config_in_tree"
        cert["sshd_trust_status"] = status
    return assets


# --- OpenSSH key revocation lists (PROTOCOL.krl) ------------------------
_KRL_MAGIC = b"SSHKRL\n\x00"
_KRL_SUFFIX = ".krl"
_KRL_BASENAMES = {"revoked_keys", "revoked-keys"}


def _looks_like_krl(raw: bytes, name: str) -> bool:
    """KRL evidence strong enough that a parse failure is counted.

    True for the magic itself, a magic-shaped prefix (the file is a
    truncated magic, or ``SSHKRL`` followed by newline/NUL/EOF --
    not ``SSHKRL `` prose), the magic behind leading whitespace or
    a UTF-8 BOM (OpenSSH refuses such a KRL; it was plainly meant
    to be one), any ``.krl``-suffixed file, and a binary file named
    ``revoked_keys``/``revoked-keys``. A text ``revoked_keys`` file
    is not claimed here: sshd's RevokedKeys also accepts a plain
    public-key list, which the text path inventories.
    """
    if name.lower().endswith(_KRL_SUFFIX):
        return True
    stripped = raw.lstrip(b" \t\r\n")
    if stripped.startswith(b"\xef\xbb\xbf"):
        stripped = stripped[3:].lstrip(b" \t\r\n")
    for candidate in (raw, stripped):
        if candidate.startswith(_KRL_MAGIC):
            return True
        if candidate.startswith(b"SSHKRL") and (
                len(candidate) == 6 or candidate[6:7] in (b"\n", b"\x00")):
            return True
        if len(candidate) >= 4 and _KRL_MAGIC.startswith(candidate):
            return True  # truncated magic, e.g. b"SSHKRL\n"
    if name.lower() in _KRL_BASENAMES and b"\x00" in raw[:4096]:
        return True
    if ".krl." in name.lower() and b"\x00" in raw[:4096]:
        return True  # binary backup of a KRL, e.g. revoked.krl.bak
    return False
# Bitmap expansion cap: a crafted bitmap must not make the inventory
# enumerate unbounded serials. Matching uses the bitmap integer
# directly, so the cap only limits the listed serials.
_KRL_BITMAP_LIST_CAP = 4096


def _krl_extension(body: bytes, notes: list[str], where: str) -> dict:
    """(name, critical, contents) extension; critical = malformed.

    OpenSSH refuses a KRL carrying a critical extension it does not
    support, so the whole KRL is rejected, exactly as ``ssh-keygen
    -Q`` refuses to load it. Non-critical extensions are recorded.
    """
    reader = _SshReader(body)
    name = reader.read_string().decode("utf-8")
    critical = reader.read_uint(1)
    contents = reader.read_string()
    if not reader.done():
        raise ValueError("trailing bytes in KRL extension")
    if critical:
        raise ValueError(
            f"unsupported critical KRL {where} extension {name!r}")
    notes.append(f"non-critical KRL {where} extension {name!r} ignored")
    return {"name": name, "critical": False,
            "contents_bytes": len(contents)}


def _krl_certificate_section(body: bytes, notes: list[str]) -> dict:
    reader = _SshReader(body)
    ca_blob = reader.read_string()
    reader.read_string()  # reserved, currently ignored
    section: dict = {"serials": [], "serial_ranges": [],
                     "serial_bitmaps": [], "key_ids": [],
                     "extensions": []}
    if ca_blob:
        ca_type, _info, _key = _ssh_plain_key(ca_blob)
        section["ca_ssh_type"] = ca_type
        section["ca_fingerprint_sha256"] = _ssh_fingerprint(ca_blob)
    else:
        # Empty CA: the section applies to all CAs (PROTOCOL.krl 2).
        section["ca_fingerprint_sha256"] = None
        section["applies_to_all_cas"] = True
    subsections = 0
    while not reader.done():
        sub_type = reader.read_uint(1)
        sub = reader.read_string()
        subsections += 1
        if sub_type == 0x20:  # serial list: uint64...
            if not sub or len(sub) % 8:
                raise ValueError("KRL serial list is not uint64s")
            section["serials"].extend(
                int.from_bytes(sub[i:i + 8], "big")
                for i in range(0, len(sub), 8))
        elif sub_type == 0x21:  # serial range: uint64 min, uint64 max
            if len(sub) != 16:
                raise ValueError("KRL serial range is not two uint64s")
            low = int.from_bytes(sub[:8], "big")
            high = int.from_bytes(sub[8:], "big")
            if high < low:
                raise ValueError("KRL serial range is inverted")
            section["serial_ranges"].append([low, high])
        elif sub_type == 0x22:  # bitmap: uint64 offset, mpint bitmap
            sub_reader = _SshReader(sub)
            offset = sub_reader.read_uint(8)
            bitmap_field = sub_reader.read_string()
            if not sub_reader.done():
                raise ValueError("trailing bytes in KRL serial bitmap")
            if bitmap_field and bitmap_field[0] & 0x80:
                raise ValueError("KRL serial bitmap mpint is negative")
            bitmap = int.from_bytes(bitmap_field, "big")
            serials = []
            value, index = bitmap, 0
            while value and len(serials) < _KRL_BITMAP_LIST_CAP:
                if value & 1:
                    serials.append(offset + index)
                value >>= 1
                index += 1
            entry = {"offset": offset, "serials": serials,
                     "revoked_count": bin(bitmap).count("1")}
            if entry["revoked_count"] > len(serials):
                entry["serials_truncated"] = True
            # Kept for exact matching beyond the listing cap; the
            # underscore key is stripped before serialization by
            # inventory() (see _public_krl) -- parse_krl callers get
            # it so check_revocation can match any serial.
            entry["_bitmap"] = bitmap
            section["serial_bitmaps"].append(entry)
        elif sub_type == 0x23:  # key IDs: string...
            sub_reader = _SshReader(sub)
            ids = []
            while not sub_reader.done():
                ids.append(sub_reader.read_string().decode("utf-8"))
            if not ids:
                raise ValueError("KRL key ID section is empty")
            section["key_ids"].extend(ids)
        elif sub_type == 0x39:  # certificate extension
            section["extensions"].append(
                _krl_extension(sub, notes, "certificate"))
        else:
            raise ValueError(
                f"unsupported KRL certificate subsection {sub_type}")
    if not subsections:
        raise ValueError("KRL certificate section has no subsections")
    section["serials"] = sorted(set(section["serials"]))
    section["key_ids"] = sorted(set(section["key_ids"]))
    return section


def parse_krl(data: bytes) -> dict | None:
    """Parse one OpenSSH KRL (PROTOCOL.krl); None if malformed.

    Strict where OpenSSH is strict, as measured with ``ssh-keygen
    -Q`` on crafted files: bad magic, format version other than 1,
    truncated sections, unknown section/subsection types, critical
    extensions, wrong-length fingerprint hashes, inverted serial
    ranges and negative bitmap mpints are all malformed. An empty
    explicit-key section is accepted (OpenSSH accepts it) and noted.
    A signature section is recorded and flagged, never verified.
    """
    notes: list[str] = []
    try:
        if not data.startswith(_KRL_MAGIC):
            return None
        reader = _SshReader(data[len(_KRL_MAGIC):])
        format_version = reader.read_uint(4)
        if format_version != 1:
            return None
        krl_version = reader.read_uint(8)
        generated = reader.read_uint(8)
        flags = reader.read_uint(8)
        reader.read_string()  # reserved, currently ignored
        comment = reader.read_string().decode("utf-8", "replace")
        asset: dict = {
            "kind": "ssh-krl", "algorithm": "OpenSSH KRL",
            # A KRL is not key material; no quantum claim either way.
            "quantum_vulnerable": None,
            "format_version": format_version,
            "krl_version": krl_version,
            "flags": flags,
            "certificate_sections": [],
            "explicit_key_fingerprints_sha256": [],
            "explicit_key_fingerprints_sha1": [],
            "fingerprint_sha1": [], "fingerprint_sha256": [],
            "extensions": [], "signature_sections": 0,
        }
        asset["generated_epoch"] = generated
        if generated:
            iso = _epoch_iso(generated)
            if iso is None:
                # Keep the KRL (its revocations still count); only
                # the calendar rendering is out of range.
                notes.append(
                    f"KRL generated epoch {generated} is outside "
                    "the representable calendar range; raw epoch "
                    "kept, no calendar date claimed")
            else:
                asset["generated_date"] = iso
        if comment:
            asset["comment"] = comment
        if flags:
            notes.append("non-zero KRL flags (none are defined)")
        seen_signature = False
        while not reader.done():
            section_type = reader.read_uint(1)
            if section_type == 4:  # signature: string key, string sig
                key_blob = reader.read_string()
                reader.read_string()  # signature, never verified here
                asset["signature_sections"] += 1
                seen_signature = True
                try:
                    sig_type, _i, _k = _ssh_plain_key(key_blob)
                    asset.setdefault(
                        "signature_key_fingerprints_sha256", []).append(
                            _ssh_fingerprint(key_blob))
                    notes.append(
                        f"KRL signature section ({sig_type}) present, "
                        "not verified here; PROTOCOL.krl says OpenSSH "
                        ">= 9.4 refuses signed KRLs")
                except (ValueError, UnicodeDecodeError):
                    notes.append("KRL signature section with "
                                 "unparseable key, not verified")
                continue
            if seen_signature:
                return None  # signature sections must come last
            body = reader.read_string()
            if section_type == 1:
                asset["certificate_sections"].append(
                    _krl_certificate_section(body, notes))
            elif section_type == 2:  # explicit keys: string blob...
                sub = _SshReader(body)
                count = 0
                while not sub.done():
                    blob = sub.read_string()
                    _ssh_plain_key(blob)  # raw key, not a certificate
                    asset["explicit_key_fingerprints_sha256"].append(
                        _ssh_fingerprint(blob))
                    asset["explicit_key_fingerprints_sha1"].append(
                        hashlib.sha1(blob).hexdigest())
                    count += 1
                if not count:
                    notes.append("empty explicit-key section "
                                 "(accepted by OpenSSH, revokes "
                                 "nothing)")
            elif section_type in (3, 5):  # SHA1 / SHA256 fingerprints
                digest_len = 20 if section_type == 3 else 32
                field = ("fingerprint_sha1" if section_type == 3
                         else "fingerprint_sha256")
                sub = _SshReader(body)
                hashes = []
                while not sub.done():
                    digest = sub.read_string()
                    if len(digest) != digest_len:
                        raise ValueError(
                            "KRL fingerprint hash has wrong length")
                    hashes.append(digest.hex())
                if hashes != sorted(hashes):
                    notes.append(f"KRL {field} hashes not in numeric "
                                 "order (PROTOCOL.krl requires it)")
                asset[field].extend(hashes)
            elif section_type == 255:
                asset["extensions"].append(
                    _krl_extension(body, notes, "top-level"))
            else:
                return None  # unknown section: OpenSSH refuses it
    except (ValueError, UnicodeDecodeError, OverflowError):
        return None  # malformed KRL: not an asset, never guessed
    for field in ("explicit_key_fingerprints_sha256",
                  "explicit_key_fingerprints_sha1",
                  "fingerprint_sha1", "fingerprint_sha256"):
        asset[field] = sorted(set(asset[field]))
    asset["revoked_explicit_keys"] = len(
        asset["explicit_key_fingerprints_sha256"])
    asset["revoked_fingerprints"] = (
        len(asset["fingerprint_sha1"]) + len(asset["fingerprint_sha256"]))
    asset["revoked_certificate_serials"] = sum(
        len(s["serials"])
        + sum(high - low + 1 for low, high in s["serial_ranges"])
        + sum(b["revoked_count"] for b in s["serial_bitmaps"])
        for s in asset["certificate_sections"])
    asset["revoked_certificate_key_ids"] = sum(
        len(s["key_ids"]) for s in asset["certificate_sections"])
    if notes:
        asset["krl_notes"] = notes
    return asset


def _public_krl(asset: dict) -> dict:
    """Copy of a KRL asset without internal matching state."""
    public = dict(asset)
    sections = []
    for section in asset.get("certificate_sections", []):
        copied = dict(section)
        copied["serial_bitmaps"] = [
            {k: v for k, v in entry.items() if not k.startswith("_")}
            for entry in section["serial_bitmaps"]]
        sections.append(copied)
    public["certificate_sections"] = sections
    return public


def check_revocation(assets: list[dict],
                     malformed_krl_files: int = 0) -> list[dict]:
    """Annotate SSH keys/certificates against inventoried KRLs.

    Mirrors ``ssh-keygen -Q`` as measured on OpenSSH 9.6: explicit-key
    and fingerprint sections match a plain key and a certificate's
    subject key; certificate sections match by CA fingerprint (empty
    CA = all CAs) plus serial or key ID. With no KRL in the
    inventory every SSH asset is ``not_checked``; otherwise
    ``revoked`` (with ``revocation_reasons`` / ``revoked_by``) or
    ``not_revoked_by_inventoried_krl`` -- only these KRLs were
    checked, which proves nothing about any other revocation list.
    When ``malformed_krl_files`` is non-zero, every SSH asset not
    proven revoked also carries ``revocation_check_incomplete``:
    the malformed KRL's revocations are unknown, so
    ``not_revoked_by_inventoried_krl`` / ``not_checked`` must not
    be read as a complete revocation verdict.
    """
    krls = [a for a in assets if a.get("kind") == "ssh-krl"]
    for asset in assets:
        kind = asset.get("kind")
        if kind not in ("ssh-public-key", "ssh-certificate"):
            continue
        asset.pop("revocation_check_incomplete", None)
        if not krls:
            asset["revocation_status"] = "not_checked"
            if malformed_krl_files:
                asset["revocation_check_incomplete"] = True
            continue
        if kind == "ssh-public-key":
            fp256 = asset.get("fingerprint_sha256")
            fp1 = asset.get("fingerprint_sha1")
        else:
            fp256 = asset.get("subject_key_fingerprint_sha256")
            fp1 = asset.get("subject_key_fingerprint_sha1")
        # SHA256 fingerprint string -> hex digest for section matching.
        hex256 = None
        if fp256 and fp256.startswith("SHA256:"):
            try:
                hex256 = base64.b64decode(
                    fp256[7:] + "=" * (-len(fp256[7:]) % 4)).hex()
            except (binascii.Error, ValueError):
                hex256 = None
        reasons: list[str] = []
        revoked_by: list[str] = []
        for krl in krls:
            hits = []
            if fp256 in krl["explicit_key_fingerprints_sha256"]:
                hits.append("explicit_key")
            if fp1 and fp1 in krl["fingerprint_sha1"]:
                hits.append("fingerprint_sha1")
            if hex256 and hex256 in krl["fingerprint_sha256"]:
                hits.append("fingerprint_sha256")
            if kind == "ssh-certificate":
                for section in krl["certificate_sections"]:
                    if not section.get("applies_to_all_cas") and \
                            section.get("ca_fingerprint_sha256") != \
                            asset.get("ca_fingerprint_sha256"):
                        continue
                    serial = asset.get("serial")
                    if serial in section["serials"]:
                        hits.append("certificate_serial")
                    if any(low <= serial <= high for low, high
                           in section["serial_ranges"]):
                        hits.append("certificate_serial_range")
                    for entry in section["serial_bitmaps"]:
                        bitmap = entry.get("_bitmap")
                        if bitmap is None:
                            matched = serial in entry["serials"]
                        else:
                            shift = serial - entry["offset"]
                            matched = shift >= 0 and \
                                bool(bitmap >> shift & 1)
                        if matched:
                            hits.append("certificate_serial_bitmap")
                    if asset.get("key_id") in section["key_ids"]:
                        hits.append("certificate_key_id")
            if hits:
                reasons.extend(hits)
                revoked_by.append(krl.get("file", ""))
        if reasons:
            asset["revocation_status"] = "revoked"
            asset["revocation_reasons"] = sorted(set(reasons))
            asset["revoked_by"] = sorted(set(revoked_by))
        else:
            asset["revocation_status"] = \
                "not_revoked_by_inventoried_krl"
            if malformed_krl_files:
                asset["revocation_check_incomplete"] = True
    return assets


# --- certificate signature verification (pure Python, stdlib only) -----
# Inventory/measurement only: affine EC/Edwards arithmetic here is not
# constant-time and must not be used as a production verifier.
_HASH_OIDS = {
    "1.2.840.113549.2.5": "md5", "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.4": "sha224", "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512",
}
# signature OID -> (kind, hash name or None)
_SIGNATURE_KINDS = {
    "1.2.840.113549.1.1.4": ("rsa-pkcs1", "md5"),
    "1.2.840.113549.1.1.5": ("rsa-pkcs1", "sha1"),
    "1.2.840.113549.1.1.14": ("rsa-pkcs1", "sha224"),
    "1.2.840.113549.1.1.11": ("rsa-pkcs1", "sha256"),
    "1.2.840.113549.1.1.12": ("rsa-pkcs1", "sha384"),
    "1.2.840.113549.1.1.13": ("rsa-pkcs1", "sha512"),
    "1.2.840.113549.1.1.10": ("rsa-pss", None),
    "1.2.840.10045.4.1": ("ecdsa", "sha1"),
    "1.2.840.10045.4.3.1": ("ecdsa", "sha224"),
    "1.2.840.10045.4.3.2": ("ecdsa", "sha256"),
    "1.2.840.10045.4.3.3": ("ecdsa", "sha384"),
    "1.2.840.10045.4.3.4": ("ecdsa", "sha512"),
    "1.2.840.10040.4.3": ("dsa", "sha1"),
    "2.16.840.1.101.3.4.3.1": ("dsa", "sha224"),
    "2.16.840.1.101.3.4.3.2": ("dsa", "sha256"),
    "1.3.101.112": ("ed25519", None),
}
_DIGEST_INFO_PREFIX = {
    "md5": bytes.fromhex("3020300c06082a864886f70d020505000410"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
# curve OID -> (p, a, b, gx, gy, n)
_CURVE_PARAMS = {
    "1.2.840.10045.3.1.7": (  # P-256
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
        0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc,
        0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
        0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551),
    "1.3.132.0.34": (  # P-384
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc,
        0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
        0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
        0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f,
        0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973),
    "1.3.132.0.35": (  # P-521
        (1 << 521) - 1, (1 << 521) - 4,
        0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
        0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
        0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650,
        0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409),
    "1.3.132.0.10": (  # secp256k1
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f, 0, 7,
        0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
        0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8,
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141),
}

# Verify-time refusal caps for RSA/DSA keys from untrusted files
# (backlog #54). These bound the cost of pow() in verification; they
# are not a claim that a larger key is invalid, and inventory parsing
# still records oversized keys as assets -- only verification refuses
# (status unverifiable_here, never verified, never invalid).
# RSA: modulus cap is OpenSSL's OPENSSL_RSA_MAX_MODULUS_BITS;
# exponent cap follows FIPS 186-5 (e odd, e < 2^256 at keygen;
# legacy e=3 stays verifiable, so no lower bound beyond e >= 3).
# DSA: FIPS 186 sizes top out at p=3072/q=256; caps allow generous
# headroom while bounding pow(g, ..., p) / pow(y, ..., p).
_MAX_RSA_MODULUS_BITS = 16384
_MAX_RSA_EXPONENT_BITS = 256
_MAX_DSA_P_BITS = 8192
_MAX_DSA_Q_BITS = 512


class _VerifyRefusal(ValueError):
    """Verification refused before computing (implausible/oversized
    key). Distinct from a malformed signature encoding so callers
    report unverifiable_here, not invalid."""


def _rsa_key_refusal(n: int, e: int) -> str | None:
    """Why RSA verification must refuse this key, or None.

    One shared guard for the X.509 and SSH paths so they cannot
    diverge: the SSH path previously checked nothing, and an e=1
    CA key "verified" a crafted signature equal to the padded
    DigestInfo (pow(sig, 1, n) == sig).
    """
    if n <= 0:
        return "implausible RSA public key: modulus is not positive"
    if e < 3:
        return f"implausible RSA public key: exponent {e} is below 3"
    if e % 2 == 0:
        return "implausible RSA public key: exponent is even"
    if n.bit_length() > _MAX_RSA_MODULUS_BITS:
        return (f"RSA modulus is {n.bit_length()} bits, over the "
                f"{_MAX_RSA_MODULUS_BITS}-bit verification cap; "
                "refusing to verify here")
    if e.bit_length() > _MAX_RSA_EXPONENT_BITS:
        return (f"RSA exponent is {e.bit_length()} bits, over the "
                f"{_MAX_RSA_EXPONENT_BITS}-bit verification cap; "
                "refusing to verify here")
    if e >= n:
        return "implausible RSA public key: exponent is not below modulus"
    return None


def _dsa_key_refusal(p_: int, q: int, g: int, y: int) -> str | None:
    """Why DSA verification must refuse this key, or None (shared
    X.509/SSH guard, same rationale as _rsa_key_refusal; g/y below 2
    would make the verification equation forgeable)."""
    if min(p_, q, g, y) <= 0:
        return "implausible DSA public key: a parameter is not positive"
    if p_.bit_length() > _MAX_DSA_P_BITS:
        return (f"DSA p is {p_.bit_length()} bits, over the "
                f"{_MAX_DSA_P_BITS}-bit verification cap; "
                "refusing to verify here")
    if q.bit_length() > _MAX_DSA_Q_BITS:
        return (f"DSA q is {q.bit_length()} bits, over the "
                f"{_MAX_DSA_Q_BITS}-bit verification cap; "
                "refusing to verify here")
    if g >= p_ or y >= p_ or q >= p_:
        return "implausible DSA public key: q/g/y is not below p"
    if g < 2 or y < 2:
        return "implausible DSA public key: g/y below 2"
    return None


def _int(content: bytes) -> int:
    if not content:
        raise ValueError("empty INTEGER")
    return int.from_bytes(content, "big", signed=True)


def _issuer_key(spki_der: bytes) -> tuple[str, tuple]:
    """(kind, key tuple) from an issuer SPKI DER, or raise ValueError.

    Kinds: rsa (n, e), ec (curve_oid, x, y), ed25519 (bytes),
    dsa (p, q, g, y). Anything else raises -- the caller reports it
    unverifiable here rather than guessing.
    """
    tag, content, end = _read_tlv(spki_der, 0)
    if tag != 0x30 or end != len(spki_der):
        raise ValueError("issuer SPKI is not one SEQUENCE")
    parts = _children(content)
    if len(parts) != 2 or parts[0][0] != 0x30 or parts[1][0] != 0x03:
        raise ValueError("malformed issuer SPKI")
    alg = _children(parts[0][1])
    if not alg or alg[0][0] != 0x06:
        raise ValueError("issuer SPKI without algorithm OID")
    oid = _decode_oid(alg[0][1])
    params = alg[1] if len(alg) > 1 else None
    bit_string = parts[1][1]
    if not bit_string or bit_string[0] != 0:
        raise ValueError("issuer public key BIT STRING has unused bits")
    key_bytes = bit_string[1:]
    if oid in ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"):
        k_tag, seq, k_end = _read_tlv(key_bytes, 0)
        ints = _children(seq) if k_tag == 0x30 else []
        if k_end != len(key_bytes) or len(ints) != 2:
            raise ValueError("malformed RSA public key")
        n, e = _int(ints[0][1]), _int(ints[1][1])
        if n <= 0 or e < 3 or e % 2 == 0:
            raise ValueError("implausible RSA public key")
        return "rsa", (n, e)
    if oid == "1.2.840.10045.2.1":
        if params is None or params[0] != 0x06:
            raise ValueError("EC key without named-curve OID "
                             "(explicit parameters unverifiable here)")
        curve_oid = _decode_oid(params[1])
        if curve_oid not in _CURVE_PARAMS:
            raise ValueError(f"EC curve {curve_oid} unverifiable here")
        p, a, b, _gx, _gy, _n = _CURVE_PARAMS[curve_oid]
        size = (p.bit_length() + 7) // 8
        if len(key_bytes) == 2 * size + 1 and key_bytes[0] == 0x04:
            x = int.from_bytes(key_bytes[1:1 + size], "big")
            y = int.from_bytes(key_bytes[1 + size:], "big")
        elif len(key_bytes) == size + 1 and key_bytes[0] in (0x02, 0x03):
            x = int.from_bytes(key_bytes[1:], "big")
            alpha = (pow(x, 3, p) + a * x + b) % p
            y = pow(alpha, (p + 1) // 4, p)  # all supported p % 4 == 3
            if pow(y, 2, p) != alpha:
                raise ValueError("compressed EC point not on curve")
            if (y & 1) != (key_bytes[0] & 1):
                y = p - y
        else:
            raise ValueError("malformed EC public point")
        if not (0 <= x < p and 0 <= y < p
                and (y * y - x * x * x - a * x - b) % p == 0):
            raise ValueError("EC public point not on curve")
        return "ec", (curve_oid, x, y)
    if oid == "1.3.101.112":
        if len(key_bytes) != 32:
            raise ValueError("malformed Ed25519 public key")
        return "ed25519", (key_bytes,)
    if oid == "1.2.840.10040.4.1":
        if params is None or params[0] != 0x30:
            raise ValueError("DSA key without parameters")
        ints = _children(params[1])
        k_tag, y_content, k_end = _read_tlv(key_bytes, 0)
        if len(ints) != 3 or k_tag != 0x02 or k_end != len(key_bytes):
            raise ValueError("malformed DSA public key")
        p_, q, g = (_int(i[1]) for i in ints)
        y = _int(y_content)
        if min(p_, q, g, y) <= 0:
            raise ValueError("implausible DSA public key")
        return "dsa", (p_, q, g, y)
    raise ValueError(f"issuer key algorithm {oid} unverifiable here")


def _hash_int(name: str, data: bytes, order_bits: int) -> int:
    digest = hashlib.new(name, data).digest()
    value = int.from_bytes(digest, "big")
    excess = len(digest) * 8 - order_bits
    return value >> excess if excess > 0 else value


def _verify_rsa_pkcs1(n: int, e: int, hash_name: str,
                      tbs: bytes, signature: bytes) -> bool:
    refusal = _rsa_key_refusal(n, e)
    if refusal:
        raise _VerifyRefusal(refusal)
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= n:
        return False
    encoded = pow(sig_int, e, n).to_bytes(k, "big")
    digest_info = _DIGEST_INFO_PREFIX[hash_name] + hashlib.new(
        hash_name, tbs).digest()
    if k < len(digest_info) + 11:
        return False
    expected = (b"\x00\x01" + b"\xff" * (k - len(digest_info) - 3)
                + b"\x00" + digest_info)
    return hmac.compare_digest(encoded, expected)


def _mgf1(seed: bytes, length: int, hash_name: str) -> bytes:
    out, counter = b"", 0
    while len(out) < length:
        out += hashlib.new(
            hash_name, seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _pss_params(params_der: bytes | None) -> tuple[str, str, int]:
    """(hash, mgf1 hash, salt length) from RSASSA-PSS-params DER."""
    hash_name, mgf_hash, salt_len = "sha1", "sha1", 20  # RFC 4055 defaults
    if params_der is None:
        return hash_name, mgf_hash, salt_len
    tag, content, end = _read_tlv(params_der, 0)
    if tag != 0x30 or end != len(params_der):
        raise ValueError("malformed RSASSA-PSS parameters")
    for field_tag, field in _children(content):
        inner = _children(field)
        if not inner:
            raise ValueError("malformed RSASSA-PSS parameter field")
        if field_tag == 0xA0:  # [0] hashAlgorithm
            alg = _children(inner[0][1])
            hash_name = _HASH_OIDS[_decode_oid(alg[0][1])]
        elif field_tag == 0xA1:  # [1] maskGenAlgorithm (MGF1 only)
            alg = _children(inner[0][1])
            if _decode_oid(alg[0][1]) != "1.2.840.113549.1.1.8":
                raise ValueError("PSS mask generation is not MGF1")
            mgf_alg = _children(alg[1][1])
            mgf_hash = _HASH_OIDS[_decode_oid(mgf_alg[0][1])]
        elif field_tag == 0xA2:  # [2] saltLength
            salt_len = _int(inner[0][1])
            if salt_len < 0:
                raise ValueError("negative PSS salt length")
        elif field_tag == 0xA3:  # [3] trailerField, must be 1
            if _int(inner[0][1]) != 1:
                raise ValueError("PSS trailerField is not 1")
        else:
            raise ValueError("unknown RSASSA-PSS parameter field")
    return hash_name, mgf_hash, salt_len


def _verify_rsa_pss(n: int, e: int, params_der: bytes | None,
                    tbs: bytes, signature: bytes) -> bool:
    refusal = _rsa_key_refusal(n, e)
    if refusal:
        raise _VerifyRefusal(refusal)
    hash_name, mgf_hash, salt_len = _pss_params(params_der)
    hash_len = hashlib.new(hash_name).digest_size
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    if len(signature) != (n.bit_length() + 7) // 8:
        return False
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= n or em_len < hash_len + salt_len + 2:
        return False
    encoded = pow(sig_int, e, n).to_bytes(em_len, "big")
    if encoded[-1] != 0xBC:
        return False
    masked_db = encoded[:em_len - hash_len - 1]
    stored_hash = encoded[em_len - hash_len - 1:-1]
    top_bits = 8 * em_len - em_bits
    if masked_db[0] >> (8 - top_bits):
        return False
    db = bytearray(a ^ b for a, b in zip(
        masked_db, _mgf1(stored_hash, len(masked_db), mgf_hash)))
    db[0] &= 0xFF >> top_bits
    ps_len = em_len - hash_len - salt_len - 2
    if any(db[:ps_len]) or db[ps_len] != 0x01:
        return False
    salt = bytes(db[ps_len + 1:])
    if len(salt) != salt_len:
        return False
    computed = hashlib.new(
        hash_name, b"\x00" * 8
        + hashlib.new(hash_name, tbs).digest() + salt).digest()
    return hmac.compare_digest(computed, stored_hash)


def _ec_add(p: int, a: int, point1, point2):
    if point1 is None:
        return point2
    if point2 is None:
        return point1
    x1, y1 = point1
    x2, y2 = point2
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if point1 == point2:
        slope = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    return x3, (slope * (x1 - x3) - y1) % p


def _ec_mul(p: int, a: int, scalar: int, point):
    result, addend = None, point
    while scalar:
        if scalar & 1:
            result = _ec_add(p, a, result, addend)
        addend = _ec_add(p, a, addend, addend)
        scalar >>= 1
    return result


def _verify_ecdsa(key: tuple, hash_name: str,
                  tbs: bytes, signature: bytes) -> bool:
    curve_oid, qx, qy = key
    p, a, _b, gx, gy, n = _CURVE_PARAMS[curve_oid]
    tag, content, end = _read_tlv(signature, 0)
    if tag != 0x30 or end != len(signature):
        return False
    ints = _children(content)
    if len(ints) != 2 or any(t != 0x02 for t, _c in ints):
        return False
    r, s = _int(ints[0][1]), _int(ints[1][1])
    if not (1 <= r < n and 1 <= s < n):
        return False
    z = _hash_int(hash_name, tbs, n.bit_length())
    w = pow(s, -1, n)
    point = _ec_add(p, a, _ec_mul(p, a, z * w % n, (gx, gy)),
                    _ec_mul(p, a, r * w % n, (qx, qy)))
    return point is not None and point[0] % n == r


_ED_Q = 2 ** 255 - 19
_ED_D = (-121665 * pow(121666, -1, _ED_Q)) % _ED_Q
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493


def _ed_decode(data: bytes):
    if len(data) != 32:
        raise ValueError("Ed25519 point is not 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = data[31] >> 7
    if y >= _ED_Q:
        raise ValueError("Ed25519 y coordinate out of range")
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q:
        x = x * pow(2, (_ED_Q - 1) // 4, _ED_Q) % _ED_Q
    if (x * x - xx) % _ED_Q or (x == 0 and sign):
        raise ValueError("Ed25519 point not on curve")
    if (x & 1) != sign:
        x = _ED_Q - x
    return x, y


def _ed_add(point1, point2):
    x1, y1 = point1
    x2, y2 = point2
    common = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    return ((x1 * y2 + x2 * y1) * pow(1 + common, -1, _ED_Q) % _ED_Q,
            (y1 * y2 + x1 * x2) * pow(1 - common, -1, _ED_Q) % _ED_Q)


def _ed_mul(scalar: int, point):
    result, addend = (0, 1), point
    while scalar:
        if scalar & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        scalar >>= 1
    return result


def _verify_ed25519(public_key: bytes, tbs: bytes,
                    signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    r_bytes, s = signature[:32], int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False
    try:
        point_a = _ed_decode(public_key)
        point_r = _ed_decode(r_bytes)
    except ValueError:
        return False
    # Reject small-order A/R (cofactorless equation [S]B = R + [k]A).
    if _ed_mul(8, point_a) == (0, 1) or _ed_mul(8, point_r) == (0, 1):
        return False
    # Canonical compressed base point (RFC 8032 section 5.1).
    base = _ed_decode(bytes.fromhex(
        "5866666666666666666666666666666666666666666666666666666666666666"))
    k = int.from_bytes(hashlib.sha512(
        r_bytes + public_key + tbs).digest(), "little")
    return _ed_mul(s, base) == _ed_add(point_r, _ed_mul(k, point_a))


def _verify_dsa(key: tuple, hash_name: str,
                tbs: bytes, signature: bytes) -> bool:
    p_, q, g, y = key
    refusal = _dsa_key_refusal(p_, q, g, y)
    if refusal:
        raise _VerifyRefusal(refusal)
    tag, content, end = _read_tlv(signature, 0)
    if tag != 0x30 or end != len(signature):
        return False
    ints = _children(content)
    if len(ints) != 2 or any(t != 0x02 for t, _c in ints):
        return False
    r, s = _int(ints[0][1]), _int(ints[1][1])
    if not (1 <= r < q and 1 <= s < q):
        return False
    z = _hash_int(hash_name, tbs, q.bit_length())
    w = pow(s, -1, q)
    v = (pow(g, z * w % q, p_) * pow(y, r * w % q, p_) % p_) % q
    return v == r


def verify_certificate_signature(cert: dict,
                                 issuer_spki_der: bytes) -> tuple[str, str]:
    """Verify one certificate asset's signature under an issuer SPKI.

    Returns (status, note): ``verified``, ``invalid`` (signature,
    encoding or key-type mismatch -- it does not verify), or
    ``unverifiable_here`` (algorithm/parameters this stdlib-only
    module does not implement, e.g. Ed448 or ML-DSA). A verified
    signature proves the issuer key signed the exact TBSCertificate;
    it is not chain/trust validation.
    """
    tbs = getattr(cert, "_tbs_der", None)
    signature = getattr(cert, "_signature", None)
    sig_oid = cert.get("signature_oid")
    if tbs is None or not sig_oid:
        return ("unverifiable_here",
                "raw certificate DER not retained (copied asset?)")
    if getattr(cert, "_inner_signature_oid", None) not in (None, sig_oid):
        return ("invalid",
                "TBSCertificate signature algorithm differs from outer "
                "signatureAlgorithm (RFC 5280 requires equality)")
    if signature is None:
        return ("invalid",
                "signatureValue BIT STRING missing or has unused bits")
    kind_hash = _SIGNATURE_KINDS.get(sig_oid)
    if kind_hash is None:
        return ("unverifiable_here",
                f"signature algorithm {cert.get('signature_algorithm', sig_oid)} "
                "not implemented in this stdlib-only module")
    kind, hash_name = kind_hash
    params = getattr(cert, "_signature_params", None)
    if kind in ("ecdsa", "ed25519", "dsa") and params is not None:
        return ("invalid",
                f"{kind} signatureAlgorithm parameters must be absent")
    if kind == "rsa-pkcs1" and params not in (None, b"\x05\x00"):
        return ("invalid",
                "RSA PKCS#1 v1.5 signatureAlgorithm parameters must be NULL")
    try:
        key_kind, key = _issuer_key(issuer_spki_der)
    except (ValueError, IndexError, KeyError) as exc:
        return "unverifiable_here", str(exc)
    expected_key = {"rsa-pkcs1": "rsa", "rsa-pss": "rsa", "ecdsa": "ec",
                    "ed25519": "ed25519", "dsa": "dsa"}[kind]
    if key_kind != expected_key:
        return ("invalid",
                f"signature is {kind} but issuer key is {key_kind}")
    try:
        if kind == "rsa-pkcs1":
            ok = _verify_rsa_pkcs1(key[0], key[1], hash_name, tbs, signature)
        elif kind == "rsa-pss":
            ok = _verify_rsa_pss(key[0], key[1], params, tbs, signature)
        elif kind == "ecdsa":
            ok = _verify_ecdsa(key, hash_name, tbs, signature)
        elif kind == "ed25519":
            ok = _verify_ed25519(key[0], tbs, signature)
        else:
            ok = _verify_dsa(key, hash_name, tbs, signature)
    except (ValueError, IndexError, KeyError) as exc:
        return "unverifiable_here", str(exc)
    if ok:
        return "verified", f"{kind} signature verifies under issuer key"
    return "invalid", f"{kind} signature does not verify under issuer key"


def verify_signatures(assets: list[dict]) -> list[dict]:
    """Annotate certificates with ``signature_status`` after linkage.

    Uses ``chain_status`` from :func:`link_chains`: self-issued and
    linked certificates verify against their identified issuer (a
    verified self-issued certificate becomes ``self_signed``);
    ambiguous issuers are tried all -- exactly one verifying resolves
    the ambiguity cryptographically, all-invalid is ``invalid``;
    orphan/unknown certificates are ``not_checked`` (no issuer key in
    this inventory to check against).
    """
    certs = [a for a in assets if a.get("kind") == "certificate"]
    by_fingerprint = {}
    for cert in certs:
        if cert.get("fingerprint_sha256"):
            by_fingerprint.setdefault(cert["fingerprint_sha256"], cert)
    for cert in certs:
        cert.pop("signature_status", None)
        cert.pop("signature_note", None)
        status = cert.get("chain_status")
        if status in ("self_issued", "linked", "self_signed"):
            issuer = by_fingerprint.get(
                cert.get("issuer_fingerprint_sha256"))
            if issuer is None or getattr(issuer, "_spki_der", None) is None:
                cert["signature_status"] = "unverifiable_here"
                cert["signature_note"] = (
                    "issuer public key DER not retained (copied asset?)")
                continue
            result, note = verify_certificate_signature(
                cert, issuer._spki_der)
            cert["signature_status"] = result
            cert["signature_note"] = note
            if result == "verified" and status == "self_issued":
                cert["chain_status"] = "self_signed"
        elif status == "ambiguous":
            results = []
            for fingerprint in cert.get(
                    "issuer_candidate_fingerprints", []):
                candidate = by_fingerprint.get(fingerprint)
                if candidate is None or getattr(
                        candidate, "_spki_der", None) is None:
                    results.append((fingerprint, "unverifiable_here",
                                    "candidate key DER not retained"))
                    continue
                result, note = verify_certificate_signature(
                    cert, candidate._spki_der)
                results.append((fingerprint, result, note))
            verified = [r for r in results if r[1] == "verified"]
            if len(verified) == 1:
                fingerprint = verified[0][0]
                cert["issuer_fingerprint_sha256"] = fingerprint
                cert.pop("issuer_candidate_fingerprints", None)
                cert["chain_status"] = (
                    "self_signed"
                    if fingerprint == cert.get("fingerprint_sha256")
                    else "linked")
                cert["signature_status"] = "verified"
                cert["signature_note"] = (
                    "ambiguous issuer name resolved by signature: "
                    "exactly one candidate key verifies")
            elif len(verified) > 1:
                cert["signature_status"] = "verified"
                cert["signature_note"] = (
                    f"{len(verified)} candidate issuer keys verify; "
                    "issuer remains ambiguous")
            elif results and all(r[1] == "invalid" for r in results):
                cert["signature_status"] = "invalid"
                cert["signature_note"] = (
                    "signature verifies under no candidate issuer key")
            else:
                cert["signature_status"] = "unverifiable_here"
                cert["signature_note"] = (
                    "signature verifies under no candidate issuer key "
                    "and at least one candidate is unverifiable here")
        else:
            cert["signature_status"] = "not_checked"
            cert["signature_note"] = (
                "issuer certificate not in this inventory"
                if status == "orphan" else
                "issuer name not extracted; nothing to check against")
    return assets


def _assess_issuer_constraints(certs: list[dict]) -> None:
    """basicConstraints/keyUsage assessment of verified issuers.

    Only a distinct issuer whose signature verified is assessed: a
    name match, an invalid signature or an unverifiable one proves
    nobody issued anything. Self-issued certificates are excluded --
    a self-signed end-entity certificate is not acting as a CA for
    another certificate (``openssl verify`` accepts it as a trust
    anchor). Absent keyUsage restricts nothing; absent/malformed
    basicConstraints is ``unknown``, never assumed CA. This is an
    inventory flag over two extensions, not path validation.
    """
    by_fingerprint = {c["fingerprint_sha256"]: c for c in certs
                      if c.get("fingerprint_sha256")}
    # Verified issuer -> children edges, for pathLen evaluation.
    children: dict[str, list[dict]] = {}
    for cert in certs:
        issuer_fp = cert.get("issuer_fingerprint_sha256")
        if (cert.get("signature_status") == "verified" and issuer_fp
                and issuer_fp != cert.get("fingerprint_sha256")):
            children.setdefault(issuer_fp, []).append(cert)

    def max_intermediates_below(root: dict) -> int:
        # Deepest chain below root; every node on the chain except
        # the final target counts if it is not self-issued
        # (subject != issuer), matching RFC 5280 path-length
        # processing and `openssl verify` (a CA certificate that is
        # itself the deepest inventoried target does not count).
        best = 0
        stack = [(child, [child]) for child in
                 children.get(root.get("fingerprint_sha256"), [])]
        while stack:
            node, path = stack.pop()
            intermediates = sum(
                1 for step in path[:-1]
                if step.get("subject") != step.get("issuer"))
            best = max(best, intermediates)
            seen = {step.get("fingerprint_sha256") for step in path}
            for child in children.get(node.get("fingerprint_sha256"), []):
                if child.get("fingerprint_sha256") not in seen:
                    stack.append((child, path + [child]))
        return best

    for cert in certs:
        for field in ("issuer_constraint_status",
                      "issuer_constraint_issues",
                      "issuer_constraint_note",
                      "max_intermediate_certificates_below",
                      "path_len_exceeded"):
            cert.pop(field, None)
        if cert.get("is_ca") is True and "path_len_constraint" in cert:
            below = max_intermediates_below(cert)
            cert["max_intermediate_certificates_below"] = below
            cert["path_len_exceeded"] = below > cert["path_len_constraint"]
        issuer_fp = cert.get("issuer_fingerprint_sha256")
        if (cert.get("signature_status") != "verified" or not issuer_fp
                or issuer_fp == cert.get("fingerprint_sha256")):
            cert["issuer_constraint_status"] = "not_checked"
            cert["issuer_constraint_note"] = (
                "self-issued: not acting as issuer of another "
                "certificate in this inventory"
                if issuer_fp
                and issuer_fp == cert.get("fingerprint_sha256")
                else "no distinct signature-verified issuer in this "
                     "inventory")
            continue
        issuer = by_fingerprint.get(issuer_fp)
        if issuer is None:
            cert["issuer_constraint_status"] = "not_checked"
            cert["issuer_constraint_note"] = (
                "issuer certificate not in this inventory")
            continue
        issues: list[str] = []
        unknown = False
        if issuer.get("basic_constraints_status") == "present":
            if issuer.get("is_ca") is not True:
                issues.append("issuer_not_ca")
        elif issuer.get("basic_constraints_status") == "malformed":
            issues.append("issuer_basic_constraints_malformed")
            unknown = True
        else:
            issues.append("issuer_basic_constraints_absent")
            unknown = True
        if issuer.get("key_usage_status") == "present":
            if "key_cert_sign" not in issuer.get("key_usage", []):
                issues.append("issuer_key_usage_without_key_cert_sign")
        elif issuer.get("key_usage_status") == "malformed":
            issues.append("issuer_key_usage_malformed")
            unknown = True
        # A definite violation outranks unknown: a non-CA issuer, or
        # a keyUsage that forbids certificate signing, is violated
        # however the other extension reads.
        definite = {"issuer_not_ca",
                    "issuer_key_usage_without_key_cert_sign"}
        if definite & set(issues):
            status = "violated"
        elif unknown:
            status = "unknown"
        else:
            status = "satisfied"
        cert["issuer_constraint_status"] = status
        if issues:
            cert["issuer_constraint_issues"] = issues
        cert["issuer_constraint_note"] = (
            "signature-verified issuer assessed on basicConstraints/"
            "keyUsage only; not path validation")


def link_chains(assets: list[dict]) -> list[dict]:
    """Annotate certificates with issuer linkage within this inventory.

    Matching is by rendered issuer name == subject name, disambiguated
    by authority/subject key identifiers when present, then
    :func:`verify_signatures` checks the signature against the
    identified issuer key. Statuses: ``self_signed`` (self-issued and
    signature verified), ``self_issued`` (subject == issuer but the
    signature is invalid or unverifiable here -- never upgraded on a
    name match alone), ``linked`` (unique issuer cert present,
    ``issuer_fingerprint_sha256`` set; see ``signature_status``),
    ``orphan`` (issuer cert absent; ``chain_note`` says when the name
    is present but the AKI matches no inventoried key, i.e. a rekeyed
    issuer), ``ambiguous`` (several distinct certs share the issuer
    name and neither AKI nor signature picks one;
    ``issuer_candidate_fingerprints`` listed), ``unknown`` (no issuer
    name extracted). Duplicate copies of one certificate (same
    fingerprint) are one identity. ``chain_depth`` counts hops to a
    self-issued/self-signed cert (0 for itself); it is absent for
    orphan/ambiguous/unknown and for cycles. This is still NOT chain
    validation: no trust anchor, name-constraint, policy or
    revocation check is made (basicConstraints/keyUsage of a
    signature-verified issuer are flagged, see
    ``issuer_constraint_status``).
    """
    certs = [a for a in assets if a.get("kind") == "certificate"]
    by_subject: dict[str, dict[str, dict]] = {}
    for cert in certs:
        if cert.get("subject"):
            by_subject.setdefault(cert["subject"], {})[
                cert.get("fingerprint_sha256", id(cert))] = cert
    for cert in certs:
        for field in ("chain_status", "chain_note", "chain_depth",
                      "issuer_fingerprint_sha256",
                      "issuer_candidate_fingerprints",
                      "signature_status", "signature_note",
                      "issuer_constraint_status",
                      "issuer_constraint_issues",
                      "issuer_constraint_note",
                      "max_intermediate_certificates_below",
                      "path_len_exceeded"):
            cert.pop(field, None)
        issuer = cert.get("issuer")
        if not issuer:
            cert["chain_status"] = "unknown"
            continue
        candidates = list(by_subject.get(issuer, {}).values())
        aki = cert.get("authority_key_identifier")
        if aki:
            keyed = [c for c in candidates
                     if c.get("subject_key_identifier") == aki]
            if len(keyed) == 1:
                candidates = keyed
            elif not keyed:
                cert["chain_status"] = "orphan"
                if candidates:
                    cert["chain_note"] = (
                        "issuer name present but authority key identifier "
                        "matches no inventoried certificate (rekeyed "
                        "issuer?)")
                continue
            else:
                candidates = keyed
        if not candidates:
            cert["chain_status"] = "orphan"
        elif len(candidates) > 1:
            cert["chain_status"] = "ambiguous"
            cert["issuer_candidate_fingerprints"] = sorted(
                c["fingerprint_sha256"] for c in candidates
                if c.get("fingerprint_sha256"))
        else:
            parent = candidates[0]
            cert["issuer_fingerprint_sha256"] = parent.get(
                "fingerprint_sha256")
            cert["chain_status"] = (
                "self_issued"
                if parent.get("fingerprint_sha256")
                == cert.get("fingerprint_sha256") else "linked")
    verify_signatures(assets)
    _assess_issuer_constraints(certs)
    by_fingerprint = {c["fingerprint_sha256"]: c for c in certs
                      if c.get("fingerprint_sha256")}
    for cert in certs:
        if cert["chain_status"] not in (
                "self_issued", "self_signed", "linked"):
            continue
        depth, seen, node = 0, set(), cert
        while node["chain_status"] == "linked":
            fingerprint = node.get("fingerprint_sha256")
            if fingerprint in seen:
                depth = None  # cycle: never reaches a self-issued cert
                break
            seen.add(fingerprint)
            node = by_fingerprint.get(node.get("issuer_fingerprint_sha256"))
            if node is None:
                depth = None
                break
            depth += 1
        if depth is not None:
            cert["chain_depth"] = depth
    return assets



def _signature_vulnerable(sig_oid: str) -> bool | None:
    """Quantum vulnerability of a signature-algorithm OID, or None.

    Known classical signature OIDs (RSA/ECDSA/EdDSA/DSA families in
    ``_SIGNATURE_ALGORITHMS``) are True; standardized PQC OIDs in
    ``_ALGORITHMS`` -- including HashSLH-DSA (RFC 9909) and
    composite ML-DSA (RFC 10073), which use the same OID for public
    key and signature -- keep their verdict; anything else is
    unknown, never guessed.
    """
    if sig_oid in _SIGNATURE_ALGORITHMS:
        return True
    entry = _ALGORITHMS.get(sig_oid)
    return entry[1] if entry else None


def _trusted_certificate_asset(der: bytes) -> dict:
    """OpenSSL ``TRUSTED CERTIFICATE``: certificate DER + X509_AUX.

    The auxiliary trust-settings SEQUENCE after the certificate is
    recorded as present, never evaluated: presence in a tree is not
    a trust decision this inventory may claim. The fingerprint is
    over the certificate bytes only, matching ``openssl x509
    -fingerprint`` on the same certificate. Trailing bytes that are
    not exactly one SEQUENCE reject the block (never guessed).
    """
    tag, _content, cert_end = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("trusted certificate is not a SEQUENCE")
    aux_present = cert_end < len(der)
    if aux_present:
        aux_tag, _aux, aux_end = _read_tlv(der, cert_end)
        if aux_tag != 0x30 or aux_end != len(der):
            raise ValueError("trusted certificate aux is not one SEQUENCE")
    asset = _certificate_asset(der[:cert_end])
    asset["pem_label"] = "TRUSTED CERTIFICATE"
    asset["openssl_trust_settings_present"] = aux_present
    return asset


def _rsa_public_key_asset(der: bytes) -> dict:
    """PKCS#1 ``RSA PUBLIC KEY``: SEQUENCE { modulus, exponent }.

    This is the raw RSAPublicKey, not SubjectPublicKeyInfo -- it
    carries no algorithm OID, so the label itself is the algorithm
    evidence. Exactly two positive INTEGERs and nothing else, or
    the block is rejected rather than guessed.
    """
    tag, content, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("RSA public key is not one SEQUENCE")
    parts = _children(content)
    if len(parts) != 2 or any(t != 0x02 for t, _c in parts):
        raise ValueError("RSAPublicKey needs modulus + exponent INTEGERs")
    modulus = int.from_bytes(parts[0][1], "big", signed=True)
    exponent = int.from_bytes(parts[1][1], "big", signed=True)
    if modulus <= 0 or exponent <= 1:
        raise ValueError("RSAPublicKey modulus/exponent out of range")
    return {"algorithm": "RSA", "oid": "1.2.840.113549.1.1.1",
            "quantum_vulnerable": True, "kind": "public-key",
            "pem_label": "RSA PUBLIC KEY",
            "key_bits": modulus.bit_length(),
            "public_exponent": exponent,
            "public_key_bytes": len(der)}


def _certificate_request_asset(der: bytes) -> dict:
    """PKCS#10 ``CERTIFICATE REQUEST`` (RFC 2986 CertificationRequest).

    SEQUENCE { certificationRequestInfo SEQUENCE { version, subject,
    subjectPKInfo, attributes [0] }, signatureAlgorithm, signature }.
    The asset is quantum-vulnerable when the subject key *or* the
    proof-of-possession signature is classical (same combined rule
    as OpenSSH certificates); unknown on either side stays unknown
    unless the other side is already classical. The CSR signature
    itself is not verified here -- no such claim is made.
    """
    tag, content, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("certificate request is not one SEQUENCE")
    parts = _children(content)
    if len(parts) != 3 or parts[0][0] != 0x30 or parts[1][0] != 0x30 \
            or parts[2][0] != 0x03:
        raise ValueError("not a CertificationRequest")
    info = _children(parts[0][1])
    if len(info) < 3 or info[0][0] != 0x02 or info[1][0] != 0x30 \
            or info[2][0] != 0x30:
        raise ValueError("malformed certificationRequestInfo")
    asset = _algorithm_of(info[2][1])
    asset["kind"] = "certificate-request"
    asset["pem_label"] = "CERTIFICATE REQUEST"
    subject = _render_name(info[1][1])
    if subject:
        asset["subject"] = subject
    sig_parts = _children(parts[1][1])
    if not sig_parts or sig_parts[0][0] != 0x06:
        raise ValueError("certificate request without signature OID")
    sig_oid = _decode_oid(sig_parts[0][1])
    asset["signature_algorithm"] = _SIGNATURE_ALGORITHMS.get(
        sig_oid, _ALGORITHMS.get(sig_oid, (sig_oid,))[0])
    asset["signature_oid"] = sig_oid
    subject_vulnerable = asset["quantum_vulnerable"]
    sig_vulnerable = _signature_vulnerable(sig_oid)
    asset["subject_quantum_vulnerable"] = subject_vulnerable
    asset["signature_quantum_vulnerable"] = sig_vulnerable
    if subject_vulnerable is True or sig_vulnerable is True:
        asset["quantum_vulnerable"] = True
    elif subject_vulnerable is False and sig_vulnerable is False:
        asset["quantum_vulnerable"] = False
    else:
        asset["quantum_vulnerable"] = None
    return asset


_PKCS7_CONTENT_TYPES = {
    "1.2.840.113549.1.7.1": "data",
    "1.2.840.113549.1.7.2": "signedData",
    "1.2.840.113549.1.7.3": "envelopedData",
    "1.2.840.113549.1.7.4": "signedAndEnvelopedData",
    "1.2.840.113549.1.7.5": "digestedData",
    "1.2.840.113549.1.7.6": "encryptedData",
}


def _crl_asset(der: bytes) -> dict:
    """X.509 CRL (RFC 5280 CertificateList).

    SEQUENCE { tbsCertList SEQUENCE { version INTEGER optional,
    signature AlgorithmIdentifier, issuer Name, thisUpdate Time,
    nextUpdate Time optional, revokedCertificates SEQUENCE OF
    optional, ... }, signatureAlgorithm, signatureValue }.
    A CRL carries no subject key: its quantum exposure is the CA
    signature that authenticates the revocation list, so the
    signature algorithm decides -- classical True, standardized
    PQC False, unmapped OID unknown, never guessed. The signature
    itself is not verified here; no such claim is made.
    ``thisUpdate`` is required (RFC 5280: not OPTIONAL), which also
    keeps a PKCS#10 CSR -- same outer shape, attributes [0] where a
    CRL carries thisUpdate -- from being read as a CRL when DER
    files are identified structurally without a PEM label.

    The inner ``tbsCertList.signature`` must be the same algorithm
    identifier as the outer ``signatureAlgorithm`` (RFC 5280
    sections 5.1.1.2 and 5.1.2.2: the outer field "MUST contain the
    same algorithm identifier" as the inner one). The comparison
    is over the whole ``AlgorithmIdentifier`` -- OID *and*
    parameters, byte for byte as DER encodes them -- not the OID
    alone: parameters are part of the identifier (RSA-PSS hash/MGF/
    salt-length parameters identify a different signature scheme
    under the same OID, and NULL-vs-absent is a different encoding
    of the identifier, not the same one). A mismatch is malformed,
    never classified by whichever side looks better: a CRL whose
    inner signature is classical RSA but whose outer field claims
    ML-DSA must not read post-quantum (adversarial review of
    iteration 50). Conforming encoders emit the identical
    identifier in both places (verified on the live OpenSSL CRL:
    inner and outer both ``sha256WithRSAEncryption`` with NULL
    parameters, byte-identical), so this rejects no valid CRL.
    """
    tag, content, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("CRL is not one SEQUENCE")
    spans = _child_spans(content)
    parts = [(t, c) for t, c, _raw in spans]
    if len(parts) != 3 or parts[0][0] != 0x30 or parts[1][0] != 0x30 \
            or parts[2][0] != 0x03:
        raise ValueError("not a CertificateList")
    tbs_spans = _child_spans(parts[0][1])
    tbs = [(t, c) for t, c, _raw in tbs_spans]
    idx = 1 if tbs and tbs[0][0] == 0x02 else 0  # version, optional
    if len(tbs) < idx + 3 or tbs[idx][0] != 0x30 \
            or tbs[idx + 1][0] != 0x30 \
            or tbs[idx + 2][0] not in (0x17, 0x18):
        raise ValueError("malformed tbsCertList")
    sig_parts = _children(parts[1][1])
    if len(sig_parts) not in (1, 2) or sig_parts[0][0] != 0x06:
        # AlgorithmIdentifier ::= SEQUENCE { algorithm OID,
        # parameters ANY OPTIONAL }: one or two fields, OID first.
        raise ValueError("CRL without signature OID")
    if tbs_spans[idx][2] != spans[1][2]:
        raise ValueError(
            "CRL tbsCertList.signature does not match outer "
            "signatureAlgorithm (RFC 5280 sections 5.1.1.2/5.1.2.2)")
    sig_oid = _decode_oid(sig_parts[0][1])
    sig_name = _SIGNATURE_ALGORITHMS.get(
        sig_oid, _ALGORITHMS.get(sig_oid, (sig_oid,))[0])
    asset = {"algorithm": sig_name, "oid": sig_oid,
             "quantum_vulnerable": _signature_vulnerable(sig_oid),
             "kind": "certificate-revocation-list",
             "pem_label": "X509 CRL",
             "signature_algorithm": sig_name,
             "signature_oid": sig_oid,
             "fingerprint_sha256": hashlib.sha256(der).hexdigest()}
    issuer = _render_name(tbs[idx + 1][1])
    if issuer:
        asset["issuer"] = issuer
    pos = idx + 2
    if pos < len(tbs) and tbs[pos][0] in (0x17, 0x18):
        parsed = _parse_time(tbs[pos][0], tbs[pos][1])
        if parsed:
            asset["this_update"] = parsed
        pos += 1
        if pos < len(tbs) and tbs[pos][0] in (0x17, 0x18):
            parsed = _parse_time(tbs[pos][0], tbs[pos][1])
            if parsed:
                asset["next_update"] = parsed
            pos += 1
    revoked = 0
    if pos < len(tbs) and tbs[pos][0] == 0x30:
        revoked = len(_children(tbs[pos][1]))
    asset["revoked_certificates"] = revoked
    return asset


def _dh_parameters_asset(der: bytes) -> dict:
    """PKCS#3 ``DH PARAMETERS``: SEQUENCE { p, g, privateValueLength? }.

    Finite-field DH parameters are classical key agreement by
    construction; the label plus two positive INTEGERs is the
    evidence. Exactly p and g (plus optional length), or rejected.
    """
    tag, content, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("DH parameters are not one SEQUENCE")
    parts = _children(content)
    if len(parts) not in (2, 3) \
            or any(t != 0x02 for t, _c in parts):
        raise ValueError("DH parameters need p, g INTEGERs")
    prime = int.from_bytes(parts[0][1], "big", signed=True)
    generator = int.from_bytes(parts[1][1], "big", signed=True)
    if prime <= 2 or generator <= 1:
        raise ValueError("DH prime/generator out of range")
    return {"algorithm": "DH", "oid": "1.2.840.113549.1.3.1",
            "quantum_vulnerable": True, "kind": "dh-parameters",
            "pem_label": "DH PARAMETERS",
            "prime_bits": prime.bit_length(),
            "key_bits": prime.bit_length()}


def _ec_parameters_asset(der: bytes) -> dict:
    """SEC 1 ``EC PARAMETERS``: named-curve OID or explicit SEQUENCE.

    A named curve in ``_CURVES`` is classical EC; an unmapped OID
    stays unknown (never guessed -- it is not assumed classical
    just for sitting in an EC PARAMETERS block). An explicit
    parameter SEQUENCE is classical EC by construction, curve
    unnamed.
    """
    tag, content, end = _read_tlv(der, 0)
    if end != len(der):
        raise ValueError("EC parameters are not one value")
    if tag == 0x06:
        curve_oid = _decode_oid(content)
        curve = _CURVES.get(curve_oid)
        if curve is None:
            return {"algorithm": f"unknown ({curve_oid})",
                    "oid": curve_oid, "quantum_vulnerable": None,
                    "kind": "ec-parameters",
                    "pem_label": "EC PARAMETERS",
                    "curve_oid": curve_oid}
        return {"algorithm": f"EC {curve}",
                "oid": "1.2.840.10045.2.1",
                "quantum_vulnerable": True, "kind": "ec-parameters",
                "pem_label": "EC PARAMETERS", "curve": curve,
                "curve_oid": curve_oid}
    if tag == 0x30:
        parts = _children(content)
        if not parts or parts[0][0] != 0x02:
            raise ValueError("explicit EC parameters malformed")
        return {"algorithm": "EC (explicit parameters)",
                "oid": "1.2.840.10045.2.1",
                "quantum_vulnerable": True, "kind": "ec-parameters",
                "pem_label": "EC PARAMETERS"}
    raise ValueError("EC parameters are neither OID nor SEQUENCE")


def _pkcs7_assets(der: bytes) -> list[dict]:
    """PKCS#7/CMS ``PKCS7`` ContentInfo (RFC 5652).

    The container is inventoried as its own asset (content type
    named, vulnerability unknown -- a container is not an
    algorithm) and, for signedData, every embedded certificate is
    inventoried as a certificate asset too, so a bundle-only tree
    no longer reads clean. Embedded CRLs ([1]) are counted, not
    parsed; signerInfos are not evaluated.
    """
    tag, content, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("PKCS7 is not one SEQUENCE")
    parts = _children(content)
    if not parts or parts[0][0] != 0x06:
        raise ValueError("PKCS7 without content-type OID")
    content_oid = _decode_oid(parts[0][1])
    content_type = _PKCS7_CONTENT_TYPES.get(content_oid, content_oid)
    container = {"algorithm": f"PKCS#7 {content_type}",
                 "oid": content_oid, "quantum_vulnerable": None,
                 "kind": "pkcs7", "pem_label": "PKCS7",
                 "content_type": content_type,
                 "fingerprint_sha256": hashlib.sha256(der).hexdigest()}
    assets = [container]
    if content_type != "signedData" or len(parts) < 2 \
            or parts[1][0] != 0xA0:
        return assets
    inner_tag, inner, inner_end = _read_tlv(parts[1][1], 0)
    if inner_tag != 0x30 or inner_end != len(parts[1][1]):
        raise ValueError("signedData is not one SEQUENCE")
    signed = _child_spans(inner)
    embedded = 0
    for child_tag, child_content, _raw in signed:
        if child_tag == 0xA0:  # certificates [0] IMPLICIT SET OF
            for cert_tag, _c, cert_raw in _child_spans(child_content):
                if cert_tag != 0x30:
                    continue  # attribute cert [2] etc.: not X.509
                try:
                    cert = _certificate_asset(cert_raw)
                except ValueError:
                    continue  # malformed embedded cert: never guessed
                cert["pem_label"] = "PKCS7"
                assets.append(cert)
                embedded += 1
        elif child_tag == 0xA1:  # crls [1] IMPLICIT SET OF
            container["embedded_crls"] = len(_children(child_content))
    container["embedded_certificates"] = embedded
    return assets


def inventory_text(text: str, source: str, now=None,
                   expiring_within_days: int = 30,
                   stats: dict | None = None) -> tuple[list[dict], int]:
    """Assets in one file's text; returns (assets, private_blocks_skipped).

    PEM blocks whose label has no parser, and handled-label blocks
    that fail to parse, are counted by label into ``stats`` (keys
    ``unhandled_pem_labels`` / ``malformed_pem_blocks``) when given,
    as are SSH lines of a known type that do not parse as that key
    (``malformed_ssh_lines``, by type), so absence is never
    mistaken for a clean tree. Labels are captured loosely
    (hyphens/lowercase/underscores) for counting; handled labels
    match exactly, so e.g. a lowercase ``certificate`` block is
    counted unhandled, not parsed. A block whose END label differs
    from its BEGIN label is counted malformed under the BEGIN
    label and never parsed.
    """
    assets: list[dict] = []
    private_skipped = 0

    def count(bucket: str, label: str) -> None:
        if stats is not None:
            counts = stats.setdefault(bucket, {})
            counts[label] = counts.get(label, 0) + 1

    def is_private_label(label: str) -> bool:
        # PRIVATE-KEY / private_key / RSA-PRIVATE-KEY variants are
        # private material too: counted, never parsed. Separators
        # and case are normalised for this check only; the label
        # as written is what gets counted elsewhere.
        return "PRIVATE KEY" in re.sub(r"[-_\s]+", " ", label).upper()

    for match in _PEM_RE.finditer(text):
        label, body = match.group(1).strip(), match.group(2)
        end_label = match.group(3).strip()
        if is_private_label(label) or is_private_label(end_label):
            private_skipped += 1
            continue
        if end_label != label:
            count("malformed_pem_blocks", label)
            continue
        if label not in ("CERTIFICATE", "PUBLIC KEY",
                         "TRUSTED CERTIFICATE", "RSA PUBLIC KEY",
                         "CERTIFICATE REQUEST",
                         "NEW CERTIFICATE REQUEST", "X509 CRL",
                         "DH PARAMETERS", "EC PARAMETERS", "PKCS7"):
            count("unhandled_pem_labels", label)
            continue
        try:
            der = base64.b64decode(re.sub(r"\s+", "", body), validate=True)
            if label == "CERTIFICATE":
                found = [_certificate_asset(der)]
            elif label == "TRUSTED CERTIFICATE":
                found = [_trusted_certificate_asset(der)]
            elif label == "RSA PUBLIC KEY":
                found = [_rsa_public_key_asset(der)]
            elif label in ("CERTIFICATE REQUEST",
                           "NEW CERTIFICATE REQUEST"):
                asset = _certificate_request_asset(der)
                asset["pem_label"] = label
                found = [asset]
            elif label == "X509 CRL":
                found = [_crl_asset(der)]
            elif label == "DH PARAMETERS":
                found = [_dh_parameters_asset(der)]
            elif label == "EC PARAMETERS":
                found = [_ec_parameters_asset(der)]
            elif label == "PKCS7":
                found = _pkcs7_assets(der)
            else:
                tag, content, _ = _read_tlv(der, 0)
                if tag != 0x30:
                    raise ValueError("public key is not a SEQUENCE")
                asset = _algorithm_of(content)
                asset["kind"] = "public-key"
                found = [asset]
        except (ValueError, binascii.Error, IndexError, OverflowError):
            # Malformed block: not an asset, never guessed -- but
            # counted, so it cannot pass for a clean tree either.
            count("malformed_pem_blocks", label)
            continue
        for asset in found:
            if now is not None and asset.get("kind") == "certificate":
                evaluate_validity(asset, now, expiring_within_days)
            asset["file"] = source
            assets.append(asset)
    for line in text.splitlines():
        key_type = "unknown"
        try:
            parsed = _parse_ssh_line(line)
            if parsed is None:
                continue
            key_type, blob_b64, context = parsed
            asset = _ssh_asset(key_type, blob_b64)
            if asset is None:
                # Known type + plausible blob that does not parse
                # as that key: malformed, counted by type so it
                # cannot pass for a clean tree either.
                count("malformed_ssh_lines", key_type)
                continue
            if context:
                _annotate_line_context(asset, context)
            if now is not None and asset.get("kind") == "ssh-certificate":
                evaluate_validity(asset, now, expiring_within_days)
        except (ValueError, OverflowError, IndexError,
                UnicodeDecodeError):
            # One malformed SSH line must not end the inventory
            # (issue #10 item 7); counted by type, never silent.
            # Assets already collected from this file stay.
            count("malformed_ssh_lines", key_type)
            continue
        asset["file"] = source
        assets.append(asset)
    return assets, private_skipped


_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
_DER_SUFFIXES = {".der", ".cer", ".crt", ".crl", ".p7b", ".p7c"}
_PKCS7_SUFFIXES = {".p7b", ".p7c"}


def _der_assets(raw: bytes, suffix: str) -> list[dict]:
    """Assets in one whole-file DER SEQUENCE, or [] (never a guess).

    Exact bytes first: a certificate's last signature byte may itself
    be a whitespace value (0x09/0x0A/0x20...), so blindly stripping
    would truncate real DER. Only if the exact bytes do not parse as
    one whole-file SEQUENCE are trailing-newline variants tried.

    Parser order is certificate, PKCS#7, CRL, SPKI, chosen so no
    shape is misread as another: a v1 certificate (serial INTEGER
    first in the TBSCertificate) also fits the CRL outer shape, so
    the certificate parser -- which requires an SPKI where a CRL
    carries thisUpdate/revokedCertificates -- must win first; a CRL
    never parses as a certificate (no SPKI at the certificate
    position) and a PKCS#7 ContentInfo starts with an OID, where
    certificate/CRL/SPKI all require a SEQUENCE first. A PKCS#10
    CSR fits the CRL outer shape but carries attributes [0] where
    RFC 5280 requires thisUpdate, so it is rejected, not read as a
    CRL. Private-key DER (PKCS#8: INTEGER first) matches none of
    the parsers and is never inventoried as an asset.

    A PKCS#7 container with an unrecognised content-type OID is
    accepted only on ``.p7b``/``.p7c`` names, where the suffix is
    the same evidence a ``PKCS7`` PEM label gives; on a generic
    ``.der`` name a bare ``SEQUENCE { OID, ... }`` (e.g. an
    AlgorithmIdentifier) must not be guessed into a container.

    Assets carry no ``pem_label``: a DER file has no PEM label, the
    same convention DER certificates/SPKIs already followed.
    """
    for data in dict.fromkeys((raw, raw.rstrip(b"\r\n"), raw.strip())):
        try:
            tag, content, end = _read_tlv(data, 0)
        except (ValueError, IndexError, OverflowError):
            continue
        if tag != 0x30 or end != len(data):
            continue
        try:
            return [_certificate_asset(data)]
        except (ValueError, IndexError, OverflowError):
            pass
        try:
            found = _pkcs7_assets(data)
            if suffix in _PKCS7_SUFFIXES or found[0]["content_type"] \
                    in _PKCS7_CONTENT_TYPES.values():
                for asset in found:
                    asset.pop("pem_label", None)
                return found
        except (ValueError, IndexError, OverflowError):
            pass
        try:
            asset = _crl_asset(data)
            asset.pop("pem_label", None)
            return [asset]
        except (ValueError, IndexError, OverflowError):
            pass
        try:
            asset = _algorithm_of(content)
            asset["kind"] = "public-key"
            return [asset]
        except (ValueError, IndexError, OverflowError):
            continue
    return []


_INCOMPLETE_COUNTERS = ("files_failed", "malformed_pem_blocks",
                        "malformed_der_files", "malformed_ssh_lines",
                        "malformed_krl_files",
                        "post_processing_failures",
                        "unhandled_pem_labels")


def exit_code_for_summary(summary: dict) -> tuple[int, bool, list, str]:
    """(exit_code, inventory_complete, incomplete_reasons, exit_reason).

    Exit-code contract (backlog #53, iteration 51): 0 = no
    quantum-vulnerable asset found AND the inventory is complete;
    1 = quantum-vulnerable assets found; 2 = nothing vulnerable
    found but the inventory is incomplete, so "clean" is unproven.
    Incomplete means any input was not evaluated or not classified:
    files_failed / malformed_pem_blocks / malformed_der_files /
    malformed_ssh_lines / malformed_krl_files /
    post_processing_failures / unhandled_pem_labels non-empty,
    a missing target, or assets
    whose quantum vulnerability is unknown (an unmapped OID could
    be classical; unknown is never read as clean). Private-key
    blocks skipped by design do NOT make the inventory incomplete
    -- they are counted in private_key_blocks_skipped and exit 0
    makes no claim about their algorithm. Expired/not-yet-valid
    certificates and invalid signatures are findings on evaluated
    assets, not incompleteness, and do not change the exit code
    (separate policy question, backlog). When vulnerable assets
    AND incompleteness coexist the code stays 1, exactly as before
    iteration 51, so consumers checking ``== 1`` keep working and
    ``!= 0`` consumers are safe either way; the incompleteness
    remains explicit in inventory_complete / incomplete_reasons /
    exit_reason. The only behaviour change is that trees which
    previously exited a false 0 now exit 2.
    """
    def count(value) -> int:
        if isinstance(value, dict):
            return sum(count(v) for v in value.values())
        if isinstance(value, (list, tuple)):
            return len(value)
        return int(value or 0)

    reasons = [name for name in _INCOMPLETE_COUNTERS
               if count(summary.get(name))]
    if summary.get("target_not_found"):
        reasons.append("target_not_found")
    # unknown_algorithm_assets excludes non-key assets whose
    # quantum_vulnerable=None means not-applicable (sshd-config,
    # ssh-krl); fall back to the raw unknown count for summaries
    # built elsewhere.
    if count(summary.get("unknown_algorithm_assets",
                         summary.get("unknown"))):
        reasons.append("unknown_assets")
    complete = not reasons
    if summary.get("quantum_vulnerable"):
        return (1, complete, reasons,
                "quantum_vulnerable_found" if complete else
                "quantum_vulnerable_found_and_inventory_incomplete")
    if not complete:
        return 2, False, reasons, "inventory_incomplete"
    return 0, True, reasons, "no_quantum_vulnerable_assets_found"


def inventory(root: str | Path, now=None,
              expiring_within_days: int = 30) -> dict:
    root = Path(root)
    moment = _coerce_now(now) if now is not None else datetime.now(timezone.utc)
    # Relative parts only (issue #10 item 1): p.parts includes the
    # root's parent folders, so inventorying a tree below a parent
    # named e.g. node_modules/ or venv/ used to read 0 files and
    # still exit 0. Skip dirs *inside* the tree are still skipped.
    paths = [root] if root.is_file() else sorted(
        p for p in root.rglob("*")
        if p.is_file() and not any(
            part in _SKIP_DIRS for part in p.relative_to(root).parts))
    assets: list[dict] = []
    texts: dict[str, str] = {}
    private_skipped = 0
    pem_stats: dict = {}
    malformed_der_files: dict[str, int] = {}
    malformed_krl_files: list[str] = []
    files_scanned = 0
    files_failed: list[str] = []
    # A missing target rglobs to zero files and used to exit a
    # false-clean 0 (a mistyped CI path read as an empty tree).
    target_not_found = not root.exists()
    for path in paths:
        source = (str(path.relative_to(root))
                  if root.is_dir() else path.name)
        try:
            try:
                raw = path.read_bytes()
            except OSError:
                # Unreadable is not evaluated: name it like any
                # other per-file failure, never skip silently.
                files_failed.append(source)
                continue
            if _looks_like_krl(raw, path.name):
                files_scanned += 1
                krl = parse_krl(raw)
                if krl:
                    krl["file"] = source
                    assets.append(krl)
                else:
                    # KRL evidence but no parse (backlog #55): name
                    # it in the summary so its unknown revocations
                    # cannot pass for a clean, complete inventory.
                    malformed_krl_files.append(source)
                continue
            suffix = path.suffix.lower()
            if suffix in _DER_SUFFIXES:
                # A DER-named file is always tried as DER, even
                # when its first 4096 bytes hold no NUL (a small
                # CRL/PKCS#7/SPKI may have none) -- the NUL test
                # alone would route it to the text path and lose
                # it silently.
                files_scanned += 1
                found_der = _der_assets(raw, suffix)
                if found_der:
                    for asset in found_der:
                        if asset.get("kind") == "certificate":
                            evaluate_validity(
                                asset, moment, expiring_within_days)
                        asset["file"] = source
                        assets.append(asset)
                    continue
                if b"\x00" in raw[:4096]:
                    # Binary DER-named file that parses as nothing
                    # inventoried (incl. private-key DER, which is
                    # never parsed): counted per suffix, not silent.
                    malformed_der_files[suffix] = \
                        malformed_der_files.get(suffix, 0) + 1
                    continue
                # No DER parse and no binary marker: PEM text in a
                # DER-named file (.crt/.cer/.crl/.p7b holding PEM)
                # still goes through the text path below. If that
                # recognises nothing at all, the file is counted
                # malformed after the text pass.
                recognised_before = (
                    len(assets), private_skipped,
                    sum(sum(c.values()) for c in pem_stats.values()))
            elif b"\x00" in raw[:4096]:
                continue  # binary, and not a DER-named file: out of scope
            else:
                recognised_before = None
            if suffix not in _DER_SUFFIXES:
                files_scanned += 1
            text = raw.decode("utf-8", "ignore")
            texts[source] = text
            found, skipped = inventory_text(
                text, source, now=moment,
                expiring_within_days=expiring_within_days, stats=pem_stats)
            assets.extend(found)
            sshd_cfg = parse_sshd_config(text, source)
            if sshd_cfg is not None:
                assets.append(sshd_cfg)
            private_skipped += skipped
            if path.name.lower() in _KRL_BASENAMES and not found \
                    and not skipped and any(
                        line.strip() and not line.lstrip().startswith("#")
                        for line in text.splitlines()):
                # Text revoked_keys that is neither a plain public-key
                # list (sshd RevokedKeys accepts that form, inventoried
                # above) nor comments/empty: a revoked list that
                # recognises nothing must not pass silently either.
                malformed_krl_files.append(source)
            if recognised_before is not None and recognised_before == (
                    len(assets), private_skipped,
                    sum(sum(c.values()) for c in pem_stats.values())):
                malformed_der_files[suffix] = \
                    malformed_der_files.get(suffix, 0) + 1
        except (ValueError, OverflowError, IndexError,
                UnicodeDecodeError):
            # One bad file must not end the whole inventory
            # (issue #10 item 7). Per-asset guards above keep
            # partial results for the common cases; a failure
            # outside them can still lose this file's assets,
            # so the file is named in the summary and the gap
            # is never silent.
            files_failed.append(source)
    post_processing_failures: list[str] = []
    for stage_name, stage in (
            ("link_chains", lambda: link_chains(assets)),
            ("check_revocation",
             lambda: check_revocation(
                 assets, malformed_krl_files=len(malformed_krl_files))),
            ("match_trust_lines",
             lambda: match_trust_lines(assets, now=moment)),
            ("match_sshd_config",
             lambda: match_sshd_config(assets, texts))):
        try:
            stage()
        except (ValueError, OverflowError, IndexError, KeyError,
                UnicodeDecodeError):
            # A cross-asset stage choking on one asset must not
            # lose the whole report; the stage is named in the
            # summary and its annotations may be partial.
            post_processing_failures.append(stage_name)
    # Strip internal bitmap integers from the serialized report;
    # matching above already used them exactly.
    assets = [_public_krl(a) if a.get("kind") == "ssh-krl" else a
              for a in assets]
    vulnerable = sum(1 for a in assets if a["quantum_vulnerable"] is True)
    pqc = sum(1 for a in assets if a["quantum_vulnerable"] is False)
    unknown = sum(1 for a in assets if a["quantum_vulnerable"] is None)
    report = {
        "target": str(root),
        "evaluated_at": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expiring_within_days": expiring_within_days,
        "files_scanned": files_scanned,
        "assets": assets,
        "summary": {"total": len(assets), "quantum_vulnerable": vulnerable,
                    "post_quantum": pqc, "unknown": unknown,
                    "unknown_algorithm_assets": sum(
                        1 for a in assets
                        if a["quantum_vulnerable"] is None
                        and a.get("kind") not in
                        ("sshd-config", "ssh-krl")),
                    "private_key_blocks_skipped": private_skipped,
                    "certificates_expired": sum(
                        1 for a in assets
                        if a.get("kind") == "certificate"
                        and a.get("validity_status") == "expired"),
                    "certificates_expiring": sum(
                        1 for a in assets
                        if a.get("kind") == "certificate"
                        and a.get("validity_status") == "expiring"),
                    "certificates_not_yet_valid": sum(
                        1 for a in assets
                        if a.get("kind") == "certificate"
                        and a.get("validity_status") == "not_yet_valid"),
                    "certificates_self_issued": sum(
                        1 for a in assets
                        if a.get("chain_status") == "self_issued"),
                    "certificates_self_signed": sum(
                        1 for a in assets
                        if a.get("chain_status") == "self_signed"),
                    "certificates_signature_verified": sum(
                        1 for a in assets
                        if a.get("kind") == "certificate"
                        and a.get("signature_status") == "verified"),
                    "certificates_signature_invalid": sum(
                        1 for a in assets
                        if a.get("kind") == "certificate"
                        and a.get("signature_status") == "invalid"),
                    "certificates_signature_unverifiable": sum(
                        1 for a in assets
                        if a.get("kind") == "certificate"
                        and a.get("signature_status") == "unverifiable_here"),
                    "certificates_signature_not_checked": sum(
                        1 for a in assets
                        if a.get("kind") == "certificate"
                        and a.get("signature_status") == "not_checked"),
                    "certificates_linked": sum(
                        1 for a in assets
                        if a.get("chain_status") == "linked"),
                    "certificates_orphan": sum(
                        1 for a in assets
                        if a.get("chain_status") == "orphan"),
                    "certificates_ambiguous_issuer": sum(
                        1 for a in assets
                        if a.get("chain_status") == "ambiguous"),
                    "certificates_ca": sum(
                        1 for a in assets if a.get("is_ca") is True),
                    "certificates_not_ca": sum(
                        1 for a in assets if a.get("is_ca") is False),
                    "certificates_basic_constraints_absent": sum(
                        1 for a in assets
                        if a.get("basic_constraints_status") == "absent"),
                    "certificates_basic_constraints_malformed": sum(
                        1 for a in assets
                        if a.get("basic_constraints_status") == "malformed"),
                    "certificates_key_usage_malformed": sum(
                        1 for a in assets
                        if a.get("key_usage_status") == "malformed"),
                    "certificates_issuer_constraint_violated": sum(
                        1 for a in assets
                        if a.get("issuer_constraint_status") == "violated"),
                    "certificates_issuer_constraint_unknown": sum(
                        1 for a in assets
                        if a.get("issuer_constraint_status") == "unknown"),
                    "certificates_path_len_exceeded": sum(
                        1 for a in assets
                        if a.get("path_len_exceeded") is True),
                    "ssh_certificates": sum(
                        1 for a in assets
                        if a.get("kind") == "ssh-certificate"),
                    "ssh_certificates_expired": sum(
                        1 for a in assets
                        if a.get("kind") == "ssh-certificate"
                        and a.get("validity_status") == "expired"),
                    "ssh_certificates_expiring": sum(
                        1 for a in assets
                        if a.get("kind") == "ssh-certificate"
                        and a.get("validity_status") == "expiring"),
                    "ssh_certificates_not_yet_valid": sum(
                        1 for a in assets
                        if a.get("kind") == "ssh-certificate"
                        and a.get("validity_status")
                        == "not_yet_valid"),
                    "ssh_certificates_signature_verified": sum(
                        1 for a in assets
                        if a.get("kind") == "ssh-certificate"
                        and a.get("signature_status") == "verified"),
                    "ssh_certificates_signature_invalid": sum(
                        1 for a in assets
                        if a.get("kind") == "ssh-certificate"
                        and a.get("signature_status") == "invalid"),
                    "ssh_certificates_unknown_critical_options": sum(
                        1 for a in assets
                        if a.get("unknown_critical_options")),
                    "ssh_krls": sum(
                        1 for a in assets
                        if a.get("kind") == "ssh-krl"),
                    "ssh_assets_revoked": sum(
                        1 for a in assets
                        if a.get("revocation_status") == "revoked"),
                    "ssh_assets_not_revoked_by_inventoried_krl": sum(
                        1 for a in assets
                        if a.get("revocation_status") ==
                        "not_revoked_by_inventoried_krl"),
                    "ssh_assets_revocation_not_checked": sum(
                        1 for a in assets
                        if a.get("revocation_status") == "not_checked"),
                    "ssh_assets_revocation_check_incomplete": sum(
                        1 for a in assets
                        if a.get("revocation_check_incomplete")),
                    "ssh_trust_lines": sum(
                        1 for a in assets
                        if a.get("cert_authority_line")),
                    "ssh_revoked_marker_lines": sum(
                        1 for a in assets if a.get("revoked_marker")),
                    "ssh_certificates_trusted": sum(
                        1 for a in assets
                        if a.get("trust_status") == "trusted"),
                    "ssh_certificates_trusted_but_blocked": sum(
                        1 for a in assets
                        if a.get("trust_status") == "trusted_but_blocked"),
                    "ssh_certificates_ca_present_not_accepting": sum(
                        1 for a in assets
                        if a.get("trust_status")
                        == "ca_present_not_accepting"),
                    "ssh_certificates_no_ca_line_in_tree": sum(
                        1 for a in assets
                        if a.get("trust_status") == "no_ca_line_in_tree"),
                    "sshd_configs": sum(
                        1 for a in assets
                        if a.get("kind") == "sshd-config"),
                    "ssh_certificates_trusted_via_sshd_config": sum(
                        1 for a in assets
                        if a.get("sshd_trust_status")
                        == "trusted_via_sshd_config"),
                    "ssh_certificates_sshd_trusted_but_blocked": sum(
                        1 for a in assets
                        if a.get("sshd_trust_status")
                        == "trusted_but_blocked"),
                    "trusted_certificates": sum(
                        1 for a in assets
                        if a.get("pem_label") == "TRUSTED CERTIFICATE"),
                    "rsa_public_keys": sum(
                        1 for a in assets
                        if a.get("pem_label") == "RSA PUBLIC KEY"),
                    "certificate_requests": sum(
                        1 for a in assets
                        if a.get("kind") == "certificate-request"),
                    "certificate_revocation_lists": sum(
                        1 for a in assets
                        if a.get("kind") == "certificate-revocation-list"),
                    "dh_parameters": sum(
                        1 for a in assets
                        if a.get("kind") == "dh-parameters"),
                    "ec_parameters": sum(
                        1 for a in assets
                        if a.get("kind") == "ec-parameters"),
                    "pkcs7_containers": sum(
                        1 for a in assets if a.get("kind") == "pkcs7"),
                    "unhandled_pem_labels":
                        pem_stats.get("unhandled_pem_labels", {}),
                    "malformed_pem_blocks":
                        pem_stats.get("malformed_pem_blocks", {}),
                    "malformed_der_files": malformed_der_files,
                    "malformed_krl_files": malformed_krl_files,
                    "malformed_ssh_lines":
                        pem_stats.get("malformed_ssh_lines", {}),
                    "files_failed": files_failed,
                    "target_not_found": target_not_found,
                    "post_processing_failures":
                        post_processing_failures},
        "caveat": "Algorithm/name/validity/SAN inventory: expiry is "
                  "evaluated against evaluated_at, issuer linkage is by "
                  "name/key-identifier match within this inventory, and "
                  "signatures are verified in pure Python where stdlib "
                  "allows (RSA/ECDSA/Ed25519/DSA; self_signed means the "
                  "signature verified, self_issued means it did not or "
                  "could not be checked here). A verified signature is "
                  "not chain validation: no trust anchor, "
                  "name-constraint, policy or revocation check; "
                  "basicConstraints/keyUsage of a signature-verified "
                  "issuer are flagged (issuer_constraint_status, "
                  "path_len_exceeded), absent basicConstraints is "
                  "unknown, never assumed CA, and "
                  "presence in a tree does not prove a key is in use. "
                  "OpenSSH certificates are parsed with principals, "
                  "validity, critical options and CA signature status; "
                  "a verified SSH CA signature is internal "
                  "consistency, not CA trust. "
                  "OpenSSH KRLs in the tree are parsed and SSH "
                  "keys/certificates cross-checked against them "
                  "(revocation_status); not_revoked_by_inventoried_krl "
                  "means only these KRLs were checked, and a KRL "
                  "signature section is flagged, never verified. "
                  "A file with KRL evidence (SSHKRL magic or a "
                  "magic-shaped prefix, a .krl suffix, or a binary "
                  "revoked_keys name) that does not parse is named "
                  "in malformed_krl_files, makes the inventory "
                  "incomplete, and flags SSH assets not proven "
                  "revoked revocation_check_incomplete, since its "
                  "revocations are unknown; a text revoked_keys "
                  "file is inventoried as text (sshd RevokedKeys "
                  "also accepts a plain public-key list). "
                  "SSH certificates are matched to cert-authority "
                  "trust lines in this tree only (trust_status); "
                  "no_ca_line_in_tree says nothing about system "
                  "known_hosts; sshd_config trust-store references "
                  "in this tree are inventoried separately "
                  "(sshd_trust_status, unresolved paths reported, "
                  "AuthorizedPrincipalsCommand never executed, "
                  "empty-principals certificates not permitted via "
                  "TrustedUserCAKeys), and a "
                  "zero-length principals field is valid for any "
                  "principal of the certificate type. "
                  "TRUSTED CERTIFICATE blocks are inventoried as "
                  "certificates with the OpenSSL auxiliary trust "
                  "settings recorded present, never evaluated; "
                  "RSA PUBLIC KEY (PKCS#1) and CERTIFICATE REQUEST "
                  "(PKCS#10, subject key or classical proof-of-"
                  "possession signature counts vulnerable, CSR "
                  "signature not verified here) blocks are "
                  "inventoried too, as are X509 CRL blocks "
                  "(signature algorithm decides, CRL signature not "
                  "verified here; the inner tbsCertList.signature "
                  "must equal the outer signatureAlgorithm as a "
                  "whole AlgorithmIdentifier including parameters, "
                  "RFC 5280 5.1.1.2, or the CRL is counted "
                  "malformed, never classified by the outer OID "
                  "alone), DH/EC PARAMETERS blocks (unmapped "
                  "EC curve OID stays unknown) and PKCS7 containers "
                  "(embedded signedData certificates inventoried as "
                  "certificates, embedded CRLs counted not parsed, "
                  "signerInfos not evaluated). DER-binary "
                  ".der/.cer/.crt/.crl/.p7b/.p7c files are "
                  "inventoried by the same structural parsers "
                  "(certificate, PKCS#7 container with embedded "
                  "certificates, CRL, SPKI; no pem_label is "
                  "invented for a DER file), PEM text in a "
                  "DER-named file still goes through the text "
                  "path, and a DER-named file that parses as "
                  "nothing recognised -- including private-key "
                  "DER, which is never parsed -- is counted per "
                  "suffix in malformed_der_files. PEM labels "
                  "without a parser (hyphenated/lowercase/"
                  "underscore labels included; handled labels "
                  "match exactly) and malformed handled-label "
                  "blocks (including END label differing from "
                  "BEGIN) are counted by label in the summary "
                  "(unhandled_pem_labels / malformed_pem_blocks), "
                  "never silently dropped. SSH certificate/KRL "
                  "epochs outside the representable calendar range "
                  "are kept as raw epochs with a note and no "
                  "invented date; validity is still compared "
                  "exactly. One malformed SSH line, file or "
                  "cross-asset stage cannot end the inventory: "
                  "each is counted/named in the summary "
                  "(malformed_ssh_lines / files_failed / "
                  "post_processing_failures), and annotations "
                  "from a failed stage may be partial. "
                  "Private-key blocks are counted, never parsed. "
                  "Exit code: 0 only when no quantum-vulnerable "
                  "asset was found and the inventory is complete "
                  "(summary.inventory_complete); 1 when vulnerable "
                  "assets were found (even if also incomplete); 2 "
                  "when nothing vulnerable was found but inputs "
                  "were malformed/unhandled/failed or assets are "
                  "unknown, so clean is unproven "
                  "(summary.incomplete_reasons / exit_reason). "
                  "Exit 0 makes no claim about skipped private-key "
                  "blocks, and expired/invalid findings on "
                  "evaluated assets do not change the code.",
    }
    code, complete, reasons, reason = exit_code_for_summary(
        report["summary"])
    report["summary"].update(
        {"inventory_complete": complete,
         "incomplete_reasons": reasons,
         "exit_code": code, "exit_reason": reason})
    return report


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    class _Parser(argparse.ArgumentParser):
        # Usage errors exit 3 (operational), not argparse's 2,
        # which here means incomplete inventory.
        def error(self, message):
            self.print_usage(sys.stderr)
            self.exit(3, f"{self.prog}: error: {message}\n")

    p = _Parser(
        description="Inventory X.509/SSH public-key assets and classify "
                    "them quantum-vulnerable vs post-quantum.")
    p.add_argument("target", help="File or directory to inventory")
    p.add_argument("--json", dest="json_out", help="Write JSON report here")
    p.add_argument("--now", help="Evaluate expiry at this ISO-8601 "
                   "instant (default: current UTC time)")
    p.add_argument("--expiring-within-days", type=int, default=30,
                   help="Flag certificates expiring within N days (30)")
    p.add_argument("--cbom", dest="cbom_out",
                   help="Write CycloneDX 1.6 CBOM (certificate/key assets) here")
    args = p.parse_args(argv)
    try:
        report = inventory(args.target, now=args.now,
                           expiring_within_days=args.expiring_within_days)
        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(report, indent=2), encoding="utf-8")
        if args.cbom_out:
            from .cbom import inventory_to_cbom

            Path(args.cbom_out).write_text(
                json.dumps(inventory_to_cbom(report), indent=2),
                encoding="utf-8")
    except (OSError, ValueError) as exc:
        # Operational error (bad --now, unwritable output): exit 3,
        # never a traceback exiting 1 that reads as "vulnerable".
        print(f"error: {exc}", file=sys.stderr)
        return 3
    print(json.dumps({"files_scanned": report["files_scanned"],
                      **report["summary"]}, indent=2))
    summary = report["summary"]
    print(f"exit_code={summary['exit_code']} "
          f"exit_reason={summary['exit_reason']} "
          f"inventory_complete={summary['inventory_complete']}"
          + (f" incomplete_reasons="
             f"{','.join(summary['incomplete_reasons'])}"
             if summary["incomplete_reasons"] else ""))
    for asset in report["assets"]:
        flag = {True: "VULNERABLE", False: "PQC", None: "UNKNOWN"}[
            asset["quantum_vulnerable"]]
        validity = asset.get("validity_status", "")
        chain = asset.get("chain_status", "")
        signature = asset.get("signature_status", "")
        ca = ("CA" if asset.get("is_ca") is True else
              "not-CA" if asset.get("is_ca") is False else
              asset.get("basic_constraints_status", ""))
        constraint = asset.get("issuer_constraint_status", "")
        revocation = asset.get("revocation_status", "")
        trust = asset.get("trust_status", "")
        print(f"{flag:10} {asset['algorithm']:28} {asset['kind']:15} "
              f"{validity:14} {chain:12} {signature:18} {ca:9} "
              f"{constraint:12} {revocation:34} {trust:28} "
              f"{asset['file']}")
    return report["summary"]["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
