"""TLS endpoint key-exchange check (stdlib only, wire-level probe).

Python's ``ssl`` module does not expose the negotiated key-exchange group,
and older OpenSSL (e.g. 3.0) cannot offer ML-KEM hybrid groups at all, so
this probe speaks just enough TLS 1.3 on a raw socket to learn what a
server selects:

* The first ClientHello lists ``X25519MLKEM768`` (IANA 0x11EC) first in
  ``supported_groups`` but sends a ``key_share`` only for classical X25519.
* A hybrid-capable server that prefers the hybrid group must then answer
  with a HelloRetryRequest naming 0x11EC (it cannot proceed without a
  hybrid key share). That is positive proof of hybrid support/preference.
* A classical server answers with a ServerHello whose ``key_share``
  extension names the group it actually selected (e.g. X25519, 0x001D).

That first probe alone has a false negative (issue #10 item 5): some
servers prefer the group whose ``key_share`` they actually received
over ``supported_groups`` order (see
draft-davidben-tls-key-share-prediction-00), so a hybrid-capable
server can answer X25519 simply because X25519 is the share it was
sent. So when the first probe does not select/request a standardized
hybrid (and does not alert), a second probe runs on a new connection
with a hybrid-only ClientHello: TLS 1.3 only in
``supported_versions``, only the RFC 10024 hybrids in
``supported_groups``, and a ``key_share`` extension with an empty
``client_shares`` vector (RFC 8446 section 4.2.8: the client asks the
server to name its group via HelloRetryRequest). A HelloRetryRequest
(or, impossibly without a client share, a ServerHello) naming a
standardized hybrid then proves support that the first probe's
classical share had masked: ``hybrid_support`` is
``supported_not_selected`` -- the server supports hybrid but preferred
the classical share it was sent, so a client that sends a hybrid key
share should negotiate hybrid; the first session itself was not
hybrid, and ``group``/``post_quantum_hybrid`` keep describing the
first probe's selection.

Neither probe completes the handshake or sends application data; each
reads one server record and closes. They therefore prove what the
server selects/supports when offered hybrid first, not what any
particular browser session negotiated, and they say nothing about
certificate signatures (which remain classical ECDSA/RSA in current
deployments).

Exit codes: 0 = standardized ML-KEM hybrid group (0x11EB/0x11EC/0x11ED)
selected/requested on the first probe OR proven supported but not
selected by the second probe (``hybrid_support`` in the JSON says
which), 1 = classical, pre-standard Kyber draft hybrid
(0x6399/0x639A), or undetermined group with no proven hybrid support,
2 = probe error (DNS/connect/alert/parse). Pre-standard draft hybrids
are reported via ``pre_standard_hybrid``/``group_status`` and never
counted as the standardized verdict.

Networks that only allow egress through an HTTP proxy are supported:
when ``https_proxy``/``HTTPS_PROXY`` is set (and the host is not in
``no_proxy``/``NO_PROXY``) the probe tunnels through an HTTP CONNECT
proxy, like curl. Proxy credentials from the environment are used for
the CONNECT request only and are never printed or included in results.

``--verify-peer`` (backlog #42) answers the question iteration 39 had
to falsify by hand: is the far end of the tunnel the origin, or an
intercepting proxy terminating TLS itself? It completes full
handshakes on separate connections (no application data) and checks
the peer leaf certificate (SAN vs host, validity window vs the CA/B
Forum public maximum, chain vs the system trust store -- which
includes locally installed roots, so a pass does not prove origin).
Through a proxy it also handshakes a random ``.invalid`` control host
(RFC 2606/6761: guaranteed never to resolve): if that completes, some
terminator minted an answer for a name that cannot exist, which
*proves* interception. A failed control proves nothing (a proxy may
block reserved names selectively). The group verdict is unchanged;
only the origin claim and, when interception is proven, the exit code
(exit 1 even for a hybrid group) reflect the terminator verdict.
"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import secrets
import socket
import ssl
import struct
import sys
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

from .hybrid import x25519_keypair
from .key_inventory import parse_certificate_der

# IANA TLS Supported Groups registry values.
GROUPS = {
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x639A: "SecP256r1Kyber768Draft00",
    0x001D: "x25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
}
# Standardized ML-KEM hybrid groups (RFC 10024).
HYBRID_GROUPS = {0x11EB, 0x11EC, 0x11ED}
# Pre-standard Kyber draft hybrids: post-quantum in intent, but NOT the
# standardized ML-KEM groups. A server selecting one is not counted as a
# standardized hybrid verdict.
PRE_STANDARD_HYBRID_GROUPS = {0x6399, 0x639A}
# Pure ML-KEM groups (draft-ietf-tls-mlkem, RFC Editor queue,
# Recommended N): post-quantum but not hybrid. Labelled if seen,
# deliberately NOT offered, so a server cannot select one over a
# hybrid and muddy the hybrid verdict.
PURE_MLKEM_GROUPS = {0x0200, 0x0201, 0x0202}
# Offer all three RFC 10024 hybrids (X25519MLKEM768 first, the only
# Recommended-Y group) before classical fallbacks, so a FIPS-only
# server supporting only the NIST-curve hybrids is not a false
# negative.
OFFERED_GROUPS = [0x11EC, 0x11EB, 0x11ED, 0x001D, 0x0017, 0x0018]
# Second-probe offer (issue #10 item 5): standardized hybrids only, so
# a server that supports one cannot fall back to a classical group and
# must either name a hybrid (HelloRetryRequest) or refuse.
HYBRID_ONLY_GROUPS = [0x11EC, 0x11EB, 0x11ED]

# RFC 8446 section 4.1.3: HelloRetryRequest is a ServerHello whose
# random is the fixed value SHA-256("HelloRetryRequest"). Iteration 37
# live validation caught a one-byte typo here (0x4A for 0x7A) that the
# synthetic tests could not see because they built records from this
# same constant; the regression test now derives it independently.
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(body)) + body


def build_client_hello(hostname: str, groups=None, key_share: str = "x25519",
                       supported_versions=(0x0304, 0x0303)) -> bytes:
    """One TLS record containing a TLS 1.3 ClientHello (hybrid offered).

    Defaults are the first probe exactly as before iteration 47:
    ``OFFERED_GROUPS`` (hybrid first, classical fallbacks after), a
    ``key_share`` for classical X25519 only, and TLS 1.3 + 1.2 in
    ``supported_versions``. ``key_share="empty"`` sends the extension
    with an empty ``client_shares`` vector instead (RFC 8446
    section 4.2.8), asking the server to name its group via
    HelloRetryRequest; combined with hybrid-only ``groups`` and
    TLS 1.3-only ``supported_versions`` that is the second probe.
    """
    if groups is None:
        groups = OFFERED_GROUPS
    if key_share == "x25519":
        _, x25519_public = x25519_keypair()
        # key_share: X25519 only -- deliberately no hybrid share, so a
        # hybrid-preferring server must reveal itself via
        # HelloRetryRequest.
        key_share_ext = _ext(51, struct.pack(">H", 2 + 2 + 32)
                             + struct.pack(">HH", 0x001D, 32)
                             + x25519_public)
    elif key_share == "empty":
        # key_share with empty client_shares: no share to prefer, so
        # the server must request the group it wants (or refuse).
        key_share_ext = _ext(51, struct.pack(">H", 0))
    else:
        raise ValueError(f"unknown key_share mode {key_share!r}")
    host = hostname.encode("idna")
    extensions = b"".join([
        # server_name (SNI)
        _ext(0, struct.pack(">H", len(host) + 3) + b"\x00"
             + struct.pack(">H", len(host)) + host),
        # supported_groups, in the caller's preference order
        _ext(10, struct.pack(">H", 2 * len(groups))
             + b"".join(struct.pack(">H", g) for g in groups)),
        # ec_point_formats: uncompressed only
        _ext(11, b"\x01\x00"),
        # signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256,
        # rsa_pkcs1_sha256, ecdsa_secp384r1_sha384, ed25519
        _ext(13, struct.pack(">H", 10)
             + bytes.fromhex("04030804040105030807")),
        # supported_versions, in the caller's preference order
        _ext(43, bytes([2 * len(supported_versions)])
             + b"".join(struct.pack(">H", v)
                        for v in supported_versions)),
        # psk_key_exchange_modes: psk_dhe_ke
        _ext(45, b"\x01\x01"),
        key_share_ext,
    ])
    body = (
        b"\x03\x03"                       # legacy_version TLS 1.2
        + secrets.token_bytes(32)         # random
        + b"\x20" + secrets.token_bytes(32)  # legacy_session_id
        + struct.pack(">H", 10)
        + bytes.fromhex("130113021303c02fc030")  # cipher suites
        + b"\x01\x00"                     # compression: null only
        + struct.pack(">H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def build_hybrid_only_client_hello(hostname: str) -> bytes:
    """Second-probe ClientHello: hybrid-only, empty key_share.

    TLS 1.3 only (a TLS 1.2 answer to the first probe cannot settle
    hybrid support, since hybrids are TLS 1.3 groups), only the
    RFC 10024 hybrids in ``supported_groups``, and no key share for a
    key-share-preferring server to latch onto.
    """
    return build_client_hello(hostname, groups=HYBRID_ONLY_GROUPS,
                              key_share="empty",
                              supported_versions=(0x0304,))


def parse_server_record(record: bytes) -> dict:
    """Parse the first server record into a group verdict dict."""
    if len(record) < 5:
        raise ValueError("record too short")
    content_type, _version, length = struct.unpack(">BHH", record[:5])
    payload = record[5:5 + length]
    if len(payload) < length:
        raise ValueError("truncated record")
    if content_type == 21:  # alert
        if len(payload) < 2:
            raise ValueError("truncated alert")
        level, description = payload[0], payload[1]
        return {"outcome": "alert", "alert_level": level,
                "alert_description": description, "group": None,
                "post_quantum_hybrid": False}
    if content_type != 22 or not payload or payload[0] != 2:
        raise ValueError(f"unexpected first record type {content_type}")
    hs_len = int.from_bytes(payload[1:4], "big")
    body = payload[4:4 + hs_len]
    if len(body) < hs_len or len(body) < 38:
        raise ValueError("truncated ServerHello")
    random = body[2:34]
    pos = 34
    session_id_len = body[pos]
    pos += 1 + session_id_len
    cipher_suite = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 3  # cipher suite + compression method
    result = {
        "outcome": "hello_retry_request" if random == HRR_RANDOM
                   else "server_hello",
        "cipher_suite": f"0x{cipher_suite:04x}",
        "tls_version": "1.2-or-below (legacy)",
        "group": None,
        "group_codepoint": None,
        "server_share_bytes": None,
        "post_quantum_hybrid": False,
        "pre_standard_hybrid": False,
        "group_status": None,
    }
    if pos + 2 > len(body):
        return result  # TLS 1.2 ServerHello without extensions
    ext_total = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    end = min(len(body), pos + ext_total)
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack(">HH", body[pos:pos + 4])
        ext_body = body[pos + 4:pos + 4 + ext_len]
        if len(ext_body) < ext_len:
            raise ValueError("truncated extension")
        if ext_type == 43 and ext_len == 2:  # supported_versions
            version = struct.unpack(">H", ext_body)[0]
            result["tls_version"] = {0x0304: "1.3", 0x0303: "1.2"}.get(
                version, f"0x{version:04x}")
        elif ext_type == 51 and ext_len >= 2:  # key_share
            group = struct.unpack(">H", ext_body[:2])[0]
            result["group_codepoint"] = f"0x{group:04x}"
            result["group"] = GROUPS.get(group, f"unknown-0x{group:04x}")
            result["post_quantum_hybrid"] = group in HYBRID_GROUPS
            result["pre_standard_hybrid"] = group in PRE_STANDARD_HYBRID_GROUPS
            result["group_status"] = (
                "standardized-mlkem-hybrid" if group in HYBRID_GROUPS else
                "pre-standard-kyber-draft-hybrid (not ML-KEM; migrate to "
                "0x11EC X25519MLKEM768)" if group in PRE_STANDARD_HYBRID_GROUPS
                else "pure-mlkem (draft-ietf-tls-mlkem, RFC Editor queue, "
                "Recommended N; post-quantum but not hybrid)"
                if group in PURE_MLKEM_GROUPS
                else "classical")
            if ext_len >= 4:  # ServerHello form carries the share itself
                result["server_share_bytes"] = struct.unpack(
                    ">H", ext_body[2:4])[0]
        pos += 4 + ext_len
    return result


def _no_proxy_match(hostname: str, no_proxy: str) -> bool:
    """curl-style NO_PROXY match: ``*``, exact host, or domain suffix."""
    host = hostname.lower().rstrip(".")
    for entry in no_proxy.split(","):
        entry = entry.strip().lower().rstrip(".")
        if not entry:
            continue
        if entry == "*":
            return True
        entry = entry.lstrip(".")
        # strip an optional :port from the entry
        if ":" in entry and not entry.startswith("["):
            entry = entry.rsplit(":", 1)[0]
        if host == entry or host.endswith("." + entry):
            return True
    return False


def proxy_from_env(hostname: str, environ=None) -> dict | None:
    """HTTP CONNECT proxy for hostname from the environment, or None.

    Reads https_proxy/HTTPS_PROXY and no_proxy/NO_PROXY. The returned
    dict may carry credentials; callers must never print or log it.
    """
    env = os.environ if environ is None else environ
    raw = env.get("https_proxy") or env.get("HTTPS_PROXY")
    if not raw:
        return None
    no_proxy = env.get("no_proxy") or env.get("NO_PROXY") or ""
    if _no_proxy_match(hostname, no_proxy):
        return None
    parts = urlsplit(raw if "://" in raw else "http://" + raw)
    if parts.scheme != "http" or not parts.hostname:
        raise ValueError(
            f"unsupported proxy scheme {parts.scheme!r}: only http:// "
            "CONNECT proxies are supported")
    return {
        "host": parts.hostname,
        "port": parts.port or 8080,
        "username": unquote(parts.username) if parts.username else None,
        "password": unquote(parts.password) if parts.password else None,
    }


def connect_via_proxy(proxy: dict, hostname: str, port: int,
                      timeout: float = 10.0):
    """Open a CONNECT tunnel; return (socket, leftover_bytes).

    Leftover bytes are anything the proxy sent after the response
    headers in the same read; they belong to the tunneled stream and
    must be consumed before further recv() data. Error messages carry
    the proxy status only, never credentials.
    """
    sock = socket.create_connection((proxy["host"], proxy["port"]),
                                    timeout=timeout)
    try:
        sock.settimeout(timeout)
        authority = f"{hostname}:{port}"
        lines = [f"CONNECT {authority} HTTP/1.1",
                 f"Host: {authority}",
                 "Proxy-Connection: Keep-Alive"]
        if proxy.get("username") is not None:
            token = base64.b64encode(
                f"{proxy['username']}:{proxy.get('password') or ''}"
                .encode()).decode()
            lines.append(f"Proxy-Authorization: Basic {token}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            if len(buf) > 65536:
                raise ConnectionError("proxy response headers too large")
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("proxy closed during CONNECT")
            buf += chunk
        head, leftover = buf.split(b"\r\n\r\n", 1)
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        fields = status_line.split(" ", 2)
        status = int(fields[1]) if len(fields) > 1 and fields[1].isdigit() \
            else None
        if status != 200:
            raise ConnectionError(
                f"proxy CONNECT failed with status {status}")
        return sock, leftover
    except BaseException:
        sock.close()
        raise


# CA/B Forum Baseline Requirements section 6.3.2 maximum validity for
# publicly trusted TLS server certificates, by issuance (notBefore)
# date: 398 days before 2026-03-15, then 200 / 100 / 47 days
# (ballot SC081). Private PKI is exempt, so exceeding this is a
# suspicion signal, never proof of interception on its own.
_PUBLIC_VALIDITY_SCHEDULE = (
    (datetime(2029, 3, 15, tzinfo=timezone.utc), 47),
    (datetime(2027, 3, 15, tzinfo=timezone.utc), 100),
    (datetime(2026, 3, 15, tzinfo=timezone.utc), 200),
    (None, 398),
)


def _public_validity_max_days(not_before: datetime) -> int:
    for start, days in _PUBLIC_VALIDITY_SCHEDULE:
        if start is None or not_before >= start:
            return days
    raise AssertionError("unreachable")


def hostname_matches_san(hostname: str, san_dns_names) -> bool:
    """RFC 6125-style dNSName match: exact, or one leftmost ``*.`` label."""
    host = hostname.lower().rstrip(".")
    for name in san_dns_names or []:
        pattern = name.lower().rstrip(".")
        if pattern == host:
            return True
        if pattern.startswith("*.") and host.count(".") >= 1:
            leftmost, _, rest = host.partition(".")
            if leftmost and rest == pattern[2:]:
                return True
    return False


def _parse_iso(value):
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except ValueError:
        return None


def assess_peer_certificate(hostname: str, asset: dict,
                            now: datetime | None = None) -> dict:
    """Suspicion signals from a parsed peer leaf certificate.

    Signals are heuristics a minted/intercepted certificate tends to
    trip and a public origin certificate cannot: SAN not naming the
    host, validity beyond the CA/B public maximum for its issuance
    date, expired/not-yet-valid, self-issued. A private-PKI origin
    can trip several legitimately, so this never returns a proof --
    only the ``.invalid`` control handshake in ``verify_terminator``
    proves interception.
    """
    moment = now or datetime.now(timezone.utc)
    sans = asset.get("subject_alt_names") or []
    not_before = _parse_iso(asset.get("not_valid_before"))
    not_after = _parse_iso(asset.get("not_valid_after"))
    validity_days = None
    if not_before and not_after:
        validity_days = (not_after - not_before).total_seconds() / 86400
    signals = []
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        # key_inventory extracts dNSName SANs only; an iPAddress SAN
        # would be invisible here, so never flag an IP host on SANs.
        signals.append("ip_host_san_not_checked")
    elif not sans:
        signals.append("no_san_dns_names")
    elif not hostname_matches_san(hostname, sans) and not \
            hostname_matches_san(hostname.encode("idna").decode(), sans):
        signals.append("san_does_not_name_host")
    if validity_days is not None and not_before is not None:
        limit = _public_validity_max_days(not_before)
        if validity_days > limit:
            signals.append(
                f"validity_{validity_days:.0f}d_exceeds_public_max_{limit}d")
    if not_after and moment > not_after:
        signals.append("expired")
    if not_before and moment < not_before:
        signals.append("not_yet_valid")
    if asset.get("subject") and asset.get("subject") == asset.get("issuer"):
        signals.append("self_issued")
    return {
        "subject": asset.get("subject"),
        "issuer": asset.get("issuer"),
        "subject_alt_names": sans,
        "san_names_host": hostname_matches_san(hostname, sans) or (
            not is_ip and hostname_matches_san(
                hostname.encode("idna").decode(), sans)),
        "not_valid_before": asset.get("not_valid_before"),
        "not_valid_after": asset.get("not_valid_after"),
        "validity_days": (round(validity_days, 1)
                          if validity_days is not None else None),
        "signature_algorithm": asset.get("signature_algorithm"),
        "fingerprint_sha256": asset.get("fingerprint_sha256"),
        "signals": signals,
    }


def _open_tunnel(hostname: str, port: int, timeout: float, proxy):
    if proxy is not None:
        sock, leftover = connect_via_proxy(proxy, hostname, port, timeout)
        if leftover:
            sock.close()
            raise ConnectionError(
                "proxy sent tunneled bytes before ClientHello; "
                "cannot hand the stream to ssl cleanly")
        return sock
    return socket.create_connection((hostname, port), timeout=timeout)


def _handshake(hostname: str, port: int, timeout: float, proxy,
               context: ssl.SSLContext) -> dict:
    """One full handshake, no application data; return peer facts."""
    sock = _open_tunnel(hostname, port, timeout, proxy)
    sock.settimeout(timeout)
    with context.wrap_socket(sock, server_hostname=hostname) as tls:
        der = tls.getpeercert(binary_form=True)
        return {"tls_version": tls.version(),
                "cipher": tls.cipher()[0] if tls.cipher() else None,
                "certificate_der": der,
                "certificate_bytes": len(der) if der else 0}


def verify_terminator(hostname: str, port: int = 443,
                      timeout: float = 10.0, use_proxy: bool = True,
                      control_host: bool = True,
                      now: datetime | None = None) -> dict:
    """Check whether the TLS peer is plausibly the origin (backlog #42).

    Verdicts: ``intercepting_terminator_proven`` (a random ``.invalid``
    control host completed a handshake through the same proxy -- that
    name cannot resolve, so something terminated TLS in-band),
    ``suspicious_signals`` (leaf-certificate heuristics tripped or the
    chain does not verify against the system store),
    ``no_interception_signal`` (SAN names the host, validity within
    the public maximum, chain verifies -- still not proof of origin:
    the system store includes locally installed roots, and a
    well-configured interceptor with a short-lived minted cert and no
    control-host answer would pass), or ``inconclusive`` (the peer
    handshake itself failed). ``origin_claim_supported`` is true only
    for ``no_interception_signal``.
    """
    proxy = proxy_from_env(hostname) if use_proxy else None
    result = {
        "transport": "http-connect-proxy" if proxy is not None else "direct",
        "verdict": "inconclusive",
        "origin_claim_supported": False,
        "peer_certificate": None,
        "system_store_chain_verified": None,
        "control_host_check": None,
        "note": "System-store verification includes locally installed "
                "roots, so it cannot by itself prove the peer is the "
                "origin; only the .invalid control handshake proves "
                "interception, and its failure proves nothing.",
    }
    try:
        peer = _handshake(hostname, port, timeout, proxy,
                          ssl._create_unverified_context())
    except (OSError, ssl.SSLError, ValueError) as exc:
        result["error"] = f"peer handshake failed: {exc}"
        return result
    result["handshake_tls_version"] = peer["tls_version"]
    result["handshake_cipher"] = peer["cipher"]
    if peer["certificate_der"]:
        try:
            asset = parse_certificate_der(peer["certificate_der"])
            assessed = assess_peer_certificate(hostname, asset, now=now)
            assessed["certificate_bytes"] = peer["certificate_bytes"]
            result["peer_certificate"] = assessed
        except ValueError as exc:
            result["error"] = f"peer certificate unparseable: {exc}"
            return result
    try:
        _handshake(hostname, port, timeout, proxy,
                   ssl.create_default_context())
        result["system_store_chain_verified"] = True
    except (OSError, ssl.SSLError, ValueError):
        result["system_store_chain_verified"] = False
    if proxy is not None and control_host:
        control = f"pqc-lab-control-{secrets.token_hex(4)}.invalid"
        check = {"control_host": control, "handshake_completed": False}
        try:
            control_peer = _handshake(control, port, timeout, proxy,
                                      ssl._create_unverified_context())
            check["handshake_completed"] = True
            if control_peer["certificate_der"]:
                try:
                    control_asset = parse_certificate_der(
                        control_peer["certificate_der"])
                    check["certificate_subject"] = control_asset.get(
                        "subject")
                    check["certificate_issuer"] = control_asset.get("issuer")
                except ValueError:
                    pass
        except (OSError, ssl.SSLError, ValueError) as exc:
            check["error"] = str(exc)
        result["control_host_check"] = check
        if check["handshake_completed"]:
            result["verdict"] = "intercepting_terminator_proven"
            return result
    signals = (result["peer_certificate"] or {}).get("signals") or []
    if signals or result["system_store_chain_verified"] is not True \
            or result["peer_certificate"] is None:
        result["verdict"] = "suspicious_signals"
    else:
        result["verdict"] = "no_interception_signal"
        result["origin_claim_supported"] = True
    return result


def _probe_once(hostname: str, port: int, timeout: float, proxy,
                hello: bytes) -> dict:
    """Send one ClientHello on a fresh connection; parse one record.

    Through a proxy this opens a new CONNECT tunnel per call, so the
    second probe reuses the proxy configuration, never the first
    probe's socket or buffered bytes.
    """
    if proxy is not None:
        sock, buffered = connect_via_proxy(proxy, hostname, port, timeout)
    else:
        sock = socket.create_connection((hostname, port), timeout=timeout)
        buffered = b""
    with sock:
        sock.settimeout(timeout)
        sock.sendall(hello)

        def read_exactly(count: int, what: str) -> bytes:
            nonlocal buffered
            while len(buffered) < count:
                chunk = sock.recv(count - len(buffered))
                if not chunk:
                    raise ConnectionError(f"server closed {what}")
                buffered += chunk
            out, buffered = buffered[:count], buffered[count:]
            return out

        header = read_exactly(5, "without a record")
        length = struct.unpack(">H", header[3:5])[0]
        payload = read_exactly(length, "mid-record")
    return parse_server_record(header + payload)


# Alert descriptions that refuse the hybrid-only second probe itself:
# handshake_failure (40: no acceptable group/version) and
# protocol_version (70: TLS 1.3-only offer refused). Either proves the
# server will not negotiate a standardized hybrid as offered.
_HYBRID_REFUSAL_ALERTS = {40, 70}


def _second_probe(hostname: str, port: int, timeout: float,
                  proxy) -> tuple[str, dict]:
    """Hybrid-only second probe; return (hybrid_support, second_probe).

    Never raises: a failed second probe leaves support undetermined
    and must not destroy the first probe's verdict.
    """
    try:
        second = _probe_once(hostname, port, timeout, proxy,
                             build_hybrid_only_client_hello(hostname))
    except (OSError, ValueError) as exc:
        return "undetermined", {"outcome": "error", "group": None,
                                "group_codepoint": None,
                                "error": str(exc)}
    # Alert records carry no group fields; .get() throughout.
    summary = {"outcome": second["outcome"],
               "group": second.get("group"),
               "group_codepoint": second.get("group_codepoint")}
    if second["outcome"] == "alert":
        summary["alert_level"] = second.get("alert_level")
        summary["alert_description"] = second.get("alert_description")
        support = ("not_supported"
                   if second.get("alert_description")
                   in _HYBRID_REFUSAL_ALERTS else "undetermined")
        return support, summary
    codepoint = summary["group_codepoint"]
    group = int(codepoint, 16) if codepoint else None
    if group in HYBRID_GROUPS:
        # HelloRetryRequest naming a hybrid is the expected proof; a
        # ServerHello naming one is impossible without a client share
        # to answer, but if seen it still names a standardized hybrid
        # the server was willing to select, so it counts the same.
        return "supported_not_selected", summary
    # The server answered a hybrid-only, TLS 1.3-only offer by naming
    # a non-hybrid group (classical, pure ML-KEM, or a pre-standard
    # draft hybrid such as 0x6399) or no group at all. That group was
    # not offered, so the answer is noncompliant -- but it is still
    # an active refusal to negotiate a standardized hybrid as
    # offered, hence not_supported rather than undetermined (which is
    # reserved for answers that settle nothing: other alerts, closed
    # connections, parse failures, timeouts).
    return "not_supported", summary


def probe(hostname: str, port: int = 443, timeout: float = 10.0,
          use_proxy: bool = True, verify_peer: bool = False,
          control_host: bool = True) -> dict:
    """Offer hybrid-first to hostname:port; report the selected group.

    ``group``/``post_quantum_hybrid`` describe the first probe's
    selection. When that is not a standardized hybrid, a second,
    hybrid-only probe on a new connection settles whether the server
    supports hybrid at all (``hybrid_support``; see module docstring).
    With use_proxy (default), an https_proxy from the environment is
    honored via HTTP CONNECT unless NO_PROXY matches the host; both
    probes tunnel the same way.
    """
    proxy = proxy_from_env(hostname) if use_proxy else None
    result = _probe_once(hostname, port, timeout, proxy,
                         build_client_hello(hostname))
    if result["outcome"] == "alert":
        # The server refused the first offer outright; a second,
        # narrower offer would settle nothing the alert did not, and
        # support stays undetermined (the alert may be about SNI,
        # version, or policy rather than groups).
        hybrid_support, second_probe = "undetermined", None
    elif result["post_quantum_hybrid"]:
        hybrid_support, second_probe = "selected_or_requested", None
    else:
        # ServerHello (classical / pre-standard / pure ML-KEM /
        # TLS 1.2 / undetermined group) or a HelloRetryRequest naming
        # a non-hybrid group: the received classical key share may
        # have masked hybrid support, so ask again hybrid-only.
        hybrid_support, second_probe = _second_probe(
            hostname, port, timeout, proxy)
    result["transport"] = ("http-connect-proxy" if proxy is not None
                           else "direct")
    result.update({
        "host": hostname,
        "port": port,
        "offered_groups": [GROUPS[g] for g in OFFERED_GROUPS],
        "hybrid_support": hybrid_support,
        "second_probe": second_probe,
        "key_share_sent": "first probe: x25519 only (hybrid selection "
                          "forces HelloRetryRequest, proving hybrid "
                          "preference); second probe, when run: empty "
                          "key_share with hybrid-only supported_groups "
                          "and TLS 1.3 only, so no classical share can "
                          "mask hybrid support",
        "note": "Each probe reads one server record and closes; "
                "group/post_quantum_hybrid describe the first probe's "
                "selection, hybrid_support whether standardized hybrid "
                "support is proven. "
                + ("supported_not_selected means the server supports a "
                   "standardized hybrid but preferred the classical "
                   "key share the first probe sent; a client sending a "
                   "hybrid key share should negotiate hybrid, but the "
                   "first session itself was not hybrid. "
                   if hybrid_support == "supported_not_selected" else "")
                + "This proves what the server selects/supports when "
                "hybrid is offered first, not what a given browser "
                "negotiated. Certificate signatures are not assessed."
                + (" Via a CONNECT proxy this measures whoever terminates "
                   "TLS at the far end of the tunnel: an intercepting "
                   "(TLS-terminating) proxy is measured instead of the "
                   "origin server, so confirm the peer certificate "
                   "before claiming an origin result."
                   if proxy is not None else ""),
    })
    if verify_peer:
        result["terminator"] = verify_terminator(
            hostname, port, timeout, use_proxy=use_proxy,
            control_host=control_host)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check a TLS endpoint's selected key-exchange group "
                    "(X25519MLKEM768 hybrid vs classical).")
    parser.add_argument("host")
    parser.add_argument("port", nargs="?", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--no-proxy", action="store_true",
                        help="ignore https_proxy and connect directly")
    parser.add_argument("--verify-peer", action="store_true",
                        help="also complete full handshakes to check "
                             "whether the peer is the origin or an "
                             "intercepting terminator (backlog #42)")
    parser.add_argument("--no-control-host", action="store_true",
                        help="with --verify-peer, skip the random "
                             ".invalid control-host handshake")
    args = parser.parse_args(argv)
    try:
        result = probe(args.host, args.port, args.timeout,
                       use_proxy=not args.no_proxy,
                       verify_peer=args.verify_peer,
                       control_host=not args.no_control_host)
    except (OSError, ValueError) as exc:
        print(json.dumps({"host": args.host, "port": args.port,
                          "outcome": "error", "error": str(exc)}, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    if result["outcome"] == "alert":
        return 2
    terminator = result.get("terminator") or {}
    if terminator.get("verdict") == "intercepting_terminator_proven":
        # The group verdict stands, but it describes the terminator,
        # not the origin: never exit 0 on an origin hybrid claim.
        return 1
    if args.verify_peer and terminator.get("verdict") == "inconclusive":
        return 2
    # Exit 0 means hybrid selected/requested on the first probe OR
    # proven supported-but-not-selected by the second probe; the JSON
    # hybrid_support field distinguishes the two.
    if result["post_quantum_hybrid"] or \
            result.get("hybrid_support") == "supported_not_selected":
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
