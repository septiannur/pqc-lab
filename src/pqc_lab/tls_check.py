"""TLS endpoint key-exchange check (stdlib only, wire-level probe).

Python's ``ssl`` module does not expose the negotiated key-exchange group,
and older OpenSSL (e.g. 3.0) cannot offer ML-KEM hybrid groups at all, so
this probe speaks just enough TLS 1.3 on a raw socket to learn what a
server selects:

* The ClientHello lists ``X25519MLKEM768`` (IANA 0x11EC) first in
  ``supported_groups`` but sends a ``key_share`` only for classical X25519.
* A hybrid-capable server that prefers the hybrid group must then answer
  with a HelloRetryRequest naming 0x11EC (it cannot proceed without a
  hybrid key share). That is positive proof of hybrid support/preference.
* A classical server answers with a ServerHello whose ``key_share``
  extension names the group it actually selected (e.g. X25519, 0x001D).

The probe never completes the handshake and sends no application data; it
reads one server record and closes. It therefore proves what the server
*selects when offered hybrid first*, not what any particular browser
session negotiated, and it says nothing about certificate signatures
(which remain classical ECDSA/RSA in current deployments).

Exit codes: 0 = standardized ML-KEM hybrid group (0x11EB/0x11EC/0x11ED)
selected/requested, 1 = classical, pre-standard Kyber draft hybrid
(0x6399/0x639A), or undetermined group, 2 = probe error
(DNS/connect/alert/parse). Pre-standard draft hybrids are reported via
``pre_standard_hybrid``/``group_status`` and never counted as the
standardized verdict.

Networks that only allow egress through an HTTP proxy are supported:
when ``https_proxy``/``HTTPS_PROXY`` is set (and the host is not in
``no_proxy``/``NO_PROXY``) the probe tunnels through an HTTP CONNECT
proxy, like curl. Proxy credentials from the environment are used for
the CONNECT request only and are never printed or included in results.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import socket
import struct
import sys
from urllib.parse import unquote, urlsplit

from .hybrid import x25519_keypair

# IANA TLS Supported Groups registry values.
GROUPS = {
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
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
# Standardized ML-KEM hybrid groups (IANA, draft-ietf-tls-mlkem).
HYBRID_GROUPS = {0x11EB, 0x11EC, 0x11ED}
# Pre-standard Kyber draft hybrids: post-quantum in intent, but NOT the
# standardized ML-KEM groups. A server selecting one is not counted as a
# standardized hybrid verdict.
PRE_STANDARD_HYBRID_GROUPS = {0x6399, 0x639A}
OFFERED_GROUPS = [0x11EC, 0x001D, 0x0017, 0x0018]

# RFC 8446 section 4.1.3: HelloRetryRequest is a ServerHello whose
# random is the fixed value SHA-256("HelloRetryRequest"). Iteration 37
# live validation caught a one-byte typo here (0x4A for 0x7A) that the
# synthetic tests could not see because they built records from this
# same constant; the regression test now derives it independently.
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(body)) + body


def build_client_hello(hostname: str) -> bytes:
    """One TLS record containing a TLS 1.3 ClientHello (hybrid offered)."""
    _, x25519_public = x25519_keypair()
    host = hostname.encode("idna")
    extensions = b"".join([
        # server_name (SNI)
        _ext(0, struct.pack(">H", len(host) + 3) + b"\x00"
             + struct.pack(">H", len(host)) + host),
        # supported_groups: hybrid first, classical fallbacks after
        _ext(10, struct.pack(">H", 2 * len(OFFERED_GROUPS))
             + b"".join(struct.pack(">H", g) for g in OFFERED_GROUPS)),
        # ec_point_formats: uncompressed only
        _ext(11, b"\x01\x00"),
        # signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256,
        # rsa_pkcs1_sha256, ecdsa_secp384r1_sha384, ed25519
        _ext(13, struct.pack(">H", 10)
             + bytes.fromhex("04030804040105030807")),
        # supported_versions: TLS 1.3, TLS 1.2
        _ext(43, b"\x04\x03\x04\x03\x03"),
        # psk_key_exchange_modes: psk_dhe_ke
        _ext(45, b"\x01\x01"),
        # key_share: X25519 only -- deliberately no hybrid share, so a
        # hybrid-preferring server must reveal itself via HelloRetryRequest.
        _ext(51, struct.pack(">H", 2 + 2 + 32)
             + struct.pack(">HH", 0x001D, 32) + x25519_public),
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


def parse_server_record(record: bytes) -> dict:
    """Parse the first server record into a group verdict dict."""
    if len(record) < 5:
        raise ValueError("record too short")
    content_type, _version, length = struct.unpack(">BHH", record[:5])
    payload = record[5:5 + length]
    if len(payload) < length:
        raise ValueError("truncated record")
    if content_type == 21:  # alert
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


def probe(hostname: str, port: int = 443, timeout: float = 10.0,
          use_proxy: bool = True) -> dict:
    """Offer hybrid-first to hostname:port; report the selected group.

    With use_proxy (default), an https_proxy from the environment is
    honored via HTTP CONNECT unless NO_PROXY matches the host.
    """
    proxy = proxy_from_env(hostname) if use_proxy else None
    if proxy is not None:
        sock, buffered = connect_via_proxy(proxy, hostname, port, timeout)
    else:
        sock = socket.create_connection((hostname, port), timeout=timeout)
        buffered = b""
    with sock:
        sock.settimeout(timeout)
        sock.sendall(build_client_hello(hostname))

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
    result = parse_server_record(header + payload)
    result["transport"] = ("http-connect-proxy" if proxy is not None
                           else "direct")
    result.update({
        "host": hostname,
        "port": port,
        "offered_groups": [GROUPS[g] for g in OFFERED_GROUPS],
        "key_share_sent": "x25519 only (hybrid selection forces "
                          "HelloRetryRequest, proving hybrid preference)",
        "note": "Probe reads one server record and closes; it proves what "
                "the server selects when hybrid is offered first, not what "
                "a given browser negotiated. Certificate signatures are "
                "not assessed."
                + (" Via a CONNECT proxy this measures whoever terminates "
                   "TLS at the far end of the tunnel: an intercepting "
                   "(TLS-terminating) proxy is measured instead of the "
                   "origin server, so confirm the peer certificate "
                   "before claiming an origin result."
                   if proxy is not None else ""),
    })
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
    args = parser.parse_args(argv)
    try:
        result = probe(args.host, args.port, args.timeout,
                       use_proxy=not args.no_proxy)
    except (OSError, ValueError) as exc:
        print(json.dumps({"host": args.host, "port": args.port,
                          "outcome": "error", "error": str(exc)}, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    if result["outcome"] == "alert":
        return 2
    return 0 if result["post_quantum_hybrid"] else 1


if __name__ == "__main__":
    sys.exit(main())
