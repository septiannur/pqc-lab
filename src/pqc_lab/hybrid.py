"""Hybrid X25519 + ML-KEM-768 key-exchange demo (measurement, not production).

Combines a classical X25519 shared secret with an ML-KEM-768 (FIPS 203)
shared secret through HKDF-SHA256, binding the transcript (both X25519
public keys, the ML-KEM public key and ciphertext) into the derived key,
plus an HMAC key-confirmation tag so tampering with either component is
detected as a key mismatch instead of silently succeeding.

WARNING: the X25519 here is a pure-Python RFC 7748 reference implementation.
It is NOT constant-time and must not protect real traffic. It exists so the
demo runs on the stdlib alone and the handshake size/latency cost of adding
ML-KEM-768 to X25519 can be measured honestly. ML-KEM comes from
liboqs-python (`oqs`) when installed; without it, only the size accounting
and the X25519 half run, and no PQC numbers are claimed.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import platform
import secrets
import time

# --- X25519 (RFC 7748), pure Python reference -------------------------------

_P = 2**255 - 19
_A24 = 121665  # (486662 - 2) / 4


def x25519(scalar: bytes, u_coordinate: bytes) -> bytes:
    if len(scalar) != 32 or len(u_coordinate) != 32:
        raise ValueError("X25519 inputs must be 32 bytes")
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(u_coordinate, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, _P - 2, _P) % _P
    return result.to_bytes(32, "little")


_BASE_POINT = (9).to_bytes(32, "little")


def x25519_keypair() -> tuple[bytes, bytes]:
    """Return (private_key, public_key). Demo only — see module warning."""
    private = secrets.token_bytes(32)
    return private, x25519(private, _BASE_POINT)


# --- Combiner ----------------------------------------------------------------

def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def combine(x25519_shared: bytes, mlkem_shared: bytes, transcript: bytes) -> bytes:
    """Derive the hybrid session key; both secrets and transcript are bound."""
    if len(x25519_shared) != 32 or len(mlkem_shared) != 32:
        raise ValueError("shared secrets must be 32 bytes each")
    if x25519_shared == b"\x00" * 32:
        raise ValueError("all-zero X25519 shared secret (small-order peer key)")
    salt = hashlib.sha256(b"pqc-lab hybrid X25519+ML-KEM-768 v1" + transcript).digest()
    return _hkdf_sha256(x25519_shared + mlkem_shared, salt, b"session key")


def confirmation_tag(session_key: bytes, transcript: bytes) -> bytes:
    return hmac.new(session_key, b"key confirmation" + transcript, hashlib.sha256).digest()


# --- Handshake ---------------------------------------------------------------
# Client -> server: x25519_pk (32) || mlkem_pk (1184)      = 1216 bytes
# Server -> client: x25519_pk (32) || mlkem_ct (1088)      = 1120 bytes
# Classical X25519 alone would be 32 + 32 = 64 bytes.

MLKEM768_PK_BYTES = 1184
MLKEM768_CT_BYTES = 1088
X25519_BYTES = 32

SIZES = {
    "classical_x25519": {"client_to_server": 32, "server_to_client": 32, "total": 64},
    "mlkem768_alone": {
        "client_to_server": MLKEM768_PK_BYTES,
        "server_to_client": MLKEM768_CT_BYTES,
        "total": MLKEM768_PK_BYTES + MLKEM768_CT_BYTES,
    },
    "hybrid_x25519_mlkem768": {
        "client_to_server": X25519_BYTES + MLKEM768_PK_BYTES,
        "server_to_client": X25519_BYTES + MLKEM768_CT_BYTES,
        "total": 2 * X25519_BYTES + MLKEM768_PK_BYTES + MLKEM768_CT_BYTES,
    },
}


def _transcript(client_x_pk: bytes, mlkem_pk: bytes, server_x_pk: bytes, mlkem_ct: bytes) -> bytes:
    return client_x_pk + mlkem_pk + server_x_pk + mlkem_ct


def run_handshake(kem) -> dict:
    """One full hybrid handshake against a KEM object with the liboqs API
    (generate_keypair / encap_secret / decap_secret). Returns sizes, whether
    both sides derived the same key, and the confirmation tag check."""
    client_x_sk, client_x_pk = x25519_keypair()
    mlkem_pk = kem.generate_keypair()
    server_x_sk, server_x_pk = x25519_keypair()
    mlkem_ct, server_mlkem_ss = kem.encap_secret(mlkem_pk)
    client_mlkem_ss = kem.decap_secret(mlkem_ct)

    transcript = _transcript(client_x_pk, mlkem_pk, server_x_pk, mlkem_ct)
    client_key = combine(x25519(client_x_sk, server_x_pk), client_mlkem_ss, transcript)
    server_key = combine(x25519(server_x_sk, client_x_pk), server_mlkem_ss, transcript)
    tag = confirmation_tag(server_key, transcript)
    return {
        "client_to_server_bytes": len(client_x_pk) + len(mlkem_pk),
        "server_to_client_bytes": len(server_x_pk) + len(mlkem_ct),
        "keys_match": hmac.compare_digest(client_key, server_key),
        "confirmation_ok": hmac.compare_digest(tag, confirmation_tag(client_key, transcript)),
    }


def benchmark(iterations: int = 50) -> dict:
    report: dict = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "machine": platform.machine(),
        "sizes_bytes": SIZES,
        "warning": "Pure-Python X25519 is not constant-time; demo/measurement only.",
    }
    # X25519 half always runs (stdlib only).
    sk, _ = x25519_keypair()
    _, peer_pk = x25519_keypair()
    start = time.perf_counter()
    for _ in range(iterations):
        x25519(sk, peer_pk)
    report["x25519_pure_python_us_per_op"] = (time.perf_counter() - start) / iterations * 1e6
    try:
        import oqs  # type: ignore
    except Exception:
        report["mlkem_status"] = "liboqs-python (`oqs`) not installed; no ML-KEM numbers claimed."
        return report
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        result = run_handshake(kem)
        start = time.perf_counter()
        for _ in range(iterations):
            run_handshake(kem)
        per_handshake_us = (time.perf_counter() - start) / iterations * 1e6
    report["backend"] = "liboqs-python"
    report["handshake"] = result
    report["hybrid_handshake_us_per_op"] = per_handshake_us
    report["note"] = (
        "Handshake time includes four pure-Python X25519 operations "
        "(two key generations, two agreements), which "
        "dominate; ML-KEM-768 keygen/encap/decap are tens of microseconds "
        "in liboqs (see benchmark.py). Single-machine indicative numbers."
    )
    return report


def main() -> int:
    print(json.dumps(benchmark(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
