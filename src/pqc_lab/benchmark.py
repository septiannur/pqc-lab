"""PQC benchmark with honest fallback.

If liboqs-python (`oqs`) is installed, benchmarks ML-KEM-768, ML-DSA-65,
and SLH-DSA (where the build exposes them). Otherwise it measures stdlib
primitives available everywhere (SHA-256, HMAC-SHA256) as a baseline and
documents the install path. It never fabricates PQC numbers.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import platform
import time


def _timeit(fn, iterations: int) -> float:
    start = time.perf_counter()
    for _ in range(iterations):
        fn()
    return (time.perf_counter() - start) / iterations * 1e6  # microseconds/op


def benchmark_oqs(iterations: int = 20) -> dict | None:
    try:
        import oqs  # type: ignore
    except Exception:
        return None
    results: dict = {"backend": "liboqs-python", "algorithms": {}}
    # KEMs
    for name in ("ML-KEM-768", "Kyber768"):
        try:
            with oqs.KeyEncapsulation(name) as kem:
                pk = kem.generate_keypair()
                ct, ss = kem.encap_secret(pk)
                sk_holder = {}

                def _keygen():
                    with oqs.KeyEncapsulation(name) as k:
                        sk_holder["pk"] = k.generate_keypair()
                        sk_holder["sk"] = k.export_secret_key()

                _keygen()
                with oqs.KeyEncapsulation(name, sk_holder["sk"]) as kem2:
                    ct2, ss2 = kem2.encap_secret(sk_holder["pk"])
                    decap_ok = kem2.decap_secret(ct2) == ss2
                results["algorithms"][name] = {
                    "type": "KEM",
                    "standard_status": ("FIPS 203 standardized" if name.startswith("ML-KEM")
                                        else "pre-standard Kyber draft (not ML-KEM); "
                                             "fallback only, do not report as standardized"),
                    "public_key_bytes": len(pk),
                    "ciphertext_bytes": len(ct),
                    "shared_secret_bytes": len(ss),
                    "decap_ok": bool(decap_ok),
                    "keygen_us": _timeit(_keygen, iterations),
                    "encap_us": _timeit(lambda: kem.encap_secret(pk), iterations),
                }
            break
        except Exception as exc:  # build may not expose it
            results["algorithms"][name] = {"error": str(exc)}
    # Signatures
    for name in ("ML-DSA-65", "SLH_DSA_PURE_SHA2_128S", "SLH-DSA-SHA2-128s", "SPHINCS+-SHA2-128s-simple"):
        try:
            with oqs.Signature(name) as sig:
                pk = sig.generate_keypair()
                msg = b"pqc-lab benchmark message"
                signature = sig.sign(msg)
                ok = sig.verify(msg, signature, pk)
                sig_iterations = 5 if "SLH" in name or "SPHINCS" in name else iterations
                results["algorithms"][name] = {
                    "type": "signature",
                    "standard_status": ("FIPS 204 standardized" if name.startswith("ML-DSA")
                                        else "FIPS 205 standardized" if "SLH" in name
                                        else "pre-standard SPHINCS+ (superseded by SLH-DSA, "
                                             "FIPS 205); fallback only"),
                    "public_key_bytes": len(pk),
                    "signature_bytes": len(signature),
                    "verify_ok": bool(ok),
                    "sign_us": _timeit(lambda: sig.sign(msg), sig_iterations),
                    "verify_us": _timeit(lambda: sig.verify(msg, signature, pk), sig_iterations),
                }
        except Exception as exc:
            results["algorithms"][name] = {"error": str(exc)}
    return results


def benchmark_stdlib(iterations: int = 2000) -> dict:
    msg = b"pqc-lab benchmark message" * 16
    key = b"benchmark-key-not-a-secret"
    return {
        "backend": "python-stdlib-baseline",
        "algorithms": {
            "SHA-256": {"type": "hash", "digest_bytes": 32, "us_per_op": _timeit(lambda: hashlib.sha256(msg).digest(), iterations)},
            "HMAC-SHA256": {"type": "mac", "digest_bytes": 32, "us_per_op": _timeit(lambda: hmac.new(key, msg, hashlib.sha256).digest(), iterations)},
        },
        "note": "Baseline only. These are NOT post-quantum key exchange/signature measurements.",
    }


INSTALL_PATH = """Install path for real PQC numbers (free, open source):
1. Build liboqs (https://github.com/open-quantum-safe/liboqs) or use a distro package if available.
   Minimal build (only the standardized algorithms benchmarked here, ~1 min
   vs. tens of minutes for a full build on a small VM):
     cmake -S . -B build -DCMAKE_INSTALL_PREFIX=$HOME/.local -DBUILD_SHARED_LIBS=ON \\
       -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;SIG_ml_dsa_65;SIG_slh_dsa_pure_sha2_128s"
     cmake --build build --parallel 4 && cmake --install build
2. pip install liboqs-python  (provides the `oqs` module)
3. Re-run: OQS_INSTALL_PATH=$HOME/.local python -m pqc_lab.benchmark
   (Without OQS_INSTALL_PATH, importing `oqs` auto-builds the full liboqs.)
Alternative pure-Python references for correctness (not performance): 
- pqcrypto (PyPI) wheels for ML-KEM/ML-DSA on some platforms.
Never report PQC timings from a machine where `oqs` was not actually imported.
"""


def run() -> dict:
    report = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "machine": platform.machine(),
        "pqc": benchmark_oqs(),
        "baseline": benchmark_stdlib(),
    }
    if report["pqc"] is None:
        report["pqc_status"] = "liboqs-python (`oqs`) not installed on this machine; no PQC numbers claimed."
        report["install_path"] = INSTALL_PATH
    return report


def main() -> int:
    print(json.dumps(run(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
