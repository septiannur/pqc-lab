import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pqc_lab.hybrid import (
    SIZES,
    combine,
    confirmation_tag,
    run_handshake,
    x25519,
    x25519_keypair,
)


class FakeKem:
    """Deterministic stand-in with ML-KEM-768 sizes, for CI without liboqs.
    NOT cryptography: decap recovers the secret from the ciphertext by
    construction, which is exactly what a real KEM must not allow."""

    def generate_keypair(self):
        return b"\x01" * 1184

    def encap_secret(self, pk):
        ss = hashlib.sha256(b"fake-ss" + pk).digest()
        return b"\x02" * 1088, ss

    def decap_secret(self, ct):
        return hashlib.sha256(b"fake-ss" + b"\x01" * 1184).digest()


class TestX25519(unittest.TestCase):
    def test_rfc7748_vector(self):
        scalar = bytes.fromhex(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        u = bytes.fromhex(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        # RFC 7748 section 5.2, first X25519 test vector.
        self.assertEqual(
            x25519(scalar, u).hex(),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")

    def test_agreement(self):
        a_sk, a_pk = x25519_keypair()
        b_sk, b_pk = x25519_keypair()
        self.assertEqual(x25519(a_sk, b_pk), x25519(b_sk, a_pk))


class TestHybrid(unittest.TestCase):
    def test_handshake_sizes_and_match(self):
        result = run_handshake(FakeKem())
        self.assertEqual(result["client_to_server_bytes"], 1216)
        self.assertEqual(result["server_to_client_bytes"], 1120)
        self.assertTrue(result["keys_match"])
        self.assertTrue(result["confirmation_ok"])
        self.assertEqual(SIZES["hybrid_x25519_mlkem768"]["total"], 2336)
        self.assertEqual(SIZES["classical_x25519"]["total"], 64)

    def test_tamper_either_component_changes_key(self):
        x_ss, kem_ss, transcript = b"\x11" * 32, b"\x22" * 32, b"transcript"
        key = combine(x_ss, kem_ss, transcript)
        self.assertNotEqual(key, combine(b"\x12" * 32, kem_ss, transcript))
        self.assertNotEqual(key, combine(x_ss, b"\x23" * 32, transcript))
        self.assertNotEqual(key, combine(x_ss, kem_ss, b"other transcript"))
        self.assertNotEqual(confirmation_tag(key, transcript),
                            confirmation_tag(combine(b"\x12" * 32, kem_ss, transcript), transcript))

    def test_small_order_rejected(self):
        with self.assertRaises(ValueError):
            combine(b"\x00" * 32, b"\x22" * 32, b"t")


if __name__ == "__main__":
    unittest.main()
