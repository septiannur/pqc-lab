import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pqc_lab.tls_check import (  # noqa: E402
    HRR_RANDOM, build_client_hello, parse_server_record)


def server_record(group=None, share_len=0, hrr=False, tls13=True):
    exts = b""
    if tls13:
        exts += struct.pack(">HH", 43, 2) + b"\x03\x04"
    if group is not None:
        if hrr:  # HelloRetryRequest key_share: selected group only
            body = struct.pack(">H", group)
        else:
            body = struct.pack(">HH", group, share_len) + b"\x07" * share_len
        exts += struct.pack(">HH", 51, len(body)) + body
    body = (b"\x03\x03" + (HRR_RANDOM if hrr else b"\x11" * 32)
            + b"\x00" + b"\x13\x01" + b"\x00"
            + struct.pack(">H", len(exts)) + exts)
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(handshake)) + handshake


class TestTlsCheck(unittest.TestCase):
    def test_client_hello_offers_hybrid_first_x25519_share_only(self):
        hello = build_client_hello("example.com")
        self.assertEqual(hello[0], 0x16)
        self.assertIn(b"example.com", hello)          # SNI
        self.assertIn(struct.pack(">H", 0x11EC), hello)  # hybrid offered
        # key_share extension contains exactly one share: x25519, 32 bytes
        self.assertIn(struct.pack(">HH", 0x001D, 32), hello)
        self.assertNotIn(struct.pack(">HH", 0x11EC, 1216), hello)

    def test_hybrid_hello_retry_request(self):
        result = parse_server_record(server_record(group=0x11EC, hrr=True))
        self.assertEqual(result["outcome"], "hello_retry_request")
        self.assertEqual(result["group"], "X25519MLKEM768")
        self.assertTrue(result["post_quantum_hybrid"])
        self.assertEqual(result["tls_version"], "1.3")

    def test_hybrid_server_hello_share_size(self):
        result = parse_server_record(
            server_record(group=0x11EC, share_len=1120))
        self.assertEqual(result["outcome"], "server_hello")
        self.assertEqual(result["server_share_bytes"], 1120)
        self.assertTrue(result["post_quantum_hybrid"])

    def test_classical_x25519_server_hello(self):
        result = parse_server_record(
            server_record(group=0x001D, share_len=32))
        self.assertEqual(result["group"], "x25519")
        self.assertFalse(result["post_quantum_hybrid"])

    def test_pre_standard_kyber_draft_not_standardized_verdict(self):
        for group, name in ((0x6399, "X25519Kyber768Draft00"),
                            (0x639A, "SecP256r1Kyber768Draft00")):
            result = parse_server_record(server_record(group=group, hrr=True))
            self.assertEqual(result["group"], name)
            self.assertFalse(result["post_quantum_hybrid"])
            self.assertTrue(result["pre_standard_hybrid"])
            self.assertIn("pre-standard", result["group_status"])

    def test_alert_and_truncation(self):
        alert = b"\x15\x03\x03\x00\x02\x02\x28"
        self.assertEqual(parse_server_record(alert)["outcome"], "alert")
        with self.assertRaises(ValueError):
            parse_server_record(b"\x16\x03")
        with self.assertRaises(ValueError):
            parse_server_record(server_record(group=0x001D, share_len=32)[:20])


if __name__ == "__main__":
    unittest.main()
