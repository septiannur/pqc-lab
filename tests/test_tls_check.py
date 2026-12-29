import base64
import hashlib
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pqc_lab import tls_check  # noqa: E402
from pqc_lab.tls_check import (  # noqa: E402
    HRR_RANDOM, build_client_hello, connect_via_proxy, parse_server_record,
    proxy_from_env)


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

    def test_hrr_random_is_sha256_of_hello_retry_request(self):
        # RFC 8446 4.1.3 ground truth, derived independently of the
        # module constant (iteration 37: live servers exposed a typo
        # that self-referential synthetic records had hidden).
        self.assertEqual(
            HRR_RANDOM, hashlib.sha256(b"HelloRetryRequest").digest())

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


class FakeProxy:
    """One-shot CONNECT proxy: records the request, replies as told."""

    def __init__(self, status=200, payload=b"", coalesce=False):
        self.status, self.payload, self.coalesce = status, payload, coalesce
        self.request = b""
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        conn, _ = self.sock.accept()
        with conn:
            while b"\r\n\r\n" not in self.request:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                self.request += chunk
            head = (f"HTTP/1.1 {self.status} X\r\n\r\n").encode()
            if self.status == 200 and self.coalesce:
                conn.sendall(head + self.payload)  # leftover-bytes path
            else:
                conn.sendall(head)
                if self.status == 200:
                    conn.recv(65536)  # swallow the ClientHello
                    conn.sendall(self.payload)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.thread.join(timeout=5)
        self.sock.close()


class TestProxySupport(unittest.TestCase):
    def test_proxy_from_env_and_no_proxy(self):
        env = {"https_proxy": "http://user:p%40ss@proxy.example:3128",
               "no_proxy": "localhost,.internal.example,exact.example:443"}
        proxy = proxy_from_env("www.google.com", env)
        self.assertEqual((proxy["host"], proxy["port"]),
                         ("proxy.example", 3128))
        self.assertEqual(proxy["password"], "p@ss")  # percent-decoded
        self.assertIsNone(proxy_from_env("localhost", env))
        self.assertIsNone(proxy_from_env("a.internal.example", env))
        self.assertIsNone(proxy_from_env("exact.example", env))
        self.assertIsNotNone(proxy_from_env("notinternal.example", env))
        self.assertIsNone(proxy_from_env("x.example", {}))
        with self.assertRaises(ValueError):
            proxy_from_env("x.example",
                           {"https_proxy": "socks5://proxy.example:1080"})

    def test_connect_tunnel_auth_and_leftover(self):
        record = server_record(group=0x11EC, hrr=True)
        with FakeProxy(payload=record, coalesce=True) as fake:
            proxy = {"host": "127.0.0.1", "port": fake.port,
                     "username": "user", "password": "secret"}
            sock, leftover = connect_via_proxy(proxy, "example.com", 443, 5)
            with sock:
                self.assertEqual(leftover, record)
        self.assertTrue(fake.request.startswith(
            b"CONNECT example.com:443 HTTP/1.1\r\n"))
        expected = base64.b64encode(b"user:secret")
        self.assertIn(b"Proxy-Authorization: Basic " + expected,
                      fake.request)

    def test_connect_failure_never_leaks_credentials(self):
        with FakeProxy(status=407) as fake:
            proxy = {"host": "127.0.0.1", "port": fake.port,
                     "username": "user", "password": "secret"}
            with self.assertRaises(ConnectionError) as ctx:
                connect_via_proxy(proxy, "example.com", 443, 5)
        self.assertIn("407", str(ctx.exception))
        self.assertNotIn("secret", str(ctx.exception))
        self.assertNotIn(base64.b64encode(b"user:secret").decode(),
                         str(ctx.exception))

    def test_probe_through_proxy_reports_transport(self):
        record = server_record(group=0x11EC, hrr=True)
        with FakeProxy(payload=record) as fake:
            env = {"https_proxy": f"http://127.0.0.1:{fake.port}"}
            original = tls_check.proxy_from_env
            tls_check.proxy_from_env = lambda host: original(host, env)
            try:
                result = tls_check.probe("example.com", 443, timeout=5)
            finally:
                tls_check.proxy_from_env = original
        self.assertEqual(result["group"], "X25519MLKEM768")
        self.assertEqual(result["transport"], "http-connect-proxy")
        self.assertNotIn("127.0.0.1", str(result))  # no proxy address


if __name__ == "__main__":
    unittest.main()
