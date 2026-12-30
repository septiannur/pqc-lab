import base64
import contextlib
import hashlib
import io
import json
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pqc_lab import tls_check  # noqa: E402
from pqc_lab.tls_check import (  # noqa: E402
    HRR_RANDOM, assess_peer_certificate, build_client_hello,
    build_hybrid_only_client_hello, connect_via_proxy,
    hostname_matches_san, parse_server_record, proxy_from_env,
    verify_terminator)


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

    def test_client_hello_offers_all_rfc10024_hybrids_in_order(self):
        # Iteration 41: FIPS-only servers may support only the
        # NIST-curve hybrids; offering just X25519MLKEM768 made them
        # read "classical" (false negative).
        hello = build_client_hello("example.com")
        offered = b"".join(struct.pack(">H", g) for g in
                           (0x11EC, 0x11EB, 0x11ED, 0x001D, 0x0017, 0x0018))
        self.assertIn(offered, hello)
        # Pure ML-KEM groups are labelled if seen, never offered.
        for group in (0x0200, 0x0201, 0x0202):
            self.assertNotIn(group, tls_check.OFFERED_GROUPS)

    def test_nist_curve_hybrid_hello_retry_request(self):
        for group, name in ((0x11EB, "SecP256r1MLKEM768"),
                            (0x11ED, "SecP384r1MLKEM1024")):
            result = parse_server_record(server_record(group=group, hrr=True))
            self.assertEqual(result["group"], name)
            self.assertTrue(result["post_quantum_hybrid"])
            self.assertEqual(result["group_status"],
                             "standardized-mlkem-hybrid")

    def test_pure_mlkem_labelled_not_hybrid(self):
        result = parse_server_record(
            server_record(group=0x0201, share_len=1184))
        self.assertEqual(result["group"], "MLKEM768")
        self.assertFalse(result["post_quantum_hybrid"])
        self.assertIn("pure-mlkem", result["group_status"])

    def test_alert_and_truncation(self):
        alert = b"\x15\x03\x03\x00\x02\x02\x28"
        self.assertEqual(parse_server_record(alert)["outcome"], "alert")
        with self.assertRaises(ValueError):
            parse_server_record(b"\x15\x03\x03\x00\x01\x02")  # short alert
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


class TestTerminatorVerification(unittest.TestCase):
    """Backlog #42: minted-cert proxy flagged, real origin passes."""

    def test_san_matching_rules(self):
        self.assertTrue(hostname_matches_san("example.com", ["example.com"]))
        self.assertTrue(hostname_matches_san("EXAMPLE.com.", ["example.com"]))
        self.assertTrue(hostname_matches_san("www.example.com",
                                             ["*.example.com"]))
        self.assertFalse(hostname_matches_san("example.com",
                                              ["*.example.com"]))
        self.assertFalse(hostname_matches_san("a.b.example.com",
                                              ["*.example.com"]))
        self.assertFalse(hostname_matches_san("badexample.com",
                                              ["*.example.com"]))
        self.assertFalse(hostname_matches_san("example.com", []))

    def _asset(self, **overrides):
        asset = {
            "subject": "CN=example.com", "issuer": "CN=Public CA",
            "subject_alt_names": ["example.com"],
            "not_valid_before": "2026-12-01T00:00:00Z",
            "not_valid_after": "2027-02-01T00:00:00Z",
            "signature_algorithm": "ecdsa-with-SHA256",
            "fingerprint_sha256": "ab" * 32,
        }
        asset.update(overrides)
        return asset

    def test_clean_public_certificate_has_no_signals(self):
        now = datetime(2026, 12, 29, tzinfo=timezone.utc)
        assessed = assess_peer_certificate("example.com", self._asset(),
                                           now=now)
        self.assertEqual(assessed["signals"], [])
        self.assertTrue(assessed["san_names_host"])
        self.assertEqual(assessed["validity_days"], 62.0)

    def test_minted_certificate_signals(self):
        # Iteration 39/40 live shape: SAN names the host, but validity
        # spans millennia -- impossible for a public CA (CA/B max).
        now = datetime(2026, 12, 29, tzinfo=timezone.utc)
        assessed = assess_peer_certificate(
            "example.com",
            self._asset(not_valid_before="1975-01-01T00:00:00Z",
                        not_valid_after="4096-01-01T00:00:00Z"),
            now=now)
        self.assertEqual(
            assessed["signals"],
            ["validity_774680d_exceeds_public_max_398d"])

    def test_validity_schedule_by_issuance_date(self):
        now = datetime(2026, 12, 29, tzinfo=timezone.utc)
        # Issued after 2026-03-15: 200-day public maximum, so a
        # 300-day certificate signals even though 398 would pass.
        assessed = assess_peer_certificate(
            "example.com",
            self._asset(not_valid_before="2026-06-01T00:00:00Z",
                        not_valid_after="2027-03-28T00:00:00Z"),
            now=now)
        self.assertIn("validity_300d_exceeds_public_max_200d",
                      assessed["signals"])

    def test_san_mismatch_expired_self_issued_signals(self):
        now = datetime(2026, 12, 29, tzinfo=timezone.utc)
        assessed = assess_peer_certificate(
            "example.com",
            self._asset(subject_alt_names=["other.example"],
                        not_valid_after="2026-12-15T00:00:00Z",
                        issuer="CN=example.com"),
            now=now)
        self.assertEqual(assessed["signals"],
                         ["san_does_not_name_host", "expired",
                          "self_issued"])

    @unittest.skipUnless(shutil.which("openssl"), "openssl required")
    def test_local_tls_server_direct_is_suspicious_not_proven(self):
        # Ground truth: a real local TLS server with a short-lived
        # self-signed SAN=localhost certificate. Direct transport runs
        # no control host, so interception can never be "proven" here;
        # self-issued + unverified chain = suspicious signals only.
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = f"{tmp}/cert.pem", f"{tmp}/key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec",
                 "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-keyout", key, "-out", cert, "-days", "30",
                 "-subj", "/CN=localhost",
                 "-addext", "subjectAltName=DNS:localhost"],
                check=True, capture_output=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            port = listener.getsockname()[1]

            def serve():
                # unverified inspection + verified attempt
                for _ in range(2):
                    conn, _ = listener.accept()
                    try:
                        with context.wrap_socket(conn, server_side=True):
                            pass
                    except (ssl.SSLError, OSError):
                        pass
                listener.close()

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            result = verify_terminator("localhost", port, timeout=5,
                                       use_proxy=False)
            thread.join(timeout=5)
        self.assertEqual(result["transport"], "direct")
        self.assertEqual(result["verdict"], "suspicious_signals")
        self.assertFalse(result["origin_claim_supported"])
        self.assertFalse(result["system_store_chain_verified"])
        self.assertIsNone(result["control_host_check"])
        peer = result["peer_certificate"]
        self.assertTrue(peer["san_names_host"])
        self.assertIn("self_issued", peer["signals"])
        self.assertNotIn("san_does_not_name_host", peer["signals"])


def alert_record(description=40, level=2):
    return b"\x15\x03\x03\x00\x02" + bytes([level, description])


def client_hello_extensions(record):
    """Parse a ClientHello record into {extension_type: body}."""
    assert record[0] == 0x16
    length = struct.unpack(">H", record[3:5])[0]
    handshake = record[5:5 + length]
    assert handshake[0] == 1  # client_hello
    body = handshake[4:]
    pos = 2 + 32  # legacy_version + random
    pos += 1 + body[pos]  # legacy_session_id
    pos += 2 + struct.unpack(">H", body[pos:pos + 2])[0]  # cipher suites
    pos += 1 + body[pos]  # compression methods
    ext_total = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    extensions = {}
    end = pos + ext_total
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack(">HH", body[pos:pos + 4])
        extensions[ext_type] = body[pos + 4:pos + 4 + ext_len]
        pos += 4 + ext_len
    assert pos == end
    return extensions


def offered_groups(extensions):
    body = extensions[10]  # supported_groups
    assert struct.unpack(">H", body[:2])[0] == len(body) - 2
    return [struct.unpack(">H", body[i:i + 2])[0]
            for i in range(2, len(body), 2)]


def offered_versions(extensions):
    body = extensions[43]  # supported_versions
    assert body[0] == len(body) - 1
    return [struct.unpack(">H", body[i:i + 2])[0]
            for i in range(1, len(body), 2)]


class FakeTlsServer:
    """Scripted loopback server: one response (or close) per connection.

    Records every ClientHello record received, in connection order, so
    tests can assert how many connections the probe opened and what
    each one offered.
    """

    def __init__(self, responses):
        self.responses = list(responses)
        self.hellos = []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        try:
            for response in self.responses:
                conn, _ = self.sock.accept()
                with conn:
                    conn.settimeout(5)
                    header = b""
                    while len(header) < 5:
                        chunk = conn.recv(5 - len(header))
                        if not chunk:
                            break
                        header += chunk
                    if len(header) < 5:
                        self.hellos.append(header)
                        continue
                    length = struct.unpack(">H", header[3:5])[0]
                    payload = b""
                    while len(payload) < length:
                        chunk = conn.recv(length - len(payload))
                        if not chunk:
                            break
                        payload += chunk
                    self.hellos.append(header + payload)
                    if response is not None:  # None: close, no record
                        conn.sendall(response)
        except OSError:
            pass
        finally:
            self.sock.close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.thread.join(timeout=5)
        self.sock.close()


class TestHybridSupportSecondProbe(unittest.TestCase):
    """Issue #10 item 5: key-share-preferring servers hid hybrid support."""

    def probe(self, responses):
        with FakeTlsServer(responses) as server:
            result = tls_check.probe("127.0.0.1", server.port, timeout=5,
                                     use_proxy=False)
        return result, server

    def test_key_share_preferring_hybrid_server(self):
        # Connection 1 prefers the received X25519 share; connection 2
        # (hybrid-only, empty key_share) reveals X25519MLKEM768 support.
        result, server = self.probe([
            server_record(group=0x001D, share_len=32),
            server_record(group=0x11EC, hrr=True),
        ])
        self.assertEqual(len(server.hellos), 2)
        self.assertEqual(result["group"], "x25519")  # first probe stands
        self.assertFalse(result["post_quantum_hybrid"])
        self.assertEqual(result["hybrid_support"], "supported_not_selected")
        self.assertEqual(result["second_probe"]["outcome"],
                         "hello_retry_request")
        self.assertEqual(result["second_probe"]["group"], "X25519MLKEM768")
        self.assertEqual(result["second_probe"]["group_codepoint"],
                         "0x11ec")
        self.assertIn("supported_not_selected", result["note"])
        # Second ClientHello: hybrid groups only, TLS 1.3 only, empty
        # client_shares vector.
        extensions = client_hello_extensions(server.hellos[1])
        self.assertEqual(offered_groups(extensions),
                         [0x11EC, 0x11EB, 0x11ED])
        self.assertEqual(offered_versions(extensions), [0x0304])
        self.assertEqual(extensions[51], b"\x00\x00")  # empty key_share
        self.assertIn(b"127.0.0.1", extensions[0])  # SNI kept

    def test_classical_only_server_not_supported(self):
        result, server = self.probe([
            server_record(group=0x001D, share_len=32),
            alert_record(40),  # handshake_failure
        ])
        self.assertEqual(len(server.hellos), 2)
        self.assertEqual(result["group"], "x25519")
        self.assertEqual(result["hybrid_support"], "not_supported")
        self.assertEqual(result["second_probe"]["outcome"], "alert")
        self.assertEqual(result["second_probe"]["alert_description"], 40)
        self.assertIsNone(result["second_probe"]["group"])

    def test_hybrid_preferring_server_single_connection(self):
        result, server = self.probe([server_record(group=0x11EC, hrr=True)])
        self.assertEqual(len(server.hellos), 1)
        self.assertTrue(result["post_quantum_hybrid"])
        self.assertEqual(result["hybrid_support"], "selected_or_requested")
        self.assertIsNone(result["second_probe"])

    def test_second_probe_close_is_undetermined_not_fatal(self):
        result, server = self.probe([
            server_record(group=0x001D, share_len=32),
            None,  # second connection closes without a record
        ])
        self.assertEqual(len(server.hellos), 2)
        self.assertEqual(result["group"], "x25519")  # first verdict kept
        self.assertFalse(result["post_quantum_hybrid"])
        self.assertEqual(result["hybrid_support"], "undetermined")
        self.assertEqual(result["second_probe"]["outcome"], "error")
        self.assertIn("closed", result["second_probe"]["error"])

    def test_first_probe_alert_no_second_connection(self):
        result, server = self.probe([alert_record(40)])
        self.assertEqual(len(server.hellos), 1)
        self.assertEqual(result["outcome"], "alert")
        self.assertEqual(result["hybrid_support"], "undetermined")
        self.assertIsNone(result["second_probe"])

    def test_second_probe_pre_standard_hrr_not_supported(self):
        # 0x6399 was not offered in the hybrid-only hello; naming it is
        # noncompliant and never counts as standardized support.
        result, _ = self.probe([
            server_record(group=0x001D, share_len=32),
            server_record(group=0x6399, hrr=True),
        ])
        self.assertEqual(result["hybrid_support"], "not_supported")
        self.assertEqual(result["second_probe"]["group"],
                         "X25519Kyber768Draft00")

    def test_hybrid_only_hello_structure(self):
        extensions = client_hello_extensions(
            build_hybrid_only_client_hello("example.com"))
        self.assertEqual(offered_groups(extensions),
                         [0x11EC, 0x11EB, 0x11ED])
        self.assertEqual(offered_versions(extensions), [0x0304])
        self.assertEqual(extensions[51], b"\x00\x00")
        self.assertIn(b"example.com", extensions[0])
        # First-probe defaults unchanged: classical fallbacks, TLS 1.2
        # offered, exactly one X25519 share.
        first = client_hello_extensions(build_client_hello("example.com"))
        self.assertEqual(offered_groups(first),
                         [0x11EC, 0x11EB, 0x11ED, 0x001D, 0x0017, 0x0018])
        self.assertEqual(offered_versions(first), [0x0304, 0x0303])
        share = first[51]
        self.assertEqual(struct.unpack(">H", share[:2])[0], 36)
        self.assertEqual(struct.unpack(">HH", share[2:6]), (0x001D, 32))
        self.assertEqual(len(share), 2 + 36)

    def test_second_probe_opens_fresh_connect_tunnel(self):
        # Through a proxy, each probe must CONNECT anew: reusing the
        # first tunnel would send the hybrid-only hello to a server
        # that already answered (and may have closed).
        payloads = [server_record(group=0x001D, share_len=32),
                    server_record(group=0x11EC, hrr=True)]
        requests = []
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        port = listener.getsockname()[1]

        def serve():
            try:
                for payload in payloads:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(5)
                        request = b""
                        while b"\r\n\r\n" not in request:
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            request += chunk
                        requests.append(request)
                        conn.sendall(b"HTTP/1.1 200 X\r\n\r\n")
                        conn.recv(65536)  # swallow the ClientHello
                        conn.sendall(payload)
            except OSError:
                pass
            finally:
                listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        env = {"https_proxy": f"http://127.0.0.1:{port}"}
        original = tls_check.proxy_from_env
        tls_check.proxy_from_env = lambda host: original(host, env)
        try:
            result = tls_check.probe("example.com", 443, timeout=5)
        finally:
            tls_check.proxy_from_env = original
            thread.join(timeout=5)
        self.assertEqual(len(requests), 2)
        for request in requests:
            self.assertTrue(request.startswith(
                b"CONNECT example.com:443 HTTP/1.1\r\n"))
        self.assertEqual(result["hybrid_support"], "supported_not_selected")
        self.assertEqual(result["transport"], "http-connect-proxy")

    def test_main_exit_zero_when_supported_not_selected(self):
        with FakeTlsServer([
                server_record(group=0x001D, share_len=32),
                server_record(group=0x11EC, hrr=True)]) as server:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = tls_check.main(
                    ["127.0.0.1", str(server.port), "--no-proxy",
                     "--timeout", "5"])
        self.assertEqual(code, 0)
        printed = json.loads(out.getvalue())
        self.assertEqual(printed["hybrid_support"],
                         "supported_not_selected")
        self.assertFalse(printed["post_quantum_hybrid"])


if __name__ == "__main__":
    unittest.main()
