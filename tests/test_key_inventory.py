import base64
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pqc_lab.key_inventory import (evaluate_validity, inventory,
                                   inventory_text, link_chains)


def _len(n):
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def _oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    out = bytes([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        encoded = [arc & 0x7F]
        arc >>= 7
        while arc:
            encoded.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(encoded))
    return _tlv(0x06, out)


def _spki(oid, key=b"\x01" * 32, params=b""):
    alg = _tlv(0x30, _oid(oid) + params)
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + key))


def _pem(label, der):
    body = base64.encodebytes(der).decode()
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n"


def _cert(spki_der, sig_oid="1.2.840.113549.1.1.11"):
    empty_seq = _tlv(0x30, b"")
    tbs = _tlv(0x30, _tlv(0xA0, _tlv(0x02, b"\x02")) + _tlv(0x02, b"\x01")
               + _tlv(0x30, _oid(sig_oid)) + empty_seq + empty_seq
               + empty_seq + spki_der)
    return _tlv(0x30, tbs + _tlv(0x30, _oid(sig_oid))
                + _tlv(0x03, b"\x00\xff"))


def _name(rdns):
    # rdns: list of RDNs, each a list of (oid, tag, value-bytes)
    out = b""
    for rdn in rdns:
        atvs = b"".join(_tlv(0x30, _oid(oid) + _tlv(tag, value))
                        for oid, tag, value in rdn)
        out += _tlv(0x31, atvs)
    return _tlv(0x30, out)


def _cert_full(spki_der, issuer, validity, subject,
               sig_oid="1.2.840.113549.1.1.11", extensions=b""):
    tbs = _tlv(0x30, _tlv(0xA0, _tlv(0x02, b"\x02")) + _tlv(0x02, b"\x01")
               + _tlv(0x30, _oid(sig_oid)) + issuer + validity + subject
               + spki_der + extensions)
    return _tlv(0x30, tbs + _tlv(0x30, _oid(sig_oid))
                + _tlv(0x03, b"\x00\xff"))


def _ssh_line(key_type, fields):
    blob = b""
    for field in [key_type.encode()] + fields:
        blob += struct.pack(">I", len(field)) + field
    return f"{key_type} {base64.b64encode(blob).decode()} user@host\n"


class KeyInventoryTest(unittest.TestCase):
    def test_classical_and_pqc_spki(self):
        rsa_key = _tlv(0x30, _tlv(0x02, b"\x00" + b"\x80" + b"\x00" * 255)
                       + _tlv(0x02, b"\x01\x00\x01"))
        text = "".join([
            _pem("PUBLIC KEY", _spki("1.2.840.113549.1.1.1", rsa_key,
                                     _tlv(0x05, b""))),
            _pem("PUBLIC KEY", _spki("1.2.840.10045.2.1", b"\x04" + b"\x01" * 64,
                                     _oid("1.2.840.10045.3.1.7"))),
            _pem("PUBLIC KEY", _spki("1.3.101.112")),
            _pem("PUBLIC KEY", _spki("2.16.840.1.101.3.4.3.18", b"\x02" * 1952)),
            _pem("PUBLIC KEY", _spki("2.16.840.1.101.3.4.4.2", b"\x03" * 1184)),
            _pem("PUBLIC KEY", _spki("2.16.840.1.101.3.4.3.20", b"\x04" * 32)),
            _pem("PUBLIC KEY", _spki("1.2.3.4.5")),
        ])
        assets, skipped = inventory_text(text, "keys.pem")
        self.assertEqual(skipped, 0)
        by_algo = {a["algorithm"]: a for a in assets}
        self.assertEqual(by_algo["RSA"]["key_bits"], 2048)
        self.assertTrue(by_algo["RSA"]["quantum_vulnerable"])
        self.assertIn("EC P-256", by_algo)
        self.assertTrue(by_algo["Ed25519"]["quantum_vulnerable"])
        self.assertFalse(by_algo["ML-DSA-65"]["quantum_vulnerable"])
        self.assertEqual(by_algo["ML-DSA-65"]["public_key_bytes"], 1952)
        self.assertFalse(by_algo["ML-KEM-768"]["quantum_vulnerable"])
        self.assertFalse(by_algo["SLH-DSA-SHA2-128s"]["quantum_vulnerable"])
        self.assertIsNone(by_algo["unknown (1.2.3.4.5)"]["quantum_vulnerable"])

    def test_certificate_subject_and_signature(self):
        text = _pem("CERTIFICATE", _cert(_spki("1.3.101.112"),
                                         "1.2.840.10045.4.3.2"))
        assets, _ = inventory_text(text, "cert.pem")
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["kind"], "certificate")
        self.assertEqual(assets[0]["algorithm"], "Ed25519")
        self.assertEqual(assets[0]["signature_algorithm"],
                         "ecdsa-with-SHA256")

    def test_certificate_names_and_validity(self):
        issuer = _name([[("2.5.4.3", 0x0C, "Example CA".encode())],
                        [("2.5.4.6", 0x13, b"ID")]])
        # multi-valued RDN, comma escaping, BMPString, unknown attr OID
        subject = _name([
            [("2.5.4.3", 0x0C, "a,b.test".encode()),
             ("2.5.4.11", 0x0C, b"Ops")],
            [("2.5.4.10", 0x1E, "Contoh".encode("utf-16-be"))],
            [("1.2.3.4", 0x0C, b"x")],
        ])
        validity = _tlv(0x30, _tlv(0x17, b"260101120000+0700")
                        + _tlv(0x18, b"20491231235959Z"))
        text = _pem("CERTIFICATE", _cert_full(
            _spki("1.3.101.112"), issuer, validity, subject))
        assets, _ = inventory_text(text, "cert.pem")
        self.assertEqual(assets[0]["issuer"], "CN=Example CA, C=ID")
        self.assertEqual(assets[0]["subject"],
                         "CN=a\\,b.test+OU=Ops, O=Contoh, 1.2.3.4=x")
        # UTCTime +0700 converted to UTC; GeneralizedTime as-is
        self.assertEqual(assets[0]["not_valid_before"],
                         "2026-01-01T05:00:00Z")
        self.assertEqual(assets[0]["not_valid_after"],
                         "2049-12-31T23:59:59Z")

    def test_certificate_empty_name_and_bad_time_omitted(self):
        empty = _tlv(0x30, b"")
        validity = _tlv(0x30, _tlv(0x17, b"991332120000Z")
                        + _tlv(0x17, b"not-a-time"))
        text = _pem("CERTIFICATE", _cert_full(
            _spki("1.3.101.112"), empty, validity, empty))
        assets, _ = inventory_text(text, "cert.pem")
        self.assertEqual(len(assets), 1)  # asset stands, fields absent
        for field in ("subject", "issuer", "not_valid_before",
                      "not_valid_after"):
            self.assertNotIn(field, assets[0])

    def test_certificate_san_dns_names(self):
        # SAN ext (critical) with dNSName + IP + email; only DNS kept,
        # plus a decoy non-SAN extension before it.
        names = _tlv(0x30, _tlv(0x82, b"leaf.example.test")
                     + _tlv(0x87, bytes([127, 0, 0, 1]))
                     + _tlv(0x81, b"ops@example.test")
                     + _tlv(0x82, b"*.example.test"))
        san_ext = _tlv(0x30, _oid("2.5.29.17") + _tlv(0x01, b"\xff")
                       + _tlv(0x04, names))
        decoy = _tlv(0x30, _oid("2.5.29.19") + _tlv(0x04, _tlv(0x30, b"")))
        extensions = _tlv(0xA3, _tlv(0x30, decoy + san_ext))
        empty = _tlv(0x30, b"")
        validity = _tlv(0x30, _tlv(0x17, b"260101000000Z")
                        + _tlv(0x17, b"270101000000Z"))
        text = _pem("CERTIFICATE", _cert_full(
            _spki("1.3.101.112"), empty, validity, empty,
            extensions=extensions))
        assets, _ = inventory_text(text, "cert.pem")
        self.assertEqual(assets[0]["subject_alt_names"],
                         ["leaf.example.test", "*.example.test"])

    def test_expiry_evaluation_boundaries(self):
        base = {"kind": "certificate",
                "not_valid_before": "2026-01-01T00:00:00Z",
                "not_valid_after": "2026-01-31T00:00:00Z"}
        cases = [
            ("2025-12-31T23:59:59Z", "not_yet_valid", 30),
            ("2026-01-01T00:00:00Z", "expiring", 30),   # exactly 30d left
            ("2025-12-31T00:00:00Z", "not_yet_valid", 31),
            ("2026-01-30T12:00:00Z", "expiring", 0),
            ("2026-01-31T00:00:00Z", "expiring", 0),    # expiry instant
            ("2026-01-31T00:00:01Z", "expired", -1),
        ]
        for now, status, days in cases:
            asset = evaluate_validity(dict(base), now)
            self.assertEqual(asset["validity_status"], status, now)
            self.assertEqual(asset["days_until_expiry"], days, now)
        # wider window / valid / no-validity-no-flag
        asset = evaluate_validity(dict(base), "2026-01-01T00:00:00Z",
                                  expiring_within_days=29)
        self.assertEqual(asset["validity_status"], "valid")
        bare = evaluate_validity({"kind": "certificate"},
                                 "2026-01-01T00:00:00Z")
        self.assertNotIn("validity_status", bare)
        with self.assertRaises(ValueError):
            evaluate_validity(dict(base), "2026-01-01T00:00:00Z",
                              expiring_within_days=-1)

    def test_inventory_summary_counts_expiry(self):
        empty = _tlv(0x30, b"")
        def cert(not_before, not_after):
            validity = _tlv(0x30, _tlv(0x17, not_before)
                            + _tlv(0x17, not_after))
            return _pem("CERTIFICATE", _cert_full(
                _spki("1.3.101.112"), empty, validity, empty))
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "expired.pem").write_text(
                cert(b"250101000000Z", b"260101000000Z"))
            Path(tmp, "soon.pem").write_text(
                cert(b"260101000000Z", b"260120000000Z"))
            Path(tmp, "future.pem").write_text(
                cert(b"270101000000Z", b"280101000000Z"))
            report = inventory(tmp, now="2026-01-10T00:00:00Z")
        self.assertEqual(report["evaluated_at"], "2026-01-10T00:00:00Z")
        self.assertEqual(report["summary"]["certificates_expired"], 1)
        self.assertEqual(report["summary"]["certificates_expiring"], 1)
        self.assertEqual(report["summary"]["certificates_not_yet_valid"], 1)


    def _chain_cert(self, subject, issuer, ski=None, aki=None, serial=b"\x01"):
        def name(cn):
            return _name([[("2.5.4.3", 0x0C, cn.encode())]])
        exts = b""
        if ski:
            exts += _tlv(0x30, _oid("2.5.29.14")
                         + _tlv(0x04, _tlv(0x04, ski)))
        if aki:
            exts += _tlv(0x30, _oid("2.5.29.35")
                         + _tlv(0x04, _tlv(0x30, _tlv(0x80, aki))))
        extensions = _tlv(0xA3, _tlv(0x30, exts)) if exts else b""
        validity = _tlv(0x30, _tlv(0x17, b"260101000000Z")
                        + _tlv(0x17, b"270101000000Z"))
        der = _cert_full(_spki("1.3.101.112"), name(issuer), validity,
                         name(subject), extensions=extensions)
        # distinct serials -> distinct fingerprints for same-name certs
        return der.replace(b"\x02\x01\x01\x30", b"\x02\x01" + serial + b"\x30", 1)

    def _linked(self, ders):
        text = "".join(_pem("CERTIFICATE", d) for d in ders)
        assets, _ = inventory_text(text, "chain.pem")
        link_chains(assets)
        return assets

    def test_chain_linkage_root_intermediate_leaf_orphan(self):
        root = self._chain_cert("Root", "Root", ski=b"\xaa" * 4, aki=b"\xaa" * 4)
        inter = self._chain_cert("Inter", "Root", ski=b"\xbb" * 4,
                                 aki=b"\xaa" * 4, serial=b"\x02")
        leaf = self._chain_cert("leaf.test", "Inter", aki=b"\xbb" * 4,
                                serial=b"\x03")
        orphan = self._chain_cert("orphan.test", "Absent CA", serial=b"\x04")
        assets = self._linked([leaf, orphan, root, inter, root])  # dup root
        by_subject = {}
        for a in assets:
            by_subject.setdefault(a["subject"], []).append(a)
        self.assertEqual(by_subject["CN=Root"][0]["chain_status"],
                         "self_issued")
        self.assertEqual(by_subject["CN=Root"][0]["chain_depth"], 0)
        self.assertEqual(by_subject["CN=Inter"][0]["chain_status"], "linked")
        self.assertEqual(by_subject["CN=Inter"][0]["chain_depth"], 1)
        self.assertEqual(by_subject["CN=leaf.test"][0]["chain_depth"], 2)
        self.assertEqual(
            by_subject["CN=leaf.test"][0]["issuer_fingerprint_sha256"],
            by_subject["CN=Inter"][0]["fingerprint_sha256"])
        self.assertEqual(by_subject["CN=orphan.test"][0]["chain_status"],
                         "orphan")
        self.assertNotIn("chain_depth", by_subject["CN=orphan.test"][0])
        # duplicate copies share one identity/status
        self.assertEqual(len(by_subject["CN=Root"]), 2)
        self.assertEqual(by_subject["CN=Root"][1]["chain_status"],
                         "self_issued")

    def test_chain_ambiguous_name_and_aki_disambiguation(self):
        root_a = self._chain_cert("Shared CA", "Shared CA", ski=b"\x01" * 4,
                                  aki=b"\x01" * 4)
        root_b = self._chain_cert("Shared CA", "Shared CA", ski=b"\x02" * 4,
                                  aki=b"\x02" * 4, serial=b"\x02")
        no_aki = self._chain_cert("a.test", "Shared CA", serial=b"\x03")
        with_aki = self._chain_cert("b.test", "Shared CA", aki=b"\x02" * 4,
                                    serial=b"\x04")
        rekeyed = self._chain_cert("c.test", "Shared CA", aki=b"\x09" * 4,
                                   serial=b"\x05")
        assets = self._linked([root_a, root_b, no_aki, with_aki, rekeyed])
        by_subject = {a["subject"]: a for a in assets
                      if a["subject"] != "CN=Shared CA"}
        self.assertEqual(by_subject["CN=a.test"]["chain_status"],
                         "ambiguous")
        self.assertEqual(
            len(by_subject["CN=a.test"]["issuer_candidate_fingerprints"]), 2)
        self.assertEqual(by_subject["CN=b.test"]["chain_status"], "linked")
        self.assertEqual(by_subject["CN=c.test"]["chain_status"], "orphan")
        self.assertIn("rekeyed", by_subject["CN=c.test"]["chain_note"])

    def test_chain_cycle_and_unknown(self):
        a = self._chain_cert("A", "B")
        b = self._chain_cert("B", "A", serial=b"\x02")
        assets = self._linked([a, b])
        for asset in assets:  # linked to each other, no self-issued root
            self.assertEqual(asset["chain_status"], "linked")
            self.assertNotIn("chain_depth", asset)
        empty = _tlv(0x30, b"")
        validity = _tlv(0x30, _tlv(0x17, b"260101000000Z")
                        + _tlv(0x17, b"270101000000Z"))
        assets, _ = inventory_text(_pem("CERTIFICATE", _cert_full(
            _spki("1.3.101.112"), empty, validity, empty)), "bare.pem")
        link_chains(assets)
        self.assertEqual(assets[0]["chain_status"], "unknown")


    def test_der_binary_files(self):
        cert = _cert(_spki("1.3.101.112"))
        spki = _spki("2.16.840.1.101.3.4.3.18", b"\x02" * 1952)
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "cert.der").write_bytes(cert + b"\n")
            Path(tmp, "key.cer").write_bytes(spki)
            # private-key-shaped DER (PKCS#8: int, alg seq, octet string)
            Path(tmp, "priv.der").write_bytes(_tlv(
                0x30, _tlv(0x02, b"\x00")
                + _tlv(0x30, _oid("1.3.101.112"))
                + _tlv(0x04, b"\x00" * 34)))
            Path(tmp, "junk.der").write_bytes(b"\x30\x03\x02\x01\x00junk")
            Path(tmp, "cert.bin").write_bytes(cert)  # wrong suffix: skipped
            # last signature byte is a whitespace value: exact bytes must
            # win over stripping (regression: strip() truncated real DER)
            Path(tmp, "ws.der").write_bytes(cert[:-1] + b"\x0a")
            report = inventory(tmp)
        by_file = {a["file"]: a for a in report["assets"]}
        self.assertEqual(set(by_file), {"cert.der", "key.cer", "ws.der"})
        self.assertEqual(by_file["cert.der"]["kind"], "certificate")
        self.assertEqual(by_file["key.cer"]["algorithm"], "ML-DSA-65")
        self.assertEqual(report["summary"]["total"], 3)

    def test_ssh_keys_and_type_mismatch(self):
        modulus = b"\x00\x80" + b"\x00" * 255
        text = (_ssh_line("ssh-rsa", [b"\x01\x00\x01", modulus])
                + _ssh_line("ssh-ed25519", [b"\x05" * 32])
                + _ssh_line("ssh-xmss@openssh.com", [b"\x06" * 64])
                # blob claims a different type than the line: rejected
                + _ssh_line("ssh-ed25519", [b"\x05" * 32]).replace(
                    "ssh-ed25519", "ssh-rsa", 1))
        assets, _ = inventory_text(text, "authorized_keys")
        self.assertEqual([a["algorithm"] for a in assets],
                         ["RSA", "Ed25519", "XMSS"])
        self.assertEqual(assets[0]["key_bits"], 2048)
        self.assertFalse(assets[2]["quantum_vulnerable"])

    def test_private_keys_counted_not_parsed_and_garbage_ignored(self):
        text = (_pem("PRIVATE KEY", b"\x30\x03\x02\x01\x00")
                + "-----BEGIN CERTIFICATE-----\nnot!base64\n"
                  "-----END CERTIFICATE-----\n"
                + _pem("CERTIFICATE", b"\x30\x00"))
        assets, skipped = inventory_text(text, "mixed.pem")
        self.assertEqual(assets, [])
        self.assertEqual(skipped, 1)

    def test_directory_inventory_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.pub").write_text(
                _ssh_line("ssh-ed25519", [b"\x05" * 32]))
            Path(tmp, "b.pem").write_text(
                _pem("PUBLIC KEY", _spki("2.16.840.1.101.3.4.3.18",
                                         b"\x02" * 1952)))
            Path(tmp, "blob.bin").write_bytes(b"\x00\x01\x02")
            report = inventory(tmp)
        self.assertEqual(report["summary"]["total"], 2)
        self.assertEqual(report["summary"]["quantum_vulnerable"], 1)
        self.assertEqual(report["summary"]["post_quantum"], 1)


if __name__ == "__main__":
    unittest.main()
