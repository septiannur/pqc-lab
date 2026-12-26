import base64
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pqc_lab.key_inventory import inventory, inventory_text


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
