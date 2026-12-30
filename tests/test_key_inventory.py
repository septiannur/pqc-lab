import base64
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pqc_lab.key_inventory import (check_revocation, evaluate_validity,
                                   exit_code_for_summary, inventory,
                                   inventory_text, link_chains,
                                   match_trust_lines, parse_krl,
                                   verify_certificate_signature)


def _len(n):
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def _oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    # X.690: first subidentifier is one base-128 value 40*arc0+arc1,
    # multi-byte when arc0=2 and arc1 >= 40 (e.g. 2.48, 2.999).
    values = [arcs[0] * 40 + arcs[1]] + arcs[2:]
    out = b""
    for arc in values:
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


def _crl_der(sig_oid="1.2.840.113549.1.1.11", revoked=0):
    issuer = _name([[("2.5.4.3", 0x0C, b"Test CA")]])
    entries = b"".join(
        _tlv(0x30, _tlv(0x02, bytes([i + 1]))
             + _tlv(0x17, b"261201000000Z"))
        for i in range(revoked))
    tbs = _tlv(0x30, _tlv(0x02, b"\x01")
               + _tlv(0x30, _oid(sig_oid)) + issuer
               + _tlv(0x17, b"261229141303Z")
               + _tlv(0x17, b"270128141303Z")
               + (_tlv(0x30, entries) if revoked else b""))
    return _tlv(0x30, tbs + _tlv(0x30, _oid(sig_oid))
                + _tlv(0x03, b"\x00\xff"))


def _pkcs7_signed_der(certs):
    signed = _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x31, b"")
                  + _tlv(0x30, _oid("1.2.840.113549.1.7.1"))
                  + _tlv(0xA0, b"".join(certs)) + _tlv(0x31, b""))
    return _tlv(0x30, _oid("1.2.840.113549.1.7.2")
                + _tlv(0xA0, signed))


def _ssh_line(key_type, fields):
    blob = b""
    for field in [key_type.encode()] + fields:
        blob += struct.pack(">I", len(field)) + field
    return f"{key_type} {base64.b64encode(blob).decode()} user@host\n"


# Real throwaway certificates generated with OpenSSL 3.0 on 2026-12-27
# (keys deleted, none committed): RSA root -> EC P-384 intermediate ->
# Ed25519 leaf, an RSA-PSS-signed leaf, Ed448 and DSA self-signed, and
# a leaf naming the intermediate as issuer but signed by a same-name
# attacker CA. `openssl verify` accepts the real chain and rejects
# the forged leaf against it.
_REAL_CERTS = {
    "root": """-----BEGIN CERTIFICATE-----
MIIDRzCCAi+gAwIBAgIUMTgeXvjWdw39GUl8KO9SIqKQPSowDQYJKoZIhvcNAQEL
BQAwMzELMAkGA1UEBhMCSUQxDzANBgNVBAoMBkNvbnRvaDETMBEGA1UEAwwKUFFD
MzIgUm9vdDAeFw0yNjEyMjcxNDExMDFaFw0zNjEyMjQxNDExMDFaMDMxCzAJBgNV
BAYTAklEMQ8wDQYDVQQKDAZDb250b2gxEzARBgNVBAMMClBRQzMyIFJvb3QwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDd6gODFCLTiaOe5iWTjIqmi4hd
X4plyXJ+S/3v5DGV3F1W7RqnKlpooywA6sVZUcyHqesrh0nPZNMDVjDU6z0wA4CZ
yumNwwjl3ueKxvdg+2+H4mWTArDlYbmrSaIxHXPSgfMDLuILF5LzekXp818+q+5D
jWthUMmTTuKVckrpp4zhKzJI4iAZdt5V9F+5dJxhECGRfWYf6h4+qd6vSHBErt+e
nnhI1vcqcZ42F75F1CYhXGRhjaCN/d/5OYtZZpquTQZ0V/coqz90jcAmLwgv1TFn
CW2VFYDLPQPE7QcBIcsYRiA62607q5LIZKcO8kYgEfYwheh03x+oV1EkVNxZAgMB
AAGjUzBRMB8GA1UdIwQYMBaAFEdsgshtSEzUUkwF77thQOADhl7lMA8GA1UdEwEB
/wQFMAMBAf8wHQYDVR0OBBYEFEdsgshtSEzUUkwF77thQOADhl7lMA0GCSqGSIb3
DQEBCwUAA4IBAQA7nqWtfnk87xvYCcflRtOOq3xgmhuyxmzDyylu4dYj539zcWfY
aMKxF22Grx+eF8l06jsK1du5U7oIUNQfS+yuOsbsXY2QKQFmSpHAohg9/sJkN/iR
TLAe3lEutO4ugtKpRlVqo28rAX/dgyOxI74rq6S5dh5mg5hO1lDpNDgLXtf5GcKz
ohARscy3bKaFI7hphuuC3l09Vq+0rmf7TDFrMiGoSovPA9B7S4dYkZ3KvpALvCD1
Q1lhbFSeB9oW+1APjIHugGiifwOoAsoE4HKVpj3TahherhWncDfL4K5aIzd7a8Y7
B3iIrMkqtH1nY2K/1AK1auH1tLZUsgFTbUAz
-----END CERTIFICATE-----
""",
    "inter": """-----BEGIN CERTIFICATE-----
MIICpDCCAYygAwIBAgIUJk9Ce4aFGDjOXMdUy9QNcHJisVswDQYJKoZIhvcNAQEL
BQAwMzELMAkGA1UEBhMCSUQxDzANBgNVBAoMBkNvbnRvaDETMBEGA1UEAwwKUFFD
MzIgUm9vdDAeFw0yNjEyMjcxNDExMDFaFw0zMTEyMjYxNDExMDFaMDsxCzAJBgNV
BAYTAklEMQ8wDQYDVQQKDAZDb250b2gxGzAZBgNVBAMMElBRQzMyIEludGVybWVk
aWF0ZTB2MBAGByqGSM49AgEGBSuBBAAiA2IABIweiW3QjYUJ4ZEPu2u8rYHy4Etm
EYwvGVsRMovMdfGIwy67EQys3J+QFdlnlRjZSo4U72m0jUGPpfKPw1jWa3mn38cd
cEvekGLY7Rl5yON/52vL88Fa+3ZBvtYGtZ5PRqNWMFQwEgYDVR0TAQH/BAgwBgEB
/wIBADAdBgNVHQ4EFgQUZQIQu2Nwr8lbOVqkmBzlp6bjcCMwHwYDVR0jBBgwFoAU
R2yCyG1ITNRSTAXvu2FA4AOGXuUwDQYJKoZIhvcNAQELBQADggEBABLQgshxCVSz
GHeTUfgghxygtKDlzWjDZ3+rZ+s7E+712NsghzuRGMVcoBLZPz+sv1x8yLuB0lYp
8UzqfUzokPoCzhTHzS4CcTYJTlxtZGoyGbXJa2aWhy0LoBKKO2D3tsnLIaXapu0+
KdZxzVdVRZ1pK/AQPKV4RjGdJEJ2FdCl0KRZVRaFMzALdNxy23bQ4KFpSf2APVFI
ueaQq8ek9Apy3m8scGZOfXEbu6kV+Sz8zrg3iwqky8WtECj1cfejHH4H30bNdbWx
5L01mB9Yh77zceDGSJHzqXmg4HSneD+utqAGTt91m+Y8GwUdvhDVxMzVa3P6Lmxa
0FZeDMA917o=
-----END CERTIFICATE-----
""",
    "leaf": """-----BEGIN CERTIFICATE-----
MIIBqTCCATCgAwIBAgIUfIdfMHWhqwfu3UYXv/q4stIScZ4wCgYIKoZIzj0EAwIw
OzELMAkGA1UEBhMCSUQxDzANBgNVBAoMBkNvbnRvaDEbMBkGA1UEAwwSUFFDMzIg
SW50ZXJtZWRpYXRlMB4XDTI2MTIyNzE0MTEwMVoXDTI4MTIyNjE0MTEwMVowHDEa
MBgGA1UEAwwRbGVhZi5leGFtcGxlLnRlc3QwKjAFBgMrZXADIQASPFTiaoebXhTG
C1pQVpYSZIFifmdKnyxZHwK45pGWfqNgMF4wHAYDVR0RBBUwE4IRbGVhZi5leGFt
cGxlLnRlc3QwHwYDVR0jBBgwFoAUZQIQu2Nwr8lbOVqkmBzlp6bjcCMwHQYDVR0O
BBYEFIL/cZEbwdz96XPbx509ALUQry/cMAoGCCqGSM49BAMCA2cAMGQCMGe5fAVs
uXSCw1zNjFPKFU+ODEgQ+zoX0AB5HUv2U7ovZYf6rvMRPa4EDu1JRnrnFgIwOmWC
A0TralXI/gGf/nKX/xy3TMXslMZPIIoeyuX3oqSYx5Ytf1DYApLq7q6/JZiX
-----END CERTIFICATE-----
""",
    "pssleaf": """-----BEGIN CERTIFICATE-----
MIICcjCCASYCFCZPQnuGhRg4zlzHVMvUDXByYrFcMEEGCSqGSIb3DQEBCjA0oA8w
DQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIBBQCiAwIB
IDAzMQswCQYDVQQGEwJJRDEPMA0GA1UECgwGQ29udG9oMRMwEQYDVQQDDApQUUMz
MiBSb290MB4XDTI2MTIyNzE0MTEwMloXDTI4MTIyNjE0MTEwMlowGzEZMBcGA1UE
AwwQcHNzLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIgf
nrCUZz7J3xy5MrAbPMasc910VRofHsfOwD31YhUlElQJMgAKALQEF+2NyHzLgjid
i+YBOONsnI3E4cT1FWQwQQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgEFAKEc
MBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEFAKIDAgEgA4IBAQBlF/nfQy/+HTo4
D1G8aLgYeluY6RUARUaiFM4jGLCs1IrAA3pMMbCv438YOgQscVE4ebhBApTk2YoT
thbNOb6KQqLNmyA7Kko2KBLomhh6+SjRk4HpdTtMJYwEN5THqYO9AEPNourNDutg
23q5j0M+z1MbLNrUYZ9kGcwoAchCuMqIbFwKtRPebxhZ7eUKLwW8erw/JKa2jAO4
ScAIV4Gric8ta4d8dXR15UfmB1GdKyoD7oVtS6tQdtaQJLkbbhsa/4BQwp/ygYiH
Xwu7T/Pj/v6pyzsHoLQ9yPL/HoIpe0p/fe9a6OsCUUhfrq8cmqtk0i10+1NZY1Fi
4j0+JMRs
-----END CERTIFICATE-----
""",
    "ed448": """-----BEGIN CERTIFICATE-----
MIIBmjCCARqgAwIBAgIUPMYnMxlo/Zlm6RW1vCQzyordsucwBQYDK2VxMB0xGzAZ
BgNVBAMMEmVkNDQ4LmV4YW1wbGUudGVzdDAeFw0yNjEyMjcxNDExMDJaFw0yNzEy
MjcxNDExMDJaMB0xGzAZBgNVBAMMEmVkNDQ4LmV4YW1wbGUudGVzdDBDMAUGAytl
cQM6AKsVBDcrS5JOLXFIEaOW2VKH7EI0upYxtPHKALD9egfDDBoCdzLirR9GUV8f
wn3o+tceJ+JWa08MAKNTMFEwHQYDVR0OBBYEFMv4rlUlpPHIslrQvPTlEtCBJpIv
MB8GA1UdIwQYMBaAFMv4rlUlpPHIslrQvPTlEtCBJpIvMA8GA1UdEwEB/wQFMAMB
Af8wBQYDK2VxA3MA/510FwMS1BkT70U26N7DV4AHdG28dFofH7fXYvC9oaCkJ7NN
5do+OKGxprQPl1YZulR8PzdTiLaAWWLwDqhbr/rMBEinNUg6xHKACOLKOzNb0MyT
k9rLiWVCvXYcmsRDojZpNJufhdoghexp79i0nBIA
-----END CERTIFICATE-----
""",
    "dsa": """-----BEGIN CERTIFICATE-----
MIIEbzCCBB2gAwIBAgIUICSFCpJcM7fnI11B8hkdxlla/P8wCwYJYIZIAWUDBAMC
MBsxGTAXBgNVBAMMEGRzYS5leGFtcGxlLnRlc3QwHhcNMjYxMjI3MTQxMTAyWhcN
MjcxMjI3MTQxMTAyWjAbMRkwFwYDVQQDDBBkc2EuZXhhbXBsZS50ZXN0MIIDQjCC
AjUGByqGSM44BAEwggIoAoIBAQCJxAimA4W10VNE4AD49XQEyB3d45RtNbmNJgwa
ZpB86tZ7eHCsAfb/tYZzB+2DC+5UH8jOtBISjz2N/W4sPPLA0W4d39F1xILKpWas
cafA7Kem3gbghfUQ1P5143oVe24ToDO8Tafze4rqXTe8CJpTULst2QEKZe3385eO
GW8Lswe3CZl9wrTTK/SRby8XtYUdnjLnv5NxRXEw8GkbVI7r4fyai6gmZVDMoeQt
b85w7gwMIACKnPdi6SYxJ65ji6Wn3w/izJUwblrRFQvEsYwJHtb3JdSwTaRox/Ry
UuNby/F5cCoPyoMmU66PEkqgsbfNcEogVaJnUDDztrVMWxA/Ah0AjQSdcd7fgXTg
xHCwyhAp2sjJCyZygMwV0/BoWQKCAQB8+U7QtMrjZe6PT3y8lpyYnfOpENX0WB44
VP7yJnsxLErPNT3JfGvvx4rLe39pwTNkU4lijgJ4ixBNhiIhWpwFjhCGzsepA3my
rlUJSxQDNwZB9dqVV7Cz7KoT9Z5XzM90EbtKDgafAJrE72PVDkeT54XYeuja2ExN
16HNm9qyMmZgWfZObIZrM8N6/D+Iy/b+IsqSVBqJHl82VsW/mLIv6+zEuEnIrJbZ
Hajd4o/lAj61m71/ZYRaPDOw3H0s6rJQbuUbwzTK/cvytDIc8rJVL3fsyMdVcJLo
ktDPSw7RTKJ8G0qN3lmuiHYTgaMbvVhOjFklY83sT5BlHensmZM1A4IBBQACggEA
dLtzicayrypBRy/um/PoEasekmM7VCHc9o4hOYcGzGz4tYvaZ4mi9fHacQW4cCp5
sNs1gKtsm15QjUxFj/kyiN+qy4rbTwJ9P7q7W9LE0y+Cd4nFKIZzxU2aXYIemQEG
EJmoMxt4qISRi91ssbQSgNEBg2ahbpYgUeDOvcheuy5w1BX6D5tRhSHR8sIikEI0
nD5k6r711Fe+ou/XIx0S7t6+dad5y0AYBYmI8svztbaXRy2BHdzZpkZsssOPS5H3
7gB9BcZxxwICRs91ID8G+hy57jh5PNN4JVwJBaveCfWaZn0vDY6ODOPf6v6NleJx
2K5lzvCwpRz15xRXFCYmW6NTMFEwHQYDVR0OBBYEFN+MXIlt/FrdXsb6NJ3eyZPB
aQfIMB8GA1UdIwQYMBaAFN+MXIlt/FrdXsb6NJ3eyZPBaQfIMA8GA1UdEwEB/wQF
MAMBAf8wCwYJYIZIAWUDBAMCAz8AMDwCHBMfcdcegls8y5chcBOf1L6e5QFiSe4Y
fyYRUOECHAx5vSJP8E9aXvELoExPTABZvxH7xPzy8PYfRzU=
-----END CERTIFICATE-----
""",
    "forged": """-----BEGIN CERTIFICATE-----
MIIBQzCByQIUGLbNgcyRhysWmrVVgRjEV1tkPJgwCgYIKoZIzj0EAwIwOzELMAkG
A1UEBhMCSUQxDzANBgNVBAoMBkNvbnRvaDEbMBkGA1UEAwwSUFFDMzIgSW50ZXJt
ZWRpYXRlMB4XDTI2MTIyNzE0MTEyMVoXDTI4MTIyNjE0MTEyMVowHDEaMBgGA1UE
AwwRbGVhZi5leGFtcGxlLnRlc3QwKjAFBgMrZXADIQASPFTiaoebXhTGC1pQVpYS
ZIFifmdKnyxZHwK45pGWfjAKBggqhkjOPQQDAgNpADBmAjEA+cmVZ/2mPkZZf3fS
hKcxLzYOn0c6vMC1Fd6SzVK+2oZskY8gizVR7usqXwRCWRo6AjEAx3SHbmYHvN/p
RnncUcfATToHbWg7ys9MT+Z9NlcPu9OENOp8ipcwcEDHdL0nh6nV
-----END CERTIFICATE-----
""",
    "attacker-ca": """-----BEGIN CERTIFICATE-----
MIICCDCCAY6gAwIBAgIUaPSRBAD+oWGjocZN6j7YCvQPAwUwCgYIKoZIzj0EAwIw
OzELMAkGA1UEBhMCSUQxDzANBgNVBAoMBkNvbnRvaDEbMBkGA1UEAwwSUFFDMzIg
SW50ZXJtZWRpYXRlMB4XDTI2MTIyNzE0MTEyMVoXDTI3MTIyNzE0MTEyMVowOzEL
MAkGA1UEBhMCSUQxDzANBgNVBAoMBkNvbnRvaDEbMBkGA1UEAwwSUFFDMzIgSW50
ZXJtZWRpYXRlMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEfOTmE8BwWCz0Il/Zh9Bl
gOvTALi4+UAQ24QqQjdWo5J76whHYkAwHYCcfdBz2LouaBzlfYcGJJYAqoGA2orS
ZpSqkU2Pez57Dxho/18jsDraUUKIoLMTrgDfbtepjZEno1MwUTAdBgNVHQ4EFgQU
yBnsyRv94yypjptfYirWQhcGu00wHwYDVR0jBBgwFoAUyBnsyRv94yypjptfYirW
QhcGu00wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNoADBlAjBVDCIFUdTo
gfw0zxTNikjHrpgoiuzk5uRGZWhVHNQn1lxZ6f1hg+fRuKcF4XS1XdMCMQDs1ybC
ERIIT1GFlacjIdQFVlogMCcU64l06o63gihaTUMYwFMnTsANPY7CR4TqneA=
-----END CERTIFICATE-----
""",
}

# Real throwaway CA-constraint certificates generated with OpenSSL 3.0
# on 2026-12-28 (keys deleted, none committed): root (CA, pathlen:1,
# keyCertSign+cRLSign) -> intermediate (CA, pathlen:0) -> sub-CA ->
# deepleaf, plus a leaf under the intermediate; a CA:false leaf issuer
# and its victim; a CA:true issuer whose keyUsage lacks keyCertSign
# and its victim; a v1 no-extension self-signed cert; a v1 issuer and
# its child; all nine keyUsage bits; an empty basicConstraints
# SEQUENCE. `openssl verify` ground truth: leaf OK, sub-CA as target
# OK, deepleaf fails error 25 (path length) at intermediate and root,
# victim fails errors 79+32, kuvictim fails error 32, v1child and the
# self-signed leaf/no-extension certs verify as trust anchors.
_CA_CERTS = {
    "root": """-----BEGIN CERTIFICATE-----
MIIBgDCCASWgAwIBAgIUJQ/3N+57zTZUra81JXziHL+XTZAwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRcm9vdC5leGFtcGxlLnRlc3QwHhcNMjYxMjI3MTcxMDE0WhcN
MjcxMjI3MTcxMDE0WjAcMRowGAYDVQQDDBFyb290LmV4YW1wbGUudGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABMkBsf5EyIHdTPZViv9EBFgm4OWP3G30quud
eSkRgF6zf+Mc9v4zJ7mQeMEgsxLelKU9s/Y9rnLka92hWDb5Il6jRTBDMBIGA1Ud
EwEB/wQIMAYBAf8CAQEwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBSVWpwrJMK1
CZhfOPDiJn2oWkSU3TAKBggqhkjOPQQDAgNJADBGAiEAm1uxhKfhnlAR65eaHmQ4
nHMS7DYXkz7fG+fRbXdkjPoCIQC2yZdI5pMKfoSG/IK4zBr70omxOoSvabwnl2Hu
YEg2Dw==
-----END CERTIFICATE-----
""",
    "inter": """-----BEGIN CERTIFICATE-----
MIIBoTCCAUegAwIBAgIUSbY4q/3gGxsS7/1d3h7wBv6Aw+QwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRcm9vdC5leGFtcGxlLnRlc3QwHhcNMjYxMjI3MTcxMDE0WhcN
MjcxMjI3MTcxMDE0WjAdMRswGQYDVQQDDBJpbnRlci5leGFtcGxlLnRlc3QwWTAT
BgcqhkjOPQIBBggqhkjOPQMBBwNCAAQu6Bumv2w90GPpc8eQ3SoKEniWJytSGlsp
gNZiHuycxpyz9zv2XyyfRW92INgZ8cmkdmykmrNQ5f2Yni6Fpcsko2YwZDASBgNV
HRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwICBDAdBgNVHQ4EFgQUFDNLrzLj
LnZ3+IrLYf1fNDqqDIcwHwYDVR0jBBgwFoAUlVqcKyTCtQmYXzjw4iZ9qFpElN0w
CgYIKoZIzj0EAwIDSAAwRQIhAKVHkolxA9SSN60KzxNZ/N1ZfAYEaIx1NLRAB/ZU
ILR9AiBRNK51cYZH7/CekV3d2NQL7dN2dtydrxKAlyzk3HFAtQ==
-----END CERTIFICATE-----
""",
    "sub": """-----BEGIN CERTIFICATE-----
MIIBoDCCAUagAwIBAgIUfhJyVrrfqWeNWtOWLyWtqnYdK04wCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSaW50ZXIuZXhhbXBsZS50ZXN0MB4XDTI2MTIyNzE3MTAxNFoX
DTI3MTIyNzE3MTAxNFowGzEZMBcGA1UEAwwQc3ViLmV4YW1wbGUudGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABIHj9adJoeDeUjKFn+I//vH/AdKh4gyF6Mu7
mk3nTugOu8sFBHg/7SAHfPQicdhG0XcR3tKnu8T6OjmfURKRdHKjZjBkMBIGA1Ud
EwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgIEMB0GA1UdDgQWBBQ7Cdjl0EMD
HBlowrUK004QpVK2IjAfBgNVHSMEGDAWgBQUM0uvMuMudnf4isth/V80OqoMhzAK
BggqhkjOPQQDAgNIADBFAiEA1XsjcgdTGUcFtjqmwAPXDZjqebIdbnSWv4O4N+61
0s0CIEMU+YJAmho3bzO+ord+nU8VIcCobjMFZdb8n/+Ocf4M
-----END CERTIFICATE-----
""",
    "deepleaf": """-----BEGIN CERTIFICATE-----
MIIBuzCCAWGgAwIBAgIUIdqrLWwumSWD9v6oKkLZHB66KSkwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQc3ViLmV4YW1wbGUudGVzdDAeFw0yNjEyMjcxNzEwMjZaFw0y
NzEyMjcxNzEwMjZaMCAxHjAcBgNVBAMMFWRlZXBsZWFmLmV4YW1wbGUudGVzdDBZ
MBMGByqGSM49AgEGCCqGSM49AwEHA0IABII9eu6DhG9wgs2yVWTktkPp9N4v1DL+
xyYspry2gdEu4GlZdfbmy5WrIVxtRu0AC2nLpLO5rXwbcfK6yRYYYROjfjB8MAwG
A1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBwGA1UdEQQVMBOCEWxlYWYuZXhh
bXBsZS50ZXN0MB0GA1UdDgQWBBQDETDoDTKrXZ+TdhAOGiZK1o3LfDAfBgNVHSME
GDAWgBQ7Cdjl0EMDHBlowrUK004QpVK2IjAKBggqhkjOPQQDAgNIADBFAiEA8EOA
Nki5MLoVIb5yYy24qFr7g6vjs6BENLf+hl2zmKACIET/z12LGiV6NvtK8Pt1wrXG
b35bAY+gm6jlqmu05q7e
-----END CERTIFICATE-----
""",
    "leaf": """-----BEGIN CERTIFICATE-----
MIIBuTCCAV+gAwIBAgIUfhJyVrrfqWeNWtOWLyWtqnYdK08wCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSaW50ZXIuZXhhbXBsZS50ZXN0MB4XDTI2MTIyNzE3MTAxNFoX
DTI3MTIyNzE3MTAxNFowHDEaMBgGA1UEAwwRbGVhZi5leGFtcGxlLnRlc3QwWTAT
BgcqhkjOPQIBBggqhkjOPQMBBwNCAAQEJxsQic47EtWqf7zjkVe/zDwZ4nOfIhcq
ULAPVHwjT7aFDw82102IK8XJcwROybF9LO3Rp7a+xm+ySkvpSGrQo34wfDAMBgNV
HRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAcBgNVHREEFTATghFsZWFmLmV4YW1w
bGUudGVzdDAdBgNVHQ4EFgQU+M38dOZ+8HsqP2Yi6TdwNwWHW7AwHwYDVR0jBBgw
FoAUFDNLrzLjLnZ3+IrLYf1fNDqqDIcwCgYIKoZIzj0EAwIDSAAwRQIhAIDOHAxM
lUff2GTDbKQmGpTsTnFzfcPlMCr50cautG2VAiBXwnHYKP4KCFz/1835+CQrlp2t
+7z5nYK4PK+rJ2ni1w==
-----END CERTIFICATE-----
""",
    "leafissuer": """-----BEGIN CERTIFICATE-----
MIIBojCCAUmgAwIBAgIUH0jknkG4OOk/yG91aK/U4zqjk5swCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXbGVhZmlzc3Vlci5leGFtcGxlLnRlc3QwHhcNMjYxMjI3MTcx
MDE0WhcNMjcxMjI3MTcxMDE0WjAiMSAwHgYDVQQDDBdsZWFmaXNzdWVyLmV4YW1w
bGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFVEPUB6ClU3ucblxnAg
rj8fEDYfl7SkaOyJiuFT2U2sG5yutfW/T5qkmSoZqpE2cCAC8wutgdVkCpsjqngU
O66jXTBbMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBwGA1UdEQQVMBOC
EWxlYWYuZXhhbXBsZS50ZXN0MB0GA1UdDgQWBBQaT4ML9+KAqT6GlM2EYbewuwUY
VTAKBggqhkjOPQQDAgNHADBEAiAgv+zE7Le0yRvVD34uTtmDH2MD8bmPI8Vt9P1F
AVCHdAIgdhO34z0q/ImxDerw39MSSea1G1xuyDFyZuRXBwUkIek=
-----END CERTIFICATE-----
""",
    "victim": """-----BEGIN CERTIFICATE-----
MIIBwTCCAWagAwIBAgIUXDnsoXw9NRMM8AbBz4o6GFoiTpswCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXbGVhZmlzc3Vlci5leGFtcGxlLnRlc3QwHhcNMjYxMjI3MTcx
MDE0WhcNMjcxMjI3MTcxMDE0WjAeMRwwGgYDVQQDDBN2aWN0aW0uZXhhbXBsZS50
ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVwdWxFCFmgy7NDw2RfzRP0VY
e5OrF0f0BYSjp1ZLoGITyZZchesP3SQcyC0jYCmK717bf9fqXuksfcl6p10cgqN+
MHwwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwHAYDVR0RBBUwE4IRbGVh
Zi5leGFtcGxlLnRlc3QwHQYDVR0OBBYEFNrwNWiyGKPy/T2KXC31F6Vr8ElgMB8G
A1UdIwQYMBaAFBpPgwv34oCpPoaUzYRht7C7BRhVMAoGCCqGSM49BAMCA0kAMEYC
IQD0AsyUqc6a8GG9BAMRA1Smlg6Uhx3tXRaKhpkLeXxilgIhAI8Sh9hCRBkYkxiG
BLgJLsVEWb4c3E36Bnr1f7/ApBve
-----END CERTIFICATE-----
""",
    "kuca": """-----BEGIN CERTIFICATE-----
MIIBezCCASKgAwIBAgIUFGIl0L8SnTn2ushOSISbEm3b9vcwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRa3VjYS5leGFtcGxlLnRlc3QwHhcNMjYxMjI3MTcxMDE0WhcN
MjcxMjI3MTcxMDE0WjAcMRowGAYDVQQDDBFrdWNhLmV4YW1wbGUudGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABFL+7zBE6KsWF/uVQEKshpugCl3PTkC82duT
GFAySl/9Aaw08lRR1YZFW3GV46m54wy0gu5dFMFmI8nosMOzfr2jQjBAMA8GA1Ud
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgeAMB0GA1UdDgQWBBS4vyLSL3Jl7fi0
J10/tC/XK6jPTDAKBggqhkjOPQQDAgNHADBEAiB/2zoJsB4cd7TtPekR87OWj/4x
nQm+VSJxtyjk/Xxg2gIgZKRXoX9BTj5TjlMQ0OdT5gR0RLa+0pJMLKSLFbOtRw8=
-----END CERTIFICATE-----
""",
    "kuvictim": """-----BEGIN CERTIFICATE-----
MIIBvDCCAWKgAwIBAgIUK3BFAbP29PIoVKluUYdElBzMSxQwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRa3VjYS5leGFtcGxlLnRlc3QwHhcNMjYxMjI3MTcxMDE0WhcN
MjcxMjI3MTcxMDE0WjAgMR4wHAYDVQQDDBVrdXZpY3RpbS5leGFtcGxlLnRlc3Qw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARktluub4MFIUWx0FSxONSJoctY9XOQ
72utlqJgYM29IYh0CgHIDDM1heDk7kw5SKlkR8Py42cpQ9riJd+9gx1ho34wfDAM
BgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAcBgNVHREEFTATghFsZWFmLmV4
YW1wbGUudGVzdDAdBgNVHQ4EFgQUwpI4nGqWDhES0CTRKpMjmzVeIfIwHwYDVR0j
BBgwFoAUuL8i0i9yZe34tCddP7Qv1yuoz0wwCgYIKoZIzj0EAwIDSAAwRQIgKfBl
V4v/YdsZTMFd6bHHtDR3gPhK1TMWA+nYgmVx1GYCIQCaRdqsOi0fKGmfO1Ra2G4H
ZLEmi+hX+3DMJ6hOQHMelQ==
-----END CERTIFICATE-----
""",
    "noext": """-----BEGIN CERTIFICATE-----
MIIBNTCB2wIUTIdZPfAl/QEfUlAdt/n8BokRmNYwCgYIKoZIzj0EAwIwHTEbMBkG
A1UEAwwSbm9leHQuZXhhbXBsZS50ZXN0MB4XDTI2MTIyNzE3MTAxNFoXDTI3MTIy
NzE3MTAxNFowHTEbMBkGA1UEAwwSbm9leHQuZXhhbXBsZS50ZXN0MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEa7A0vsFl/3ooIbL8/T1wTcmZ3T4m1CoPktRmt//V
W2/577jbfbk/6ggy9Wmf0osiHaEtkwO0h2dQ0q42OXS/nTAKBggqhkjOPQQDAgNJ
ADBGAiEA3Yzfz8lB+fecmsidSzFNyqL4klxEfUO9uZuNIEUXcwACIQDVmIu5OQOk
pMJtJAVnxhqlaVRNNRqCa8EuWv2EM8fcvg==
-----END CERTIFICATE-----
""",
    "v1ca": """-----BEGIN CERTIFICATE-----
MIIBMTCB2QIUFwtqW80nMik9oT5UsmXnL+w/DEYwCgYIKoZIzj0EAwIwHDEaMBgG
A1UEAwwRdjFjYS5leGFtcGxlLnRlc3QwHhcNMjYxMjI3MTcxNDExWhcNMjcxMjI3
MTcxNDExWjAcMRowGAYDVQQDDBF2MWNhLmV4YW1wbGUudGVzdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABJ7TyQWfqgOTjlJcTVRsCkMJsKYJK9ypCteSCJpkahJy
/RuuWRZFSARIUcnviNdcCI8iUzSvQapwlTIPtY0vSS8wCgYIKoZIzj0EAwIDRwAw
RAIgNBtJVPp1Pir3OuOolOzE7KnzRHbfrpBQt8qUnSuPBYQCIEg1i+kAwFylwYfI
EXczYxU7j70twCYSDhdYqVSmOm2t
-----END CERTIFICATE-----
""",
    "v1child": """-----BEGIN CERTIFICATE-----
MIIBrzCCAVWgAwIBAgIUZi6449QmO3FHftXYYB0nGkfo910wCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRdjFjYS5leGFtcGxlLnRlc3QwHhcNMjYxMjI3MTcxNDExWhcN
MjcxMjI3MTcxNDExWjAfMR0wGwYDVQQDDBR2MWNoaWxkLmV4YW1wbGUudGVzdDBZ
MBMGByqGSM49AgEGCCqGSM49AwEHA0IABA2KgHQi8rAvOBSrxqO+XcOGcz03waZy
XxFbYROs6VYBhq2RfaF7Tp8WGX5Y4PfVg0WNAQvq2P2RGOdVh5HKSt6jcjBwMAwG
A1UdEwEB/wQCMAAwHQYDVR0OBBYEFDEaluicBZDjYx7HCGIg2NhNWZHLMEEGA1Ud
IwQ6MDihIKQeMBwxGjAYBgNVBAMMEXYxY2EuZXhhbXBsZS50ZXN0ghQXC2pbzScy
KT2hPlSyZecv7D8MRjAKBggqhkjOPQQDAgNIADBFAiALHdG1xd8yov1mPw8XgRTn
chdtMVrlWCh62zDkV4nAPQIhAJ2GzJewM6BhdGSyVjqJ5yfJdMvZWE7gqNiOVr4H
sDyF
-----END CERTIFICATE-----
""",
    "allku": """-----BEGIN CERTIFICATE-----
MIIBfzCCASWgAwIBAgIUCAftphc4kSGWUpp5VOXHjbvYV4owCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSYWxsa3UuZXhhbXBsZS50ZXN0MB4XDTI2MTIyNzE3MTQxMVoX
DTI3MTIyNzE3MTQxMVowHTEbMBkGA1UEAwwSYWxsa3UuZXhhbXBsZS50ZXN0MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEkplTWkX/RLLS1tV0w+StH4rpbdCD+3M+
KW3/UFUlOGfRGVo9SkKfIAybWYL7MH0Sw0+0GnZso1OV/0XMquu1YaNDMEEwDwYD
VR0TAQH/BAUwAwEB/zAPBgNVHQ8BAf8EBQMDB/+AMB0GA1UdDgQWBBQxEgahsnIb
jN43GEmINo7Je+3yajAKBggqhkjOPQQDAgNIADBFAiAhWkhQdNMUCP3HOuS7EvIh
tyhpUeGNHXJDiPVj4RKvjgIhAKbIX1FNr373btT9egX2hssTYKtMU4fY+h7dfd5u
tvZY
-----END CERTIFICATE-----
""",
    "emptybc": """-----BEGIN CERTIFICATE-----
MIIBbjCCARSgAwIBAgITEQNLXl9gPxoL3ixhZLAIEfayGDAKBggqhkjOPQQDAjAf
MR0wGwYDVQQDDBRlbXB0eWJjLmV4YW1wbGUudGVzdDAeFw0yNjEyMjcxNzE0MTFa
Fw0yNzEyMjcxNzE0MTFaMB8xHTAbBgNVBAMMFGVtcHR5YmMuZXhhbXBsZS50ZXN0
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEy1xGIkI+eC/F0lp1Xhnob49WC4C0
zV9cJNlF0hg5dtjeQWllDHW4NVf13SjVPC2vdrQ9r3yEn0KWzHG5XPhucaMvMC0w
DAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUo4XENqxwndXyLpBanTLi0SAqVzUwCgYI
KoZIzj0EAwIDSAAwRQIgPzRWYGL9PUAMlmz1UzAOW9uvaGAs7ItmLbI7DZS/520C
IQDb0RjJTs9KwKdyI4f2hCsRksYyMscJfkTwo4DVP41YkA==
-----END CERTIFICATE-----
""",
}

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


    def _real_linked(self, names):
        text = "".join(_REAL_CERTS[n] for n in names)
        assets, _ = inventory_text(text, "real.pem")
        link_chains(assets)
        return assets

    def test_signature_verification_real_openssl_chain(self):
        assets = self._real_linked(
            ["root", "inter", "leaf", "pssleaf", "ed448", "dsa"])
        by_subject = {a["subject"]: a for a in assets}
        root = by_subject["C=ID, O=Contoh, CN=PQC32 Root"]
        self.assertEqual(root["chain_status"], "self_signed")
        self.assertEqual(root["signature_status"], "verified")
        self.assertEqual(root["chain_depth"], 0)
        inter = by_subject["C=ID, O=Contoh, CN=PQC32 Intermediate"]
        self.assertEqual(inter["chain_status"], "linked")
        self.assertEqual(inter["signature_status"], "verified")
        self.assertEqual(inter["chain_depth"], 1)
        leaf = by_subject["CN=leaf.example.test"]
        self.assertEqual(leaf["signature_status"], "verified")
        self.assertEqual(leaf["chain_depth"], 2)
        pss = by_subject["CN=pss.example.test"]
        self.assertEqual(pss["signature_algorithm"], "RSASSA-PSS")
        self.assertEqual(pss["signature_status"], "verified")
        dsa = by_subject["CN=dsa.example.test"]
        self.assertEqual(dsa["chain_status"], "self_signed")
        ed448 = by_subject["CN=ed448.example.test"]
        # Ed448 is not implemented stdlib-only: self-issued, never
        # upgraded to self-signed on a name match alone.
        self.assertEqual(ed448["chain_status"], "self_issued")
        self.assertEqual(ed448["signature_status"], "unverifiable_here")
        # Assets stay JSON-serializable (raw DER is an attribute).
        import json
        json.dumps(assets)

    def test_signature_tampered_and_forged_rejected(self):
        def der_of(name):
            body = "".join(_REAL_CERTS[name].splitlines()[1:-1])
            return bytearray(base64.b64decode(body))
        tampered_tbs = der_of("leaf")
        tampered_tbs[20] ^= 0x01  # inside TBSCertificate
        tampered_sig = der_of("leaf")
        tampered_sig[-5] ^= 0x01  # inside signatureValue
        text = (_REAL_CERTS["root"] + _REAL_CERTS["inter"]
                + _pem("CERTIFICATE", bytes(tampered_tbs))
                + _pem("CERTIFICATE", bytes(tampered_sig))
                + _REAL_CERTS["forged"])
        assets, _ = inventory_text(text, "tampered.pem")
        link_chains(assets)
        leaves = [a for a in assets
                  if a["subject"] == "CN=leaf.example.test"]
        self.assertEqual(len(leaves), 3)
        for leaf in leaves:  # name linkage links all three...
            self.assertEqual(leaf["chain_status"], "linked")
            # ...but no signature verifies under the real issuer key.
            self.assertEqual(leaf["signature_status"], "invalid")

    def test_signature_resolves_ambiguous_issuer(self):
        assets = self._real_linked(["forged", "inter", "attacker-ca"])
        leaf = next(a for a in assets
                    if a["subject"] == "CN=leaf.example.test")
        # Two certs share the issuer name; exactly one key verifies.
        self.assertEqual(leaf["chain_status"], "linked")
        self.assertEqual(leaf["signature_status"], "verified")
        self.assertIn("resolved by signature", leaf["signature_note"])
        attacker = next(a for a in assets
                        if a["chain_status"] == "self_signed")
        self.assertEqual(leaf["issuer_fingerprint_sha256"],
                         attacker["fingerprint_sha256"])

    def test_signature_orphan_not_checked_and_summary_counts(self):
        assets = self._real_linked(["leaf"])
        self.assertEqual(assets[0]["chain_status"], "orphan")
        self.assertEqual(assets[0]["signature_status"], "not_checked")
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("root", "ed448", "leaf"):
                Path(tmp, f"{name}.pem").write_text(_REAL_CERTS[name])
            report = inventory(tmp)
        summary = report["summary"]
        self.assertEqual(summary["certificates_self_signed"], 1)
        self.assertEqual(summary["certificates_self_issued"], 1)
        self.assertEqual(summary["certificates_signature_verified"], 1)
        self.assertEqual(summary["certificates_signature_unverifiable"], 1)
        self.assertEqual(summary["certificates_signature_not_checked"], 1)
        self.assertEqual(summary["certificates_signature_invalid"], 0)

    def test_signature_unverifiable_and_mismatch_cases(self):
        # ML-DSA-signed (constructed DER): unverifiable here, not guessed.
        name = _name([[("2.5.4.3", 0x0C, b"PQC CA")]])
        validity = _tlv(0x30, _tlv(0x17, b"260101000000Z")
                        + _tlv(0x17, b"270101000000Z"))
        der = _cert_full(_spki("2.16.840.1.101.3.4.3.18", b"\x02" * 1952),
                         name, validity, name,
                         sig_oid="2.16.840.1.101.3.4.3.18")
        assets, _ = inventory_text(_pem("CERTIFICATE", der), "pqc.pem")
        link_chains(assets)
        self.assertEqual(assets[0]["chain_status"], "self_issued")
        self.assertEqual(assets[0]["signature_status"],
                         "unverifiable_here")
        # Inner TBS signature OID != outer signatureAlgorithm: invalid.
        empty = _tlv(0x30, b"")
        tbs = _tlv(0x30, _tlv(0xA0, _tlv(0x02, b"\x02"))
                   + _tlv(0x02, b"\x01")
                   + _tlv(0x30, _oid("1.2.840.113549.1.1.11"))
                   + name + validity + name + _spki("1.3.101.112"))
        der = _tlv(0x30, tbs
                   + _tlv(0x30, _oid("1.2.840.113549.1.1.12"))
                   + _tlv(0x03, b"\x00\xff"))
        assets, _ = inventory_text(_pem("CERTIFICATE", der), "mix.pem")
        link_chains(assets)
        self.assertEqual(assets[0]["signature_status"], "invalid")
        self.assertIn("differs", assets[0]["signature_note"])
        # A copied asset drops raw DER: honestly unverifiable.
        real = self._real_linked(["root"])[0]
        status, _note = verify_certificate_signature(
            dict(real), b"\x30\x00")
        self.assertEqual(status, "unverifiable_here")

    def test_signature_compressed_ec_issuer_point(self):
        # Re-encode the intermediate's P-384 point compressed; the
        # leaf signature must still verify under the same point.
        assets = self._real_linked(["inter", "leaf"])
        inter, leaf = assets[0], assets[1]
        spki = inter._spki_der
        # SPKI ::= SEQ { alg SEQ, BIT STRING 0x00 || 0x04 || x || y }
        point = spki[-97:]
        self.assertEqual(point[0], 0x04)
        x, y = point[1:49], point[49:]
        compressed = bytes([0x02 | (y[-1] & 1)]) + x
        def read_tlv(data, offset):
            length = data[offset + 1]
            header = 2
            if length & 0x80:
                count = length & 0x7F
                length = int.from_bytes(
                    data[offset + 2:offset + 2 + count], "big")
                header = 2 + count
            return data[offset:offset + header + length], \
                offset + header + length
        alg_raw, _next = read_tlv(spki, 2 if spki[1] < 0x80 else 4)
        new_spki = _tlv(0x30, alg_raw + _tlv(0x03, b"\x00" + compressed))
        status, _note = verify_certificate_signature(leaf, new_spki)
        self.assertEqual(status, "verified")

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

    def _ca_assets(self, names):
        assets = []
        for name in names:
            found, _ = inventory_text(_CA_CERTS[name], f"{name}.pem")
            assets.extend(found)
        link_chains(assets)
        return {a["file"][:-4]: a for a in assets}

    def test_ca_constraints_real_openssl_set(self):
        a = self._ca_assets(list(_CA_CERTS))
        # Extraction matches `openssl x509 -text`.
        self.assertEqual((a["root"]["is_ca"],
                          a["root"]["path_len_constraint"],
                          a["root"]["basic_constraints_critical"],
                          a["root"]["key_usage"]),
                         (True, 1, True, ["key_cert_sign", "crl_sign"]))
        self.assertEqual((a["inter"]["is_ca"],
                          a["inter"]["path_len_constraint"],
                          a["inter"]["key_usage"]),
                         (True, 0, ["key_cert_sign"]))
        self.assertEqual((a["leaf"]["is_ca"], a["leaf"]["key_usage"]),
                         (False, ["digital_signature"]))
        self.assertEqual(a["noext"]["basic_constraints_status"], "absent")
        self.assertEqual(a["noext"]["key_usage_status"], "absent")
        self.assertNotIn("is_ca", a["noext"])  # absent != assumed CA
        self.assertEqual(a["emptybc"]["is_ca"], False)  # empty SEQUENCE
        self.assertEqual(a["allku"]["key_usage"], [
            "digital_signature", "non_repudiation", "key_encipherment",
            "data_encipherment", "key_agreement", "key_cert_sign",
            "crl_sign", "encipher_only", "decipher_only"])
        # Issuer assessment matches `openssl verify`: leaf/sub OK,
        # victim errors 79+32, kuvictim error 32, v1 issuer unknown
        # (openssl accepts it only as a trust anchor).
        self.assertEqual(a["leaf"]["issuer_constraint_status"],
                         "satisfied")
        self.assertEqual(a["sub"]["issuer_constraint_status"],
                         "satisfied")
        self.assertEqual(a["victim"]["issuer_constraint_status"],
                         "violated")
        self.assertEqual(a["victim"]["issuer_constraint_issues"],
                         ["issuer_not_ca",
                          "issuer_key_usage_without_key_cert_sign"])
        self.assertEqual(a["kuvictim"]["issuer_constraint_issues"],
                         ["issuer_key_usage_without_key_cert_sign"])
        self.assertEqual(a["v1child"]["issuer_constraint_status"],
                         "unknown")
        self.assertEqual(a["v1child"]["issuer_constraint_issues"],
                         ["issuer_basic_constraints_absent"])
        # Self-signed leaf / no-extension certs are not flagged as
        # issuers of another certificate.
        for name in ("leafissuer", "noext", "root", "kuca"):
            self.assertEqual(a[name]["issuer_constraint_status"],
                             "not_checked", name)
        # PathLen: deepleaf makes sub an intermediate below both the
        # pathlen:0 intermediate and the pathlen:1 root (openssl
        # error 25 at both depths); sub itself has none below.
        self.assertEqual(
            (a["inter"]["max_intermediate_certificates_below"],
             a["inter"]["path_len_exceeded"]), (1, True))
        self.assertEqual(
            (a["root"]["max_intermediate_certificates_below"],
             a["root"]["path_len_exceeded"]), (2, True))
        self.assertEqual(
            (a["sub"]["max_intermediate_certificates_below"],
             a["sub"]["path_len_exceeded"]), (0, False))
        # Without deepleaf, sub is the deepest target: no exceedance.
        b = self._ca_assets(["root", "inter", "sub"])
        self.assertFalse(b["inter"]["path_len_exceeded"])
        self.assertFalse(b["root"]["path_len_exceeded"])
        # Orphan victim: issuer absent, nothing assessed.
        c = self._ca_assets(["victim"])
        self.assertEqual(c["victim"]["issuer_constraint_status"],
                         "not_checked")

    def test_ca_constraints_constructed_malformed(self):
        empty = _tlv(0x30, b"")
        validity = _tlv(0x30, _tlv(0x17, b"260101000000Z")
                        + _tlv(0x17, b"270101000000Z"))

        def ext(oid, value, critical=False):
            crit = _tlv(0x01, b"\xff") if critical else b""
            return _tlv(0x30, _oid(oid) + crit + _tlv(0x04, value))

        def asset(*exts):
            extensions = _tlv(0xA3, _tlv(0x30, b"".join(exts)))
            text = _pem("CERTIFICATE", _cert_full(
                _spki("1.3.101.112"), empty, validity, empty,
                extensions=extensions))
            found, _ = inventory_text(text, "cert.pem")
            return found[0]

        bc = "2.5.29.19"
        ku = "2.5.29.15"
        # pathLen without cA: kept as encoded, noted, not a CA.
        a = asset(ext(bc, _tlv(0x30, _tlv(0x02, b"\x02"))))
        self.assertEqual((a["is_ca"], a["path_len_constraint"]),
                         (False, 2))
        self.assertIn("path_len_constraint_without_ca",
                      a["constraint_notes"])
        # Duplicate, non-DER BOOLEAN, negative/non-minimal pathLen,
        # extra field: all malformed, no is_ca guess.
        good_bc = ext(bc, _tlv(0x30, _tlv(0x01, b"\xff")), critical=True)
        for bad in (asset(good_bc, good_bc),
                    asset(ext(bc, _tlv(0x30, _tlv(0x01, b"\x01")))),
                    asset(ext(bc, _tlv(0x30, _tlv(0x01, b"\xff")
                                       + _tlv(0x02, b"\xff")))),
                    asset(ext(bc, _tlv(0x30, _tlv(0x01, b"\xff")
                                       + _tlv(0x02, b"\x00\x01")))),
                    asset(ext(bc, _tlv(0x30, _tlv(0x01, b"\xff")
                                       + _tlv(0x05, b""))))):
            self.assertEqual(bad["basic_constraints_status"],
                             "malformed")
            self.assertNotIn("is_ca", bad)
        dup = asset(good_bc, good_bc)
        self.assertIn("duplicate_basic_constraints_extension",
                      dup["constraint_notes"])
        # KeyUsage: keyCertSign alone, empty, unknown bit, encipher
        # without agreement; padding/trailing-zero/duplicate malformed.
        a = asset(ext(ku, _tlv(0x03, b"\x02\x04"), critical=True))
        self.assertEqual(a["key_usage"], ["key_cert_sign"])
        self.assertTrue(a["key_usage_critical"])
        a = asset(ext(ku, _tlv(0x03, b"\x00")))
        self.assertEqual(a["key_usage"], [])
        self.assertIn("key_usage_empty", a["constraint_notes"])
        a = asset(ext(ku, _tlv(0x03, b"\x06\x00\x40")))  # bit 9
        self.assertEqual(a["key_usage"], ["unknown_bit_9"])
        a = asset(ext(ku, _tlv(0x03, b"\x00\x01")))  # encipherOnly
        self.assertIn("encipher_decipher_only_without_key_agreement",
                      a["constraint_notes"])
        for bad in (asset(ext(ku, _tlv(0x03, b"\x07\x81"))),
                    asset(ext(ku, _tlv(0x03, b"\x00\x80\x00"))),
                    asset(ext(ku, _tlv(0x03, b"\x08\x80"))),
                    asset(ext(ku, _tlv(0x03, b"\x02\x04")),
                          ext(ku, _tlv(0x03, b"\x02\x04")))):
            self.assertEqual(bad["key_usage_status"], "malformed")
            self.assertNotIn("key_usage", bad)
        # No extensions at all: both absent.
        text = _pem("CERTIFICATE", _cert_full(
            _spki("1.3.101.112"), empty, validity, empty))
        a = inventory_text(text, "cert.pem")[0][0]
        self.assertEqual((a["basic_constraints_status"],
                          a["key_usage_status"]), ("absent", "absent"))

    def test_ca_constraints_summary_and_cbom(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, pem in _CA_CERTS.items():
                Path(tmp, f"{name}.pem").write_text(pem)
            report = inventory(tmp)
        summary = report["summary"]
        self.assertEqual(summary["certificates_ca"], 5)
        self.assertEqual(summary["certificates_not_ca"], 7)
        self.assertEqual(
            summary["certificates_basic_constraints_absent"], 2)
        self.assertEqual(
            summary["certificates_issuer_constraint_violated"], 2)
        self.assertEqual(
            summary["certificates_issuer_constraint_unknown"], 1)
        self.assertEqual(summary["certificates_path_len_exceeded"], 2)
        from pqc_lab.cbom import inventory_to_cbom
        cbom = inventory_to_cbom(report)
        props = {}
        for comp in cbom["components"]:
            for prop in comp.get("properties", []):
                props.setdefault(prop["name"], set()).add(prop["value"])
        self.assertIn("true", props["pqc-lab:is-ca"])
        self.assertIn("violated",
                      props["pqc-lab:issuer-constraint-status"])
        self.assertIn("key_cert_sign", props["pqc-lab:key-usage"])
        self.assertIn("true", props["pqc-lab:path-len-exceeded"])

# Real throwaway OpenSSH certificates generated with ssh-keygen on
# 2026-12-28 (private keys deleted, none committed): Ed25519 user cert
# (alice,bob), RSA host cert valid forever, Ed25519 user cert with
# force-command/source-address critical options signed by an ECDSA
# P-384 CA, and an expired ECDSA P-256 user cert signed by an RSA CA
# (rsa-sha2-512). Field expectations below are `ssh-keygen -L` output.
_SSH_CERTS = {
    "user-cert": (
        "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIKcRbKEiAASUMxN7HJdhT5P46hO0a6YRlUZIuRu31B3uAAAAIH3wh7OgesI6yTMQxE0erN30xdkyTJvzZptHeo4Q9r3rAAAAAAAAACoAAAABAAAAC3VzZXItY2VydC0xAAAAEAAAAAVhbGljZQAAAANib2IAAAAAaycagAAAAABtCE4AAAAAAAAAAIIAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJtaXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAKcGVybWl0LXB0eQAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAg+nAKcWQeaqFC2nFFfTFGWdTmnVkp8el6OAza3jAV5uEAAABTAAAAC3NzaC1lZDI1NTE5AAAAQHGjmAtOLms/JxoUQKMsjt/zUkrAICPWSAmlPgLXRoFJgDEp233eJO+nX69FUUsfpu7eWCJ58DN84Uhm4yhwPwo= user@test"),
    "host-cert": (
        "ssh-rsa-cert-v01@openssh.com AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAguR2f4uSITHtXv864ZIVYCkoqpa/ojZbzT5YdDuPSdKEAAAADAQABAAABAQDB0/LidVY7uSj9ITMPDKsUaPryviCQT2eaOC1VL/gMdSbZv7bINh5Q9EV6YBw9qB9/Jxuwp0rWPbanZPr6pR9oAEy9EMVJQIAiEzBSL/RjnhxocoTWcK1wJlzw1V61o4Bw0wTn9/HDvHXU1Gz77p3LTgygDfh9r7nCd13Aq9JiNbrylxlXmEy2eNSOxsMAmCQXpK2yJB1wtEKziaCzGRlLq/aIF5EcOX3nk8HotPkj7TGvo5BxyaOrMUbihsGjJsNYLU8T6zGVaRjxpD/QyUP4iXbSqIKpLQlXXpZtjWI+rwaDqZjzfQB4W7g2evq3zbP7RkD61Zeb2xO/WsaUUtsRAAAAAAAAAAcAAAACAAAAC2hvc3QtY2VydC0xAAAAFAAAABBob3N0LmV4YW1wbGUuY29tAAAAAAAAAAD//////////wAAAAAAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAg+nAKcWQeaqFC2nFFfTFGWdTmnVkp8el6OAza3jAV5uEAAABTAAAAC3NzaC1lZDI1NTE5AAAAQOk1q6nPY9ehAr3djAhAVpaDZHhnZZkr5b1JOWul2hZDvlZYdRyiCfF+uPcCFt+miAhwtIG+fV2k3R3ralC8sQ8= host@test"),
    "crit-cert": (
        "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIKEV8N+jpsoLe55nNaWJrry54v5nNGETwTEE8S95WHNTAAAAIH3wh7OgesI6yTMQxE0erN30xdkyTJvzZptHeo4Q9r3rAAAAAAAAAGQAAAABAAAABmNyaXQtMQAAAAkAAAAFY2Fyb2wAAAAAaVW5AAAAAABrNuyAAAAASAAAAA1mb3JjZS1jb21tYW5kAAAADQAAAAkvYmluL3RydWUAAAAOc291cmNlLWFkZHJlc3MAAAAQAAAADDE5Mi4wLjIuMC8yNAAAAHAAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJtaXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAAIgAAAATZWNkc2Etc2hhMi1uaXN0cDM4NAAAAAhuaXN0cDM4NAAAAGEE6D8eoCvGJdLGYZzHOmtEyipxzlW1LQmQfs2/FWX0xEcd/pK9LgEg7m4OtlEgEKTnE5k/6nrVlGHc6BaO3yWax+Es7Xt6skSXhjYpwmJsG9dB+Gf5C63T/J5fIXygb6UhAAAAgwAAABNlY2RzYS1zaGEyLW5pc3RwMzg0AAAAaAAAADBAKqeOzYJs2s6GbmRRNHNrrkpriaH05Vad5JggYlg2COcup/OZfA0VfN0iWUnN9D0AAAAwXijRcY7CJ15uRzN94X7dyBOej1HTC3rzE8d4mkGU7Y/7XJOOg/PBvmFbAO7TWkIn user@test"),
    "expired-cert": (
        "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgEp6Q0QPlqbkpj6DngO26/IVZJm1pNCog0qFHIZsUHrQAAAAIbmlzdHAyNTYAAABBBOO6YIYRlsGuJmqK8SsH/xj/4FRwMWLN6JKMeGYKHU2Bb54BbJikIeFSP23xb9fdIGowwhSmD0kHDEZSZtnd8QcAAAAAAAAABQAAAAEAAAAIcnNhLWNhLTEAAAAIAAAABGRhdmUAAAAAaSzagAAAAABrDg4AAAAAAAAAAIIAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJtaXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAKcGVybWl0LXB0eQAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAARcAAAAHc3NoLXJzYQAAAAMBAAEAAAEBAL/EaB5Rm6ezV3cTI+d3Jgwk1iLRXt4ngx/QenmXsHL60MCWdeiwFy99TtAiHYUHhzCCu6V0ZTxcFJ4tAfTBphBCS0mKRzAqPCUyHa3MqtTGMRhjcaXJKXH2dgvvHrUrTlCtxpbKpDxyFaOwgU7Kxg+Hdi7CmOhniuNlPtHCYyd8MH519q3f7aTzfvBdwtsSLfcANRsXm0GoqV47RvXx9L5IKo87GM/cdhZeRD8AzGjU44PbNkVHP8zW+ezWUdzInk50gEc4iDkdN77i7C39Z8N/eTvtM//4xr+FBGRIdtad58E9c9eTqJStqC260KnyU8GJXM9/zYuskjTZO7nRS1cAAAEUAAAADHJzYS1zaGEyLTUxMgAAAQADvb8R6HzGzmAuCI2W4XQ+vO8RjGLIhSZkSqvr0LuN+wfvbjsYACN5KUMsC+cw9pzzdiLG634dM2yPVNaovf5kcsq++aWiLjXI3FwOxLrhyDqdBt/jmbl93xRW7Flif5s79/1sFi1Gy3yesvZICBvjqmnF98ykffmvmcyQJj/EJYTYNBFAJ/qT3fCvLBlECUjmJ9aWLEDblV9yRtRsK6hwcZERjgwQgbMFjRHoc9fdV4ZXsyvmHuDsf93r/tIPFIwJu4Pl+dvdkfvun9UBr9cKnUv4TB/SUxRKPLxvzSZXErQwReDDCILQJxoBAbc+sbgxuoTfaT+PEP6r4hSqVuqZ ec@test"),
}


def _ssh_str(field):
    return struct.pack(">I", len(field)) + field


def _constructed_cert(critical=b"", ca_type=b"ssh-ed25519",
                      ca_fields=(b"\x07" * 32,), sig_alg=b"ssh-ed25519",
                      cert_kind=1, principals=(b"erin",),
                      valid_after=0, valid_before=2 ** 64 - 1):
    blob = b"".join([
        _ssh_str(b"ssh-xmss-cert-v01@openssh.com"),
        _ssh_str(b"\x01" * 32),          # nonce
        _ssh_str(b"\x06" * 64),          # XMSS subject key
        struct.pack(">Q", 9),             # serial
        struct.pack(">I", cert_kind),
        _ssh_str(b"constructed-1"),       # key id
        _ssh_str(b"".join(_ssh_str(p) for p in principals)),
        struct.pack(">Q", valid_after),
        struct.pack(">Q", valid_before),
        _ssh_str(critical),
        _ssh_str(b""),                    # extensions
        _ssh_str(b""),                    # reserved
        _ssh_str(b"".join(_ssh_str(f) for f in (ca_type,) + ca_fields)),
        _ssh_str(_ssh_str(sig_alg) + _ssh_str(b"\x09" * 64)),
    ])
    return ("ssh-xmss-cert-v01@openssh.com "
            + base64.b64encode(blob).decode() + " erin@test\n")


class TestSshCertificates(unittest.TestCase):
    def _assets(self, now="2026-12-28T03:00:00Z"):
        text = "\n".join(_SSH_CERTS.values()) + "\n"
        assets, _ = inventory_text(text, "certs.pub", now=now)
        return {a["key_id"]: a for a in assets}

    def test_real_ssh_keygen_certificates_match_dash_l(self):
        a = self._assets()
        self.assertEqual(set(a), {"user-cert-1", "host-cert-1",
                                  "crit-1", "rsa-ca-1"})
        user = a["user-cert-1"]
        self.assertEqual((user["kind"], user["cert_type"],
                          user["serial"], user["principals"]),
                         ("ssh-certificate", "user", 42, ["alice", "bob"]))
        self.assertEqual(user["subject_key_fingerprint_sha256"],
                         "SHA256:dtRuSSVnDofjNQVBy+kA3kVZgKGYly4YwiGATgicEuw")
        self.assertEqual(user["ca_fingerprint_sha256"],
                         "SHA256:JJKiUF3vfvbGMgbbQTS4jEM/JrItvrhwsksw9yK6Djs")
        self.assertEqual((user["not_valid_before"],
                          user["not_valid_after"],
                          user["validity_status"]),
                         ("2026-12-20T00:00:00Z", "2027-12-20T00:00:00Z",
                          "valid"))
        host = a["host-cert-1"]
        self.assertEqual((host["cert_type"], host["algorithm"],
                          host["key_bits"], host["principals"]),
                         ("host", "RSA", 2048, ["host.example.com"]))
        # always:forever carries no validity bounds and no flag.
        self.assertNotIn("not_valid_after", host)
        self.assertNotIn("validity_status", host)
        crit = a["crit-1"]
        self.assertEqual(crit["critical_option_values"],
                         {"force-command": "/bin/true",
                          "source-address": "192.0.2.0/24"})
        self.assertEqual(crit["extensions"],
                         ["permit-X11-forwarding", "permit-agent-forwarding",
                          "permit-port-forwarding", "permit-user-rc"])
        self.assertEqual(crit["validity_status"], "expiring")
        expired = a["rsa-ca-1"]
        self.assertEqual((expired["signature_algorithm"],
                          expired["validity_status"]),
                         ("rsa-sha2-512", "expired"))
        # Ed25519, ECDSA P-384 and RSA CA signatures all verify
        # against the embedded CA key (internal consistency only).
        self.assertEqual({c["signature_status"] for c in a.values()},
                         {"verified"})

    def test_tampered_principal_fails_signature(self):
        line = _SSH_CERTS["user-cert"]
        kind, blob_b64, _comment = line.split()
        blob = base64.b64decode(blob_b64).replace(b"alice", b"alicf")
        tampered = f"{kind} {base64.b64encode(blob).decode()} x\n"
        assets, _ = inventory_text(tampered, "tampered.pub")
        self.assertEqual(assets[0]["principals"], ["alicf", "bob"])
        self.assertEqual(assets[0]["signature_status"], "invalid")

    def test_malformed_and_unknown_critical_option(self):
        kind, blob, _comment = _SSH_CERTS["user-cert"].split()
        truncated = f"{kind} {blob[:-40]}" + "\n"
        assets, _ = inventory_text(truncated, "truncated.pub")
        self.assertEqual(assets, [])
        assets, _ = inventory_text(_constructed_cert(cert_kind=3), "x.pub")
        self.assertEqual(assets, [])  # cert type must be user/host
        critical = _ssh_str(b"x-custom") + _ssh_str(_ssh_str(b"v"))
        assets, _ = inventory_text(
            _constructed_cert(critical=critical), "x.pub")
        self.assertEqual(assets[0]["unknown_critical_options"],
                         ["x-custom"])

    def test_pqc_subject_with_classical_ca_is_still_vulnerable(self):
        assets, _ = inventory_text(_constructed_cert(), "xmss.pub")
        cert = assets[0]
        self.assertFalse(cert["subject_quantum_vulnerable"])
        self.assertTrue(cert["ca_quantum_vulnerable"])
        self.assertTrue(cert["quantum_vulnerable"])
        assets, _ = inventory_text(_constructed_cert(
            ca_type=b"ssh-xmss@openssh.com", ca_fields=(b"\x08" * 64,),
            sig_alg=b"ssh-xmss@openssh.com"), "xmss.pub")
        cert = assets[0]
        self.assertFalse(cert["quantum_vulnerable"])
        self.assertEqual(cert["signature_status"], "unverifiable_here")

    def test_cert_authority_and_options_prefix_lines(self):
        text = ("@cert-authority *.example.com " + _SSH_CERTS["host-cert"]
                + "\ncert-authority,principals=\"alice\" "
                + _SSH_CERTS["user-cert"] + "\n")
        assets, _ = inventory_text(text, "known_hosts")
        self.assertEqual([a["cert_type"] for a in assets],
                         ["host", "user"])


def _krl(sections, comment=b"test-krl", version=7):
    header = (b"SSHKRL\n\x00"
              + struct.pack(">IQQQ", 1, version, 1700000000, 0)
              + _ssh_str(b"") + _ssh_str(comment))
    return header + b"".join(
        bytes([kind]) + _ssh_str(body) for kind, body in sections)


def _ed_blob(byte):
    return _ssh_str(b"ssh-ed25519") + _ssh_str(bytes([byte]) * 32)


# Real throwaway OpenSSH CA + certificates generated with ssh-keygen
# 2026-12-28 (private keys deleted): user cert alice,bob; host cert
# host1.example.com,bad.example.com,*.example.org; user cert with no
# principals (valid for any principal, PROTOCOL.certkeys).
_TRUST_CA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILrdf4W8lB8hgS6LjBGwDdPgXRNYOpHvMFW1nrVF8Gbf ca"
_TRUST_USER_CERT = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIEvP0r8tDnT12ngK0BeYbceJaIhz2zRtOG4bl9J5AIpQAAAAIFjhVgXNGlozswG0RymKF9zQgajxDYQe6L5QKjiZG7G8AAAAAAAAAAIAAAABAAAACmFsaWNlLWNlcnQAAAAQAAAABWFsaWNlAAAAA2JvYgAAAAAAAAAA//////////8AAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACC63X+FvJQfIYEui4wRsA3T4F0TWDqR7zBVtZ61RfBm3wAAAFMAAAALc3NoLWVkMjU1MTkAAABAj7S1Ep/4dl7mr1zRAFbqdvqdrhRm9UU70Fdl/CkbLwcdTEybXJFnErVVG37btDylwhcs/0ExBcI3uBiRMlMYBg== user"
_TRUST_HOST_CERT = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIEgMz04XNZkG+ckWeEhU9p7Ufm+JkH6owZYLz5NCDTUrAAAAIP7VWKfGrfodFHVZkbchCifYsz/16HFu20JNUlwvpK22AAAAAAAAAAMAAAACAAAACWhvc3QtY2VydAAAADkAAAARaG9zdDEuZXhhbXBsZS5jb20AAAAPYmFkLmV4YW1wbGUuY29tAAAADSouZXhhbXBsZS5vcmcAAAAAAAAAAP//////////AAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACC63X+FvJQfIYEui4wRsA3T4F0TWDqR7zBVtZ61RfBm3wAAAFMAAAALc3NoLWVkMjU1MTkAAABANfMMhXDdOQy2NrExN9w9umZvBjBW4U//DKfuMYy7OvL7v1uWqSFT1vQgpupyzc4bBvdYzTb+u34aMJF+57FNCg== host"
_TRUST_ANY_CERT = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIFE8s6vd8eL7fw9v8d7qixCubUN5D4UJKmiTfa+PbkznAAAAIE0skZcsV8MmzOuh4hRtyng+pl593woa80r1zWkRbtJfAAAAAAAAAAQAAAABAAAACGFueS1jZXJ0AAAAAAAAAAAAAAAA//////////8AAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACC63X+FvJQfIYEui4wRsA3T4F0TWDqR7zBVtZ61RfBm3wAAAFMAAAALc3NoLWVkMjU1MTkAAABA5JAvS8ET35BQHwwasn6J483QjUEgIdlBn1PO0fFvgq5M883px7JeihchADf1mn8sdsWeZbjNO7ibLmSYOtlQAA== user2"


class TestSshTrustLines(unittest.TestCase):
    def _cert(self, text, now="2026-12-28T03:00:00Z"):
        assets, _ = inventory_text(text, "tree", now=now)
        match_trust_lines(assets, now=now)
        certs = [a for a in assets if a["kind"] == "ssh-certificate"]
        self.assertEqual(len(certs), 1, assets)
        return certs[0], assets

    def test_option_prefix_parsing(self):
        ca_type, ca_blob, _ = _TRUST_CA.split()
        text = (
            'restrict,command="dump \"/home\"" ' + _TRUST_CA + "\n"
            "# " + _TRUST_CA + "\n"          # commented out: no asset
            "  " + _TRUST_CA + "\n"          # indented bare key
            'command="unterminated ' + _TRUST_CA + "\n"
            'bogus-option="x" ' + _TRUST_CA + "\n")
        assets, _ = inventory_text(text, "authorized_keys")
        self.assertEqual(len(assets), 3, assets)
        self.assertEqual(assets[0]["authorized_keys_options"],
                         ["restrict", 'command=dump "/home"'])
        self.assertNotIn("ssh_line_kind", assets[1])
        self.assertEqual(assets[2]["unknown_authorized_keys_options"],
                         ["bogus-option"])

    def test_user_cert_trust_and_principals_restriction(self):
        cert, _ = self._cert(
            'cert-authority,principals="alice,carol" ' + _TRUST_CA
            + "\n" + _TRUST_USER_CERT + "\n")
        self.assertEqual(cert["trust_status"], "trusted")
        self.assertEqual(cert["trusted_principals"], ["alice"])
        # Restriction with no intersection: CA present, not accepting.
        cert, _ = self._cert(
            'cert-authority,principals="carol" ' + _TRUST_CA + "\n"
            + _TRUST_USER_CERT + "\n")
        self.assertEqual(cert["trust_status"],
                         "ca_present_not_accepting")
        # No principals restriction: CA trusted for the file owner.
        cert, _ = self._cert("cert-authority " + _TRUST_CA + "\n"
                             + _TRUST_USER_CERT + "\n")
        self.assertEqual(cert["trusted_principals"], ["alice", "bob"])
        # principals= without cert-authority is ignored by sshd.
        cert, _ = self._cert('principals="alice" ' + _TRUST_CA + "\n"
                             + _TRUST_USER_CERT + "\n")
        self.assertEqual(cert["trust_status"],
                         "ca_present_not_accepting")
        # No CA line at all claims nothing about other trust stores.
        cert, _ = self._cert(_TRUST_USER_CERT + "\n")
        self.assertEqual(cert["trust_status"], "no_ca_line_in_tree")
        # A host-trust (@cert-authority) line does not trust a user
        # certificate, and vice versa (host case below).
        cert, _ = self._cert("@cert-authority *.example.com "
                             + _TRUST_CA + "\n" + _TRUST_USER_CERT
                             + "\n")
        self.assertEqual(cert["trust_status"],
                         "ca_present_not_accepting")

    def test_any_principal_certificate(self):
        # Zero-length principals = valid for any principal, not none.
        cert, _ = self._cert(
            'cert-authority,principals="alice,carol" ' + _TRUST_CA
            + "\n" + _TRUST_ANY_CERT + "\n")
        self.assertTrue(cert["principals_any"])
        self.assertEqual(cert["trust_status"], "trusted")
        self.assertEqual(cert["trusted_principals"],
                         ["alice", "carol"])

    def test_host_cert_trust_patterns(self):
        # Negation defeats bad.example.com; *.example.org principal
        # does not match the *.example.com pattern (ssh-keygen -F
        # agrees on host1/bad/x.example.org for this line).
        cert, _ = self._cert(
            "@cert-authority *.example.com,!bad.example.com "
            + _TRUST_CA + "\n" + _TRUST_HOST_CERT + "\n")
        self.assertEqual(cert["trust_status"], "trusted")
        self.assertEqual(cert["trusted_principals"],
                         ["host1.example.com"])
        # [host]:port pattern: acceptance depends on the port.
        cert, _ = self._cert(
            "@cert-authority [host1.example.com]:2222 " + _TRUST_CA
            + "\n" + _TRUST_HOST_CERT + "\n")
        self.assertEqual(cert["trust_status"],
                         "trusted_on_nonstandard_port")
        self.assertEqual(
            cert["trust_matches"][0]["port_restricted"], ["2222"])
        # Hashed |1| hostname: HMAC-SHA1 over the name as written.
        import hashlib
        import hmac as hmac_mod
        salt = bytes(range(20))
        hashed = "|1|" + base64.b64encode(salt).decode() + "|" \
            + base64.b64encode(hmac_mod.new(
                salt, b"host1.example.com", hashlib.sha1).digest()
            ).decode()
        cert, _ = self._cert("@cert-authority " + hashed + " "
                             + _TRUST_CA + "\n" + _TRUST_HOST_CERT
                             + "\n")
        self.assertEqual(cert["trusted_principals"],
                         ["host1.example.com"])
        # authorized_keys cert-authority does not trust a host cert.
        cert, _ = self._cert("cert-authority " + _TRUST_CA + "\n"
                             + _TRUST_HOST_CERT + "\n")
        self.assertEqual(cert["trust_status"],
                         "ca_present_not_accepting")

    def test_blockers_and_revoked_marker(self):
        cert, _ = self._cert(
            "cert-authority " + _TRUST_CA + "\n@revoked * "
            + _TRUST_CA + "\n" + _TRUST_USER_CERT + "\n")
        self.assertEqual(cert["trust_status"], "trusted_but_blocked")
        self.assertIn("ca_revoked_marker", cert["trust_blockers"])
        # Tampered principal: signature invalid even though the CA
        # line trusts the (real) CA key.
        kind, blob_b64, _c = _TRUST_USER_CERT.split()
        blob = base64.b64decode(blob_b64).replace(b"alice", b"alicf")
        tampered = f"{kind} {base64.b64encode(blob).decode()} x"
        cert, _ = self._cert("cert-authority " + _TRUST_CA + "\n"
                             + tampered + "\n")
        self.assertEqual(cert["trust_status"], "trusted_but_blocked")
        self.assertIn("signature_invalid", cert["trust_blockers"])
        # Expired expiry-time on the trust line: line not counted.
        cert, _ = self._cert(
            'cert-authority,expiry-time="20200101000000Z" '
            + _TRUST_CA + "\n" + _TRUST_USER_CERT + "\n")
        self.assertEqual(cert["trust_status"],
                         "ca_present_not_accepting")


class TestSshKrl(unittest.TestCase):
    # _constructed_cert: XMSS subject, serial 9, key ID
    # "constructed-1", Ed25519 CA key 0x07*32. Semantics below mirror
    # `ssh-keygen -Q` on OpenSSH 9.6 (see research log iteration 35).
    def _assets(self, krl_bytes_list):
        assets, _ = inventory_text(
            _constructed_cert()
            + "ssh-ed25519 " + base64.b64encode(_ed_blob(0x11)).decode()
            + " plain@test\n"
            + "ssh-ed25519 " + base64.b64encode(_ed_blob(0x22)).decode()
            + " other@test\n", "keys.pub")
        for i, data in enumerate(krl_bytes_list):
            krl = parse_krl(data)
            self.assertIsNotNone(krl)
            krl["file"] = f"revoked{i}.krl"
            assets.append(krl)
        check_revocation(assets)
        cert = next(a for a in assets if a["kind"] == "ssh-certificate")
        plains = [a for a in assets if a["kind"] == "ssh-public-key"]
        return cert, plains, assets

    def test_parse_all_section_kinds(self):
        import hashlib
        ca = _ed_blob(0x07)
        cert_body = (_ssh_str(ca) + _ssh_str(b"")
                     + bytes([0x20]) + _ssh_str(struct.pack(">QQ", 9, 11))
                     + bytes([0x21]) + _ssh_str(struct.pack(">QQ", 20, 22))
                     + bytes([0x22]) + _ssh_str(
                         struct.pack(">Q", 100) + _ssh_str(b"\x05"))
                     + bytes([0x23]) + _ssh_str(_ssh_str(b"constructed-1")))
        data = _krl([
            (1, cert_body),
            (2, _ssh_str(_ed_blob(0x11))),
            (3, _ssh_str(hashlib.sha1(_ed_blob(0x22)).digest())),
            (5, _ssh_str(hashlib.sha256(_ed_blob(0x33)).digest())),
            (255, _ssh_str(b"x@example.com") + b"\x00" + _ssh_str(b"hi")),
        ]) + bytes([4]) + _ssh_str(ca) + _ssh_str(b"fakesig")
        krl = parse_krl(data)
        self.assertEqual((krl["kind"], krl["krl_version"],
                          krl["comment"], krl["generated_date"]),
                         ("ssh-krl", 7, "test-krl", "2023-11-14T22:13:20Z"))
        section = krl["certificate_sections"][0]
        self.assertEqual(section["serials"], [9, 11])
        self.assertEqual(section["serial_ranges"], [[20, 22]])
        self.assertEqual(section["serial_bitmaps"][0]["serials"],
                         [100, 102])
        self.assertEqual(section["key_ids"], ["constructed-1"])
        self.assertEqual(krl["revoked_explicit_keys"], 1)
        self.assertEqual(krl["revoked_fingerprints"], 2)
        # 2 list + 3 range + 2 bitmap serials.
        self.assertEqual(krl["revoked_certificate_serials"], 7)
        self.assertEqual(krl["signature_sections"], 1)
        self.assertTrue(any("not verified" in n
                            for n in krl["krl_notes"]))
        self.assertTrue(any("non-critical" in n
                            for n in krl["krl_notes"]))

    def test_revocation_matching_mirrors_ssh_keygen_q(self):
        import hashlib
        ca = _ed_blob(0x07)
        # Cert revoked by serial (CA-scoped) and key ID; plain 0x11
        # by explicit key; plain 0x22 by SHA256 fingerprint.
        cert_body = (_ssh_str(ca) + _ssh_str(b"")
                     + bytes([0x20]) + _ssh_str(struct.pack(">Q", 9))
                     + bytes([0x23]) + _ssh_str(_ssh_str(b"constructed-1")))
        cert, plains, _ = self._assets([_krl([
            (1, cert_body), (2, _ssh_str(_ed_blob(0x11))),
            (5, _ssh_str(hashlib.sha256(_ed_blob(0x22)).digest()))])])
        self.assertEqual(cert["revocation_status"], "revoked")
        self.assertEqual(cert["revocation_reasons"],
                         ["certificate_key_id", "certificate_serial"])
        self.assertEqual(cert["revoked_by"], ["revoked0.krl"])
        self.assertEqual([p["revocation_status"] for p in plains],
                         ["revoked", "revoked"])
        self.assertEqual(plains[0]["revocation_reasons"],
                         ["explicit_key"])
        self.assertEqual(plains[1]["revocation_reasons"],
                         ["fingerprint_sha256"])
        # Wrong CA serial + unrelated fingerprint: nothing revoked.
        wrong = (_ssh_str(_ed_blob(0x09)) + _ssh_str(b"")
                 + bytes([0x20]) + _ssh_str(struct.pack(">Q", 9)))
        cert, plains, _ = self._assets([_krl([(1, wrong)])])
        self.assertEqual(cert["revocation_status"],
                         "not_revoked_by_inventoried_krl")
        self.assertEqual({p["revocation_status"] for p in plains},
                         {"not_revoked_by_inventoried_krl"})
        # Empty CA applies to all CAs (key ID); range and bitmap too.
        all_ca = (_ssh_str(b"") + _ssh_str(b"")
                  + bytes([0x23]) + _ssh_str(_ssh_str(b"constructed-1")))
        cert, _, _ = self._assets([_krl([(1, all_ca)])])
        self.assertEqual(cert["revocation_reasons"],
                         ["certificate_key_id"])
        ranged = (_ssh_str(ca) + _ssh_str(b"")
                  + bytes([0x21]) + _ssh_str(struct.pack(">QQ", 8, 10))
                  + bytes([0x22]) + _ssh_str(
                      struct.pack(">Q", 0) + _ssh_str(b"\x02\x00")))
        cert, _, _ = self._assets([_krl([(1, ranged)])])
        self.assertEqual(cert["revocation_reasons"],
                         ["certificate_serial_bitmap",
                          "certificate_serial_range"])
        # Explicit/fingerprint sections match a certificate's
        # subject key (measured: ssh-keygen -Q revokes the cert).
        subject = _ssh_str(b"ssh-xmss@openssh.com") + _ssh_str(b"\x06" * 64)
        cert, _, _ = self._assets([_krl([
            (3, _ssh_str(hashlib.sha1(subject).digest()))])])
        self.assertEqual(cert["revocation_reasons"],
                         ["fingerprint_sha1"])
        # No KRL inventoried: not_checked, never "not revoked".
        cert, plains, _ = self._assets([])
        self.assertEqual(cert["revocation_status"], "not_checked")
        self.assertEqual({p["revocation_status"] for p in plains},
                         {"not_checked"})

    def test_malformed_krls_rejected(self):
        ca = _ed_blob(0x07)
        cert_blob = base64.b64decode(
            _SSH_CERTS["user-cert"].split()[1])
        bad = [
            b"XXXXXXX\x00" + _krl([])[8:],                # bad magic
            b"SSHKRL\n\x00" + struct.pack(">IQQQ", 2, 0, 0, 0)
            + _ssh_str(b"") + _ssh_str(b""),              # version 2
            _krl([(2, _ssh_str(ca))])[:-3],               # truncated
            _krl([(99, b"xyz")]),                         # unknown section
            _krl([(255, _ssh_str(b"x@example.com") + b"\x01"
                   + _ssh_str(b"hi"))]),                  # critical ext
            _krl([(5, _ssh_str(b"\x00" * 31))]),          # bad hash length
            _krl([(1, _ssh_str(ca) + _ssh_str(b"") + bytes([0x21])
                   + _ssh_str(struct.pack(">QQ", 12, 10)))]),  # inverted
            _krl([(1, _ssh_str(ca) + _ssh_str(b"") + bytes([0x22])
                   + _ssh_str(struct.pack(">Q", 0)
                              + _ssh_str(b"\x80")))]),   # negative bitmap
            _krl([(2, _ssh_str(cert_blob))]),             # cert as explicit
            _krl([(1, _ssh_str(ca) + _ssh_str(b"") + bytes([0x40])
                   + _ssh_str(b""))]),                    # unknown subsec
        ]
        for data in bad:
            self.assertIsNone(parse_krl(data), data[:20])
        # Empty explicit-key section: OpenSSH accepts it; noted.
        krl = parse_krl(_krl([(2, b"")]))
        self.assertEqual(krl["revoked_explicit_keys"], 0)
        self.assertTrue(any("empty explicit-key" in n
                            for n in krl["krl_notes"]))

    def test_inventory_dir_and_cbom(self):
        from pqc_lab.cbom import inventory_to_cbom
        ca = _ed_blob(0x07)
        cert_body = (_ssh_str(ca) + _ssh_str(b"")
                     + bytes([0x20]) + _ssh_str(struct.pack(">Q", 9)))
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "keys.pub").write_text(_constructed_cert())
            Path(tmp, "revoked.krl").write_bytes(_krl([(1, cert_body)]))
            report = inventory(tmp, now="2026-12-28T00:00:00Z")
        self.assertEqual(report["summary"]["ssh_krls"], 1)
        self.assertEqual(report["summary"]["ssh_assets_revoked"], 1)
        krl = next(a for a in report["assets"]
                   if a["kind"] == "ssh-krl")
        self.assertNotIn("'_bitmap'", str(krl))
        cbom = inventory_to_cbom(report)
        kinds = [c["cryptoProperties"]["assetType"]
                 for c in cbom["components"]]
        self.assertIn("related-crypto-material", kinds)
        # No invented "OpenSSH KRL" algorithm component.
        self.assertNotIn("OpenSSH KRL",
                         [c["name"] for c in cbom["components"]
                          if c["cryptoProperties"]["assetType"]
                          == "algorithm"])
        props = {p["value"] for c in cbom["components"]
                 for p in c.get("properties", [])
                 if p["name"] == "pqc-lab:revocation-status"}
        self.assertEqual(props, {"revoked"})


class TestMalformedKrlIter55(unittest.TestCase):
    """Backlog #55: malformed KRL files were silently dropped.

    parse_krl -> None left no summary trace, so a tree whose only
    revocation material was a truncated/unknown-section KRL read
    inventory_complete with exit 0. KRL-evidence files that do not
    parse are now named in summary.malformed_krl_files, make the
    inventory incomplete (exit 2 when nothing vulnerable), and flag
    SSH assets not proven revoked revocation_check_incomplete.
    """

    def _tree(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, data in files.items():
            path = Path(tmp.name, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(data, bytes):
                path.write_bytes(data)
            else:
                path.write_text(data, encoding="utf-8")
        return inventory(tmp.name, now="2026-12-31T00:00:00Z")

    def test_malformed_krl_variants_counted_and_exit_2(self):
        ca = _ed_blob(0x07)
        variants = {
            "truncated.krl": _krl([(2, _ssh_str(ca))])[:-3],
            "unknown-section.krl": _krl([(99, b"xyz")]),
            "critical-ext.krl": _krl([(255, _ssh_str(b"x@example.com")
                                       + b"\x01" + _ssh_str(b"hi"))]),
            "bad-version.krl": b"SSHKRL\n\x00"
                + struct.pack(">IQQQ", 2, 0, 0, 0)
                + _ssh_str(b"") + _ssh_str(b""),
            "wrong-magic.krl": b"XXXXXXX\x00" + _krl([])[8:],
            "WRONG-MAGIC.KRL": b"XXXXXXX\x00" + _krl([])[8:],
            "empty.krl": b"",
            "near-magic.bin": b"SSHKRL\n\x01" + _krl([])[8:],
            "truncated-magic.bin": b"SSHKRL\n",
            "leading-space.bin": b"\n" + _krl([]),
            "revoked_keys": b"\x00\x01binary garbage\x00",
            "revoked.krl.bak": b"XXXXXXX\x00" + _krl([])[8:],
        }
        for name, data in variants.items():
            with self.subTest(name=name):
                report = self._tree({name: data})
                summary = report["summary"]
                self.assertEqual(summary["malformed_krl_files"], [name])
                self.assertEqual(summary["ssh_krls"], 0)
                self.assertFalse(summary["inventory_complete"])
                self.assertIn("malformed_krl_files",
                              summary["incomplete_reasons"])
                self.assertEqual(summary["exit_code"], 2)
                self.assertEqual(report["files_scanned"], 1)

    def test_text_revoked_keys_garbage_counted_plain_list_not(self):
        report = self._tree({"revoked_keys": "not a key list\n"})
        self.assertEqual(report["summary"]["malformed_krl_files"],
                         ["revoked_keys"])
        self.assertEqual(report["summary"]["exit_code"], 2)
        # sshd RevokedKeys also accepts a plain public-key list.
        key_line = ("ssh-ed25519 "
                    + base64.b64encode(_ed_blob(0x07)).decode() + " ca\n")
        report = self._tree({"revoked_keys": key_line})
        self.assertEqual(report["summary"]["malformed_krl_files"], [])
        self.assertEqual(report["summary"]["total"], 1)
        # Comments/empty only: an empty revoked list, complete.
        report = self._tree({"revoked_keys": "# none revoked yet\n\n"})
        self.assertEqual(report["summary"]["malformed_krl_files"], [])
        self.assertEqual(report["summary"]["exit_code"], 0)

    def test_valid_krl_unaffected_and_prose_not_claimed(self):
        report = self._tree({"revoked.krl": _krl([]),
                             "notes.txt": "SSHKRL format notes\n"})
        summary = report["summary"]
        self.assertEqual(summary["ssh_krls"], 1)
        self.assertEqual(summary["malformed_krl_files"], [])
        self.assertTrue(summary["inventory_complete"])
        self.assertEqual(summary["exit_code"], 0)
        # Valid KRL under a generic name is still inventoried.
        report = self._tree({"revocation-material": _krl([])})
        self.assertEqual(report["summary"]["ssh_krls"], 1)
        self.assertEqual(report["summary"]["exit_code"], 0)

    def _key_line(self, byte=0x07):
        return ("ssh-ed25519 "
                + base64.b64encode(_ed_blob(byte)).decode() + " key\n")

    def test_malformed_krl_flags_revocation_check_incomplete(self):
        # Only a malformed KRL: not_checked, explicitly incomplete.
        report = self._tree({"key.pub": self._key_line(),
                             "bad.krl": _krl([(99, b"x")])})
        key = next(a for a in report["assets"]
                   if a["kind"] == "ssh-public-key")
        self.assertEqual(key["revocation_status"], "not_checked")
        self.assertTrue(key["revocation_check_incomplete"])
        self.assertEqual(
            report["summary"]["ssh_assets_revocation_check_incomplete"],
            1)
        # Vulnerable key still exits 1, incompleteness explicit.
        self.assertEqual(report["summary"]["exit_code"], 1)
        self.assertFalse(report["summary"]["inventory_complete"])

    def test_valid_plus_malformed_krl_not_revoked_is_incomplete(self):
        report = self._tree({"key.pub": self._key_line(),
                             "good.krl": _krl([]),
                             "bad.krl": _krl([(2, _ssh_str(_ed_blob(7)))])[:-3]})
        key = next(a for a in report["assets"]
                   if a["kind"] == "ssh-public-key")
        self.assertEqual(key["revocation_status"],
                         "not_revoked_by_inventoried_krl")
        self.assertTrue(key["revocation_check_incomplete"])
        self.assertEqual(report["summary"]["malformed_krl_files"],
                         ["bad.krl"])

    def test_revoked_by_valid_krl_despite_malformed_sibling(self):
        # Proven revoked stays proven: no incomplete flag on it.
        report = self._tree({
            "key.pub": self._key_line(),
            "good.krl": _krl([(2, _ssh_str(_ed_blob(0x07)))]),
            "bad.krl": b"SSHKRL\n\x00garbage"})
        key = next(a for a in report["assets"]
                   if a["kind"] == "ssh-public-key")
        self.assertEqual(key["revocation_status"], "revoked")
        self.assertNotIn("revocation_check_incomplete", key)
        self.assertEqual(report["summary"]["malformed_krl_files"],
                         ["bad.krl"])

    def test_exit_code_for_summary_malformed_krl(self):
        code, complete, reasons, _reason = exit_code_for_summary(
            {"quantum_vulnerable": 0,
             "malformed_krl_files": ["bad.krl"]})
        self.assertEqual((code, complete), (2, False))
        self.assertIn("malformed_krl_files", reasons)
        code, complete, _r, _reason = exit_code_for_summary(
            {"quantum_vulnerable": 0, "malformed_krl_files": []})
        self.assertEqual((code, complete), (0, True))

    def test_single_file_target_malformed_krl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "bad.krl")
            path.write_bytes(_krl([(99, b"x")]))
            report = inventory(str(path), now="2026-12-31T00:00:00Z")
        self.assertEqual(report["summary"]["malformed_krl_files"],
                         ["bad.krl"])
        self.assertEqual(report["summary"]["exit_code"], 2)


if __name__ == "__main__":
    unittest.main()


class TestSshdConfigTrustStore(unittest.TestCase):
    def _tree(self, files):
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return inventory(root, now="2026-12-29T03:00:00Z")

    def _user_cert(self, report):
        certs = [a for a in report["assets"]
                 if a["kind"] == "ssh-certificate"
                 and a.get("cert_type") == "user"]
        self.assertEqual(len(certs), 1, report["assets"])
        return certs[0]

    def test_trusted_user_ca_keys_with_principals_file(self):
        report = self._tree({
            "sshd_config": "TrustedUserCAKeys /etc/ssh/ca.pub\n"
                           "AuthorizedPrincipalsFile principals.txt\n",
            "ca.pub": _TRUST_CA + "\n",
            "principals.txt": "# comment\nalice\ncarol\n",
            "user-cert.pub": _TRUST_USER_CERT + "\n"})
        cert = self._user_cert(report)
        self.assertEqual(cert["sshd_trust_status"],
                         "trusted_via_sshd_config")
        self.assertEqual(cert["sshd_trusted_principals"], ["alice"])
        cfg = [a for a in report["assets"]
               if a["kind"] == "sshd-config"][0]
        ref = cfg["resolved_references"]["trusted_user_ca_keys"][0]
        self.assertEqual(ref["resolution"], "in_tree_by_basename")
        self.assertEqual(report["summary"]["sshd_configs"], 1)

    def test_empty_principals_not_permitted_and_unresolved(self):
        report = self._tree({
            "sshd_config": "TrustedUserCAKeys ca.pub\n"
                           "RevokedKeys /etc/ssh/missing.krl\n",
            "ca.pub": _TRUST_CA + "\n",
            "any-cert.pub": _TRUST_ANY_CERT + "\n"})
        cert = self._user_cert(report)
        self.assertEqual(cert["sshd_trust_status"],
                         "ca_present_not_accepting")
        self.assertIn("empty_principals_not_permitted_via_"
                      "trusted_user_ca_keys",
                      cert["sshd_trust_blockers"])
        cfg = [a for a in report["assets"]
               if a["kind"] == "sshd-config"][0]
        self.assertEqual(
            cfg["resolved_references"]["revoked_keys"][0]["resolution"],
            "unresolved")

    def test_match_block_conditional_and_command_not_executed(self):
        report = self._tree({
            "sshd_config": "TrustedUserCAKeys=ca.pub\n"
                           "AuthorizedPrincipalsCommand /bin/echo alice\n"
                           "Match User bob\n"
                           "  TrustedUserCAKeys other.pub\n",
            "ca.pub": _TRUST_CA + "\n",
            "user-cert.pub": _TRUST_USER_CERT + "\n"})
        cert = self._user_cert(report)
        self.assertEqual(
            cert["sshd_trust_status"],
            "trusted_conditional_on_principals_command")
        cfg = [a for a in report["assets"]
               if a["kind"] == "sshd-config"][0]
        self.assertEqual(cfg["trusted_user_ca_keys"], ["ca.pub"])
        self.assertEqual(len(cfg["match_conditional_directives"]), 1)

    def test_no_sshd_config_claims_nothing(self):
        report = self._tree({"user-cert.pub": _TRUST_USER_CERT + "\n"})
        self.assertEqual(self._user_cert(report)["sshd_trust_status"],
                         "no_sshd_config_in_tree")


class TestPemLabelCoverage(unittest.TestCase):
    """Iteration 42 (backlog #44): TRUSTED CERTIFICATE, RSA PUBLIC
    KEY and CERTIFICATE REQUEST blocks were silently skipped, so a
    tree holding only those read as zero quantum-vulnerable assets.
    """

    def _csr(self, spki_der, sig_oid="1.2.840.113549.1.1.11"):
        subject = _name([[("2.5.4.3", 0x0C, b"csr.example")]])
        info = _tlv(0x30, _tlv(0x02, b"\x00") + subject + spki_der
                    + _tlv(0xA0, b""))
        return _tlv(0x30, info + _tlv(0x30, _oid(sig_oid))
                    + _tlv(0x03, b"\x00\xff"))

    def test_trusted_certificate_fingerprint_is_cert_only(self):
        cert = _cert(_spki("1.2.840.113549.1.1.1"))
        aux = _tlv(0x30, _tlv(0x30, _oid("1.3.6.1.5.5.7.3.1")))
        assets, _ = inventory_text(
            _pem("TRUSTED CERTIFICATE", cert + aux), "trusted.pem")
        self.assertEqual(len(assets), 1)
        asset = assets[0]
        self.assertEqual(asset["kind"], "certificate")
        self.assertEqual(asset["pem_label"], "TRUSTED CERTIFICATE")
        self.assertTrue(asset["openssl_trust_settings_present"])
        import hashlib
        self.assertEqual(asset["fingerprint_sha256"],
                         hashlib.sha256(cert).hexdigest())
        self.assertTrue(asset["quantum_vulnerable"])

    def test_trusted_certificate_trailing_garbage_rejected(self):
        cert = _cert(_spki("1.2.840.113549.1.1.1"))
        assets, _ = inventory_text(
            _pem("TRUSTED CERTIFICATE", cert + b"\x05\x00"), "t.pem")
        self.assertEqual(assets, [])

    def test_rsa_public_key_pkcs1(self):
        modulus = (1 << 2047) | 1
        der = _tlv(0x30, _tlv(0x02, b"\x00" + modulus.to_bytes(256, "big"))
                   + _tlv(0x02, (65537).to_bytes(3, "big")))
        assets, _ = inventory_text(_pem("RSA PUBLIC KEY", der), "rsa.pem")
        self.assertEqual(len(assets), 1)
        asset = assets[0]
        self.assertEqual(asset["algorithm"], "RSA")
        self.assertEqual(asset["key_bits"], 2048)
        self.assertEqual(asset["public_exponent"], 65537)
        self.assertTrue(asset["quantum_vulnerable"])

    def test_rsa_public_key_malformed_rejected(self):
        for der in (_tlv(0x30, _tlv(0x02, b"\x01")),
                    _tlv(0x30, _tlv(0x02, b"\x00") + _tlv(0x02, b"\x03")),
                    _tlv(0x30, _tlv(0x02, b"\x05") + _tlv(0x02, b"\x03")
                         + _tlv(0x02, b"\x03"))):
            assets, _ = inventory_text(_pem("RSA PUBLIC KEY", der), "r.pem")
            self.assertEqual(assets, [])

    def test_certificate_request_classical_subject_and_signature(self):
        der = self._csr(_spki("1.2.840.113549.1.1.1"))
        assets, _ = inventory_text(
            _pem("CERTIFICATE REQUEST", der), "req.csr")
        self.assertEqual(len(assets), 1)
        asset = assets[0]
        self.assertEqual(asset["kind"], "certificate-request")
        self.assertEqual(asset["subject"], "CN=csr.example")
        self.assertEqual(asset["signature_algorithm"],
                         "sha256WithRSAEncryption")
        self.assertTrue(asset["quantum_vulnerable"])

    def test_certificate_request_pqc_subject_classical_signature(self):
        # ML-DSA-65 subject (2.16.840.1.101.3.4.3.18) signed with RSA:
        # the classical proof-of-possession signature still counts.
        der = self._csr(_spki("2.16.840.1.101.3.4.3.18"))
        assets, _ = inventory_text(
            _pem("NEW CERTIFICATE REQUEST", der), "req.csr")
        asset = assets[0]
        self.assertEqual(asset["pem_label"], "NEW CERTIFICATE REQUEST")
        self.assertFalse(asset["subject_quantum_vulnerable"])
        self.assertTrue(asset["signature_quantum_vulnerable"])
        self.assertTrue(asset["quantum_vulnerable"])

    def test_certificate_request_pqc_subject_and_signature(self):
        der = self._csr(_spki("2.16.840.1.101.3.4.3.18"),
                        sig_oid="2.16.840.1.101.3.4.3.18")
        assets, _ = inventory_text(
            _pem("CERTIFICATE REQUEST", der), "req.csr")
        self.assertFalse(assets[0]["quantum_vulnerable"])

    def test_certificate_request_unknown_signature_stays_unknown(self):
        der = self._csr(_spki("2.16.840.1.101.3.4.3.18"),
                        sig_oid="1.2.3.4.5")
        assets, _ = inventory_text(
            _pem("CERTIFICATE REQUEST", der), "req.csr")
        self.assertIsNone(assets[0]["quantum_vulnerable"])

    def test_certificate_request_malformed_rejected(self):
        assets, _ = inventory_text(
            _pem("CERTIFICATE REQUEST", _tlv(0x30, _tlv(0x02, b"\x00"))),
            "req.csr")
        self.assertEqual(assets, [])

    def test_certificate_request_cbom_is_other_not_certificate(self):
        from pqc_lab.cbom import inventory_to_cbom
        der = self._csr(_spki("1.2.840.113549.1.1.1"))
        assets, _ = inventory_text(
            _pem("CERTIFICATE REQUEST", der), "req.csr")
        cbom = inventory_to_cbom({"assets": assets},
                                 timestamp="2026-12-29T00:00:00Z")
        kinds = [c["cryptoProperties"]["assetType"]
                 for c in cbom["components"]]
        self.assertNotIn("certificate", kinds)
        csr = [c for c in cbom["components"]
               if c["bom-ref"].startswith("crypto/certificate-request/")]
        self.assertEqual(len(csr), 1)
        self.assertEqual(
            csr[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]
            ["type"], "other")


class TestRemainingPemLabels(unittest.TestCase):
    """Iteration 43 (backlog #45): X509 CRL, DH PARAMETERS,
    EC PARAMETERS and PKCS7 blocks were silently skipped -- a tree
    holding only those (real OpenSSL assets) read as zero assets,
    exit 0. Unhandled labels and malformed handled-label blocks are
    now counted by label in the summary instead of dropped.
    """

    def _crl(self, sig_oid="1.2.840.113549.1.1.11", revoked=0):
        return _crl_der(sig_oid, revoked)

    def test_crl_classical_signature_vulnerable(self):
        assets, _ = inventory_text(
            _pem("X509 CRL", self._crl(revoked=2)), "ca.crl")
        self.assertEqual(len(assets), 1)
        asset = assets[0]
        self.assertEqual(asset["kind"], "certificate-revocation-list")
        self.assertEqual(asset["issuer"], "CN=Test CA")
        self.assertEqual(asset["this_update"], "2026-12-29T14:13:03Z")
        self.assertEqual(asset["next_update"], "2027-01-28T14:13:03Z")
        self.assertEqual(asset["revoked_certificates"], 2)
        self.assertTrue(asset["quantum_vulnerable"])

    def test_crl_pqc_signature_not_vulnerable_unknown_stays_unknown(self):
        assets, _ = inventory_text(_pem(
            "X509 CRL", self._crl("2.16.840.1.101.3.4.3.18")), "ca.crl")
        self.assertFalse(assets[0]["quantum_vulnerable"])
        assets, _ = inventory_text(
            _pem("X509 CRL", self._crl("1.2.3.4.5")), "ca.crl")
        self.assertIsNone(assets[0]["quantum_vulnerable"])

    def test_dh_parameters(self):
        prime = (1 << 2047) | 1
        der = _tlv(0x30, _tlv(0x02, b"\x00" + prime.to_bytes(256, "big"))
                   + _tlv(0x02, b"\x02"))
        assets, _ = inventory_text(_pem("DH PARAMETERS", der), "dh.pem")
        self.assertEqual(assets[0]["kind"], "dh-parameters")
        self.assertEqual(assets[0]["prime_bits"], 2048)
        self.assertTrue(assets[0]["quantum_vulnerable"])

    def test_ec_parameters_named_unknown_and_explicit(self):
        assets, _ = inventory_text(
            _pem("EC PARAMETERS", _oid("1.2.840.10045.3.1.7")), "ec.pem")
        self.assertEqual(assets[0]["algorithm"], "EC P-256")
        self.assertTrue(assets[0]["quantum_vulnerable"])
        assets, _ = inventory_text(
            _pem("EC PARAMETERS", _oid("1.2.3.4.5")), "ec.pem")
        self.assertIsNone(assets[0]["quantum_vulnerable"])
        explicit = _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x30, b""))
        assets, _ = inventory_text(
            _pem("EC PARAMETERS", explicit), "ec.pem")
        self.assertEqual(assets[0]["algorithm"],
                         "EC (explicit parameters)")
        self.assertTrue(assets[0]["quantum_vulnerable"])

    def _pkcs7_signed(self, certs):
        return _pkcs7_signed_der(certs)

    def test_pkcs7_embedded_certificates_inventoried(self):
        cert = _cert(_spki("1.2.840.113549.1.1.1"))
        assets, _ = inventory_text(
            _pem("PKCS7", self._pkcs7_signed([cert])), "bundle.p7b")
        self.assertEqual(len(assets), 2)
        container, embedded = assets
        self.assertEqual(container["kind"], "pkcs7")
        self.assertEqual(container["content_type"], "signedData")
        self.assertEqual(container["embedded_certificates"], 1)
        self.assertIsNone(container["quantum_vulnerable"])
        self.assertEqual(embedded["kind"], "certificate")
        self.assertEqual(embedded["pem_label"], "PKCS7")
        self.assertTrue(embedded["quantum_vulnerable"])

    def test_pkcs7_non_signed_data_container_only(self):
        der = _tlv(0x30, _oid("1.2.840.113549.1.7.3")
                   + _tlv(0xA0, _tlv(0x30, b"")))
        assets, _ = inventory_text(_pem("PKCS7", der), "env.p7b")
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["content_type"], "envelopedData")

    def test_malformed_blocks_rejected_and_counted(self):
        stats = {}
        text = (_pem("X509 CRL", _tlv(0x30, _tlv(0x02, b"\x01")))
                + _pem("DH PARAMETERS", _tlv(0x30, _tlv(0x02, b"\x05")))
                + _pem("EC PARAMETERS", _tlv(0x02, b"\x01"))
                + _pem("PKCS7", _tlv(0x30, _tlv(0x02, b"\x01"))))
        assets, _ = inventory_text(text, "bad.pem", stats=stats)
        self.assertEqual(assets, [])
        self.assertEqual(stats["malformed_pem_blocks"],
                         {"X509 CRL": 1, "DH PARAMETERS": 1,
                          "EC PARAMETERS": 1, "PKCS7": 1})

    def test_unhandled_labels_counted_not_dropped(self):
        stats = {}
        text = (_pem("SSH2 PUBLIC KEY", b"\x30\x00")
                + _pem("ANYTHING ELSE", b"\x30\x00")
                + _pem("ANYTHING ELSE", b"\x30\x00"))
        assets, _ = inventory_text(text, "x.pem", stats=stats)
        self.assertEqual(assets, [])
        self.assertEqual(stats["unhandled_pem_labels"],
                         {"SSH2 PUBLIC KEY": 1, "ANYTHING ELSE": 2})

    def test_summary_counts_new_kinds_and_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "all.pem").write_text(
                _pem("X509 CRL", self._crl())
                + _pem("PKCS7", self._pkcs7_signed(
                    [_cert(_spki("1.2.840.113549.1.1.1"))]))
                + _pem("MYSTERY LABEL", b"\x30\x00")
                + _pem("CERTIFICATE", b"\x30\x00"))
            report = inventory(tmp)
        summary = report["summary"]
        self.assertEqual(summary["certificate_revocation_lists"], 1)
        self.assertEqual(summary["pkcs7_containers"], 1)
        self.assertEqual(summary["unhandled_pem_labels"],
                         {"MYSTERY LABEL": 1})
        self.assertEqual(summary["malformed_pem_blocks"],
                         {"CERTIFICATE": 1})
        self.assertGreaterEqual(summary["quantum_vulnerable"], 2)

    def test_cbom_new_kinds_are_other_pkcs7_no_algorithm(self):
        from pqc_lab.cbom import inventory_to_cbom
        text = (_pem("X509 CRL", self._crl())
                + _pem("PKCS7", self._pkcs7_signed(
                    [_cert(_spki("1.2.840.113549.1.1.1"))])))
        assets, _ = inventory_text(text, "all.pem")
        cbom = inventory_to_cbom({"assets": assets},
                                 timestamp="2026-12-29T00:00:00Z")
        by_ref = {c["bom-ref"]: c for c in cbom["components"]}
        crl = [c for r, c in by_ref.items()
               if r.startswith("crypto/certificate-revocation-list/")]
        self.assertEqual(len(crl), 1)
        self.assertEqual(
            crl[0]["cryptoProperties"]
            ["relatedCryptoMaterialProperties"]["type"], "other")
        pkcs7 = [c for r, c in by_ref.items()
                 if r.startswith("crypto/pkcs7/")]
        self.assertEqual(len(pkcs7), 1)
        self.assertNotIn(
            "algorithmRef",
            pkcs7[0]["cryptoProperties"]
            ["relatedCryptoMaterialProperties"])
        self.assertFalse(any("pkcs-7" in r and "/algorithm/" in r
                             for r in by_ref))


class TestOidCoverageIter44(unittest.TestCase):
    """Iteration 44 (backlog #46): X.690 OID first-subidentifier
    decoding plus HashSLH-DSA (RFC 9909 sigAlgs .35-.46) and
    composite ML-DSA (RFC 10073 pkix .37-.54) OID mapping, both
    vulnerable=False. Unknown neighbour arcs stay unknown.
    """

    def test_decode_oid_round_trips(self):
        from pqc_lab.key_inventory import _decode_oid
        for dotted in ("2.48", "2.999", "0.39", "1.39", "2.16",
                       "2.16.840.1.101.3.4.3.35",
                       "1.3.6.1.5.5.7.6.40", "1.2.840.113549.1.1.1"):
            der = _oid(dotted)
            # Strip tag+length (short form for these fixtures).
            self.assertEqual(_decode_oid(der[2:]), dotted)
        # 2.48 is exactly the multi-byte first subidentifier 0x81 0x00.
        self.assertEqual(_oid("2.48"), b"\x06\x02\x81\x00")
        self.assertEqual(_decode_oid(b"\x81\x00"), "2.48")

    def test_decode_oid_malformed_rejected(self):
        from pqc_lab.key_inventory import _decode_oid
        for bad in (b"", b"\x81", b"\x80\x00", b"\x2a\x80\x01",
                    b"\x2a\x81"):
            with self.assertRaises(ValueError, msg=bad.hex()):
                _decode_oid(bad)

    def test_hashslh_spki_inventoried_not_vulnerable(self):
        assets, _ = inventory_text(
            _pem("PUBLIC KEY", _spki("2.16.840.1.101.3.4.3.35")),
            "hashslh.pem")
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["algorithm"],
                         "HashSLH-DSA-SHA2-128s-with-SHA256")
        self.assertEqual(assets[0]["oid"], "2.16.840.1.101.3.4.3.35")
        self.assertFalse(assets[0]["quantum_vulnerable"])

    def test_composite_spki_inventoried_not_vulnerable(self):
        assets, _ = inventory_text(
            _pem("PUBLIC KEY", _spki("1.3.6.1.5.5.7.6.40")),
            "composite.pem")
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["algorithm"],
                         "MLDSA44-ECDSA-P256-SHA256 (composite)")
        self.assertEqual(assets[0]["oid"], "1.3.6.1.5.5.7.6.40")
        self.assertFalse(assets[0]["quantum_vulnerable"])

    def test_all_new_oids_mapped_not_vulnerable(self):
        from pqc_lab.key_inventory import _ALGORITHMS
        for arc in range(35, 47):
            label, vulnerable = _ALGORITHMS[
                f"2.16.840.1.101.3.4.3.{arc}"]
            self.assertTrue(label.startswith("HashSLH-DSA-"), label)
            self.assertFalse(vulnerable, label)
        for arc in range(37, 55):
            label, vulnerable = _ALGORITHMS[f"1.3.6.1.5.5.7.6.{arc}"]
            self.assertTrue(label.startswith("MLDSA"), label)
            self.assertTrue(label.endswith("(composite)"), label)
            self.assertFalse(vulnerable, label)

    def test_signature_oid_path_and_unknown_neighbours(self):
        from pqc_lab.key_inventory import _signature_vulnerable
        self.assertFalse(
            _signature_vulnerable("2.16.840.1.101.3.4.3.35"))
        self.assertFalse(
            _signature_vulnerable("2.16.840.1.101.3.4.3.46"))
        self.assertFalse(_signature_vulnerable("1.3.6.1.5.5.7.6.37"))
        self.assertFalse(_signature_vulnerable("1.3.6.1.5.5.7.6.54"))
        # Neighbour arcs are not guessed: sigAlgs .34/.47 and the
        # pkix .55 composite-KEM draft arc stay unknown.
        self.assertIsNone(
            _signature_vulnerable("2.16.840.1.101.3.4.3.34"))
        self.assertIsNone(
            _signature_vulnerable("2.16.840.1.101.3.4.3.47"))
        self.assertIsNone(_signature_vulnerable("1.3.6.1.5.5.7.6.55"))
        for oid in ("2.16.840.1.101.3.4.3.34",
                    "2.16.840.1.101.3.4.3.47", "1.3.6.1.5.5.7.6.55"):
            assets, _ = inventory_text(
                _pem("PUBLIC KEY", _spki(oid)), "unknown.pem")
            self.assertIsNone(assets[0]["quantum_vulnerable"], oid)
            self.assertEqual(assets[0]["algorithm"],
                             f"unknown ({oid})")

    def test_cbom_both_families_signature_not_vulnerable(self):
        from pqc_lab.cbom import inventory_to_cbom
        text = (_pem("PUBLIC KEY", _spki("2.16.840.1.101.3.4.3.35"))
                + _pem("PUBLIC KEY", _spki("1.3.6.1.5.5.7.6.40")))
        assets, _ = inventory_text(text, "both.pem")
        cbom = inventory_to_cbom({"assets": assets},
                                 timestamp="2026-12-30T00:00:00Z")
        algorithms = {
            c["name"]: c for c in cbom["components"]
            if c["cryptoProperties"]["assetType"] == "algorithm"}
        hashslh = algorithms["HashSLH-DSA-SHA2-128s-with-SHA256"]
        props = hashslh["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(props["primitive"], "signature")
        self.assertEqual(props["nistQuantumSecurityLevel"], 1)
        self.assertIn(
            {"name": "pqc-lab:quantum-vulnerable", "value": "false"},
            hashslh["properties"])
        composite = algorithms["MLDSA44-ECDSA-P256-SHA256 (composite)"]
        props = composite["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(props["primitive"], "signature")
        # No silent level invention for composites (see cbom.py).
        self.assertNotIn("nistQuantumSecurityLevel", props)
        self.assertIn(
            {"name": "pqc-lab:quantum-vulnerable", "value": "false"},
            composite["properties"])

    def test_cbom_signature_algorithm_ref_not_vulnerable(self):
        # A certificate signed with HashSLH-DSA / composite ML-DSA:
        # the CBOM signatureAlgorithmRef must not flip to vulnerable
        # via the "dsa"/"ecdsa"/"rsa" tokens inside the labels.
        from pqc_lab.cbom import inventory_to_cbom
        for sig_oid, label in (
                ("2.16.840.1.101.3.4.3.35",
                 "HashSLH-DSA-SHA2-128s-with-SHA256"),
                ("1.3.6.1.5.5.7.6.40",
                 "MLDSA44-ECDSA-P256-SHA256 (composite)")):
            cert = _cert(_spki(sig_oid), sig_oid=sig_oid)
            assets, _ = inventory_text(
                _pem("CERTIFICATE", cert), "cert.pem")
            self.assertEqual(assets[0]["signature_algorithm"], label)
            cbom = inventory_to_cbom(
                {"assets": assets},
                timestamp="2026-12-30T00:00:00Z")
            algorithm = next(
                c for c in cbom["components"] if c["name"] == label)
            self.assertIn(
                {"name": "pqc-lab:quantum-vulnerable",
                 "value": "false"}, algorithm["properties"])
            self.assertEqual(
                algorithm["cryptoProperties"]
                ["algorithmProperties"]["primitive"], "signature")


class TestInventoryParentSkipDir(unittest.TestCase):
    """Issue #10 item 1: a parent folder named node_modules/ (or
    venv/ etc.) must not make the inventory read 0 files; a skip
    directory inside the tree is still skipped."""

    def test_tree_below_parent_node_modules_is_inventoried(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "node_modules" / "app"
            root.mkdir(parents=True)
            Path(root, "keys.txt").write_text(
                _ssh_line("ssh-ed25519", [b"\x01" * 32]),
                encoding="utf-8")
            inner = root / "node_modules"
            inner.mkdir()
            Path(inner, "keys.txt").write_text(
                _ssh_line("ssh-ed25519", [b"\x02" * 32]),
                encoding="utf-8")
            report = inventory(root)
            self.assertEqual(report["files_scanned"], 1)
            self.assertEqual(report["summary"]["total"], 1, report)


class TestSshOutOfRangeDatesIter49(unittest.TestCase):
    """Issue #10 item 7: an SSH certificate whose uint64 validity
    bound is outside the representable calendar range used to raise
    OverflowError/ValueError and end the whole inventory. It is now
    kept with its raw epoch and a note, validity is compared on the
    epoch, and one bad line/file/stage cannot end the run."""

    NOW = "2026-12-30T00:00:00Z"
    NOW_EPOCH = 1798588800  # 2026-12-30T00:00:00Z

    def _cert(self, **kw):
        assets, _ = inventory_text(
            _constructed_cert(**kw), "x.pub", now=self.NOW)
        self.assertEqual(len(assets), 1, assets)
        return assets[0]

    def test_valid_before_beyond_time_t_kept_next_to_plain_key(self):
        text = (_constructed_cert(valid_before=2 ** 64 - 2)
                + _ssh_line("ssh-ed25519", [b"\x01" * 32]))
        assets, _ = inventory_text(text, "tree", now=self.NOW)
        self.assertEqual([a["kind"] for a in assets],
                         ["ssh-certificate", "ssh-public-key"])
        cert = assets[0]
        self.assertEqual(cert["valid_before_epoch"], 2 ** 64 - 2)
        self.assertNotIn("not_valid_after", cert)
        self.assertTrue(any("valid_before epoch" in n
                            for n in cert["certificate_notes"]),
                        cert)
        self.assertEqual(cert["validity_status"], "valid")
        self.assertEqual(
            cert["days_until_expiry"],
            (2 ** 64 - 2 - self.NOW_EPOCH) // 86400)

    def test_valid_after_beyond_calendar_is_not_yet_valid(self):
        cert = self._cert(valid_after=2 ** 64 - 2)
        self.assertNotIn("not_valid_before", cert)
        self.assertTrue(any("valid_after epoch" in n
                            for n in cert["certificate_notes"]), cert)
        # The string bounds alone would have read this as valid.
        self.assertEqual(cert["validity_status"], "not_yet_valid")

    def test_year_10000_bound_kept_without_invented_date(self):
        cert = self._cert(valid_before=253402300800)  # 10000-01-01
        self.assertNotIn("not_valid_after", cert)
        self.assertEqual(cert["validity_status"], "valid")

    def test_epoch_boundaries_match_string_semantics(self):
        cases = [
            (self.NOW_EPOCH, self.NOW_EPOCH, "expiring", 0),
            (0, self.NOW_EPOCH - 1, "expired", -1),
            (self.NOW_EPOCH + 1, 2 ** 64 - 1, "not_yet_valid", None),
            (0, self.NOW_EPOCH + 30 * 86400, "expiring", 30),
            (0, self.NOW_EPOCH + 31 * 86400, "valid", 31),
        ]
        for after, before, status, days in cases:
            cert = self._cert(valid_after=after, valid_before=before)
            self.assertEqual(cert["validity_status"], status,
                             (after, before, cert))
            if days is None:
                self.assertNotIn("days_until_expiry", cert)
            else:
                self.assertEqual(cert["days_until_expiry"], days)

    def test_always_forever_still_unflagged_with_epochs_kept(self):
        cert = self._cert()
        self.assertEqual(
            (cert["valid_after_epoch"], cert["valid_before_epoch"]),
            (0, 2 ** 64 - 1))
        self.assertNotIn("validity_status", cert)
        self.assertNotIn("not_valid_before", cert)
        self.assertNotIn("not_valid_after", cert)

    def test_tree_with_bad_date_cert_and_plain_key_lists_both(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "cert.pub").write_text(
                _constructed_cert(valid_before=2 ** 64 - 2),
                encoding="utf-8")
            Path(tmp, "key.pub").write_text(
                _ssh_line("ssh-ed25519", [b"\x02" * 32]),
                encoding="utf-8")
            report = inventory(tmp, now=self.NOW)
        self.assertEqual(report["summary"]["total"], 2, report)
        self.assertEqual(report["summary"]["files_failed"], [])
        self.assertEqual(report["summary"]["malformed_ssh_lines"], {})
        self.assertEqual(
            report["summary"]["post_processing_failures"], [])
        from pqc_lab.cbom import inventory_to_cbom
        cbom = inventory_to_cbom(report,
                                 timestamp="2026-12-30T00:00:00Z")
        rendered = str(cbom)
        self.assertNotIn("notValidAfter", rendered)

    def test_one_bad_line_file_or_stage_cannot_end_run(self):
        from unittest import mock
        import pqc_lab.key_inventory as ki
        stats = {}
        with mock.patch.object(
                ki, "_ssh_asset",
                side_effect=OverflowError("boom")):
            assets, _ = inventory_text(
                _ssh_line("ssh-ed25519", [b"\x03" * 32]),
                "x.pub", stats=stats)
        self.assertEqual(assets, [])
        self.assertEqual(stats["malformed_ssh_lines"],
                         {"ssh-ed25519": 1})
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "key.pub").write_text(
                _ssh_line("ssh-ed25519", [b"\x04" * 32]),
                encoding="utf-8")
            with mock.patch.object(
                    ki, "parse_sshd_config",
                    side_effect=ValueError("boom")):
                report = inventory(tmp, now=self.NOW)
            self.assertEqual(report["summary"]["total"], 1, report)
            self.assertEqual(report["summary"]["files_failed"],
                             ["key.pub"])
            with mock.patch.object(
                    ki, "link_chains",
                    side_effect=OverflowError("boom")):
                report = inventory(tmp, now=self.NOW)
            self.assertEqual(report["summary"]["total"], 1, report)
            self.assertEqual(
                report["summary"]["post_processing_failures"],
                ["link_chains"])

    def test_krl_generated_out_of_range_keeps_krl(self):
        header = (b"SSHKRL\n\x00"
                  + struct.pack(">IQQQ", 1, 7, 2 ** 64 - 2, 0)
                  + _ssh_str(b"") + _ssh_str(b"out-of-range"))
        asset = parse_krl(header)
        self.assertIsNotNone(asset)
        self.assertEqual(asset["generated_epoch"], 2 ** 64 - 2)
        self.assertNotIn("generated_date", asset)
        self.assertTrue(any("generated epoch" in n
                            for n in asset["krl_notes"]), asset)

    def test_x509_bound_out_of_range_keeps_asset_pem_and_der(self):
        # Adversarial review of iteration 49: GeneralizedTime
        # 9999-12-31 with a -2359 zone overflows UTC conversion;
        # the RSA asset must stay inventoried, bound omitted.
        validity = _tlv(0x30, _tlv(0x18, b"20260101000000Z")
                        + _tlv(0x18, b"99991231235959-2359"))
        der = _cert_full(_spki("1.2.840.113549.1.1.1"),
                         _tlv(0x30, b""), validity, _tlv(0x30, b""))
        assets, _ = inventory_text(_pem("CERTIFICATE", der),
                                   "cert.pem", now=self.NOW)
        self.assertEqual(len(assets), 1, assets)
        self.assertTrue(assets[0]["quantum_vulnerable"])
        self.assertEqual(assets[0]["not_valid_before"],
                         "2026-01-01T00:00:00Z")
        self.assertNotIn("not_valid_after", assets[0])
        self.assertTrue(assets[0]["validity_notes"], assets[0])
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "cert.der").write_bytes(der)
            report = inventory(tmp, now=self.NOW)
        self.assertEqual(report["summary"]["total"], 1, report)
        self.assertEqual(report["summary"]["quantum_vulnerable"], 1)
        self.assertEqual(report["summary"]["files_failed"], [])

    def test_truncated_ssh_cert_line_counted_not_silent(self):
        stats = {}
        kind, blob, _comment = _SSH_CERTS["user-cert"].split()
        truncated = f"{kind} {blob[:-40]}"
        assets, _ = inventory_text(
            truncated + "\n"
            + _ssh_line("ssh-ed25519", [b"\x05" * 32]),
            "tree", stats=stats)
        self.assertEqual([a["kind"] for a in assets],
                         ["ssh-public-key"])
        self.assertEqual(
            stats["malformed_ssh_lines"],
            {"ssh-ed25519-cert-v01@openssh.com": 1})

    def test_summary_counts_not_yet_valid_and_cbom_keeps_epoch(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "cert.pub").write_text(
                _constructed_cert(valid_after=2 ** 64 - 2),
                encoding="utf-8")
            report = inventory(tmp, now=self.NOW)
        self.assertEqual(
            report["summary"]["ssh_certificates_not_yet_valid"], 1)
        from pqc_lab.cbom import inventory_to_cbom
        cbom = inventory_to_cbom(report,
                                 timestamp="2026-12-30T00:00:00Z")
        props = {p["name"]: p["value"]
                 for c in cbom["components"]
                 for p in c.get("properties", [])}
        self.assertEqual(props["pqc-lab:valid-after-epoch"],
                         str(2 ** 64 - 2))
        self.assertEqual(props["pqc-lab:valid-before-epoch"],
                         str(2 ** 64 - 1))

    def test_reevaluation_clears_stale_verdict(self):
        asset = {"kind": "ssh-certificate",
                 "valid_after_epoch": 0,
                 "valid_before_epoch": self.NOW_EPOCH - 1}
        evaluate_validity(asset, self.NOW)
        self.assertEqual(asset["validity_status"], "expired")
        asset["valid_before_epoch"] = 2 ** 64 - 1
        evaluate_validity(asset, self.NOW)
        self.assertNotIn("validity_status", asset)
        self.assertNotIn("days_until_expiry", asset)


class TestDerBinaryAndHyphenLabelsIter50(unittest.TestCase):
    """Iteration 50 (backlog #47): DER-binary CRL/PKCS#7 files
    (.crl/.p7b/.p7c) and PEM labels outside [A-Z0-9 ] were invisible.
    DER-named files are now tried as DER regardless of NUL bytes,
    identified structurally (certificate, PKCS#7, CRL, SPKI), PEM
    text in a DER-named file still works, unparseable DER-named
    files are counted per suffix, and hyphenated/lowercase/
    underscore PEM labels are counted (handled labels exact).
    """

    NOW = "2026-12-30T00:00:00Z"

    def _expired_cert(self):
        name = _name([[("2.5.4.3", 0x0C, b"leaf.example")]])
        validity = _tlv(0x30, _tlv(0x17, b"250101000000Z")
                        + _tlv(0x17, b"260101000000Z"))
        return _cert_full(_spki("1.2.840.113549.1.1.1"), name,
                          validity, name)

    def test_der_crl_p7b_p7c_recall(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "ca.crl").write_bytes(_crl_der(revoked=1))
            Path(tmp, "bundle.p7b").write_bytes(
                _pkcs7_signed_der([self._expired_cert()]))
            Path(tmp, "bundle.p7c").write_bytes(_pkcs7_signed_der(
                [_cert(_spki("1.2.840.113549.1.1.1"))]))
            report = inventory(tmp, now=self.NOW)
        by_file = {}
        for asset in report["assets"]:
            by_file.setdefault(asset["file"], []).append(asset)
        self.assertEqual([a["kind"] for a in by_file["ca.crl"]],
                         ["certificate-revocation-list"])
        self.assertEqual(by_file["ca.crl"][0]["revoked_certificates"], 1)
        for name in ("bundle.p7b", "bundle.p7c"):
            self.assertEqual([a["kind"] for a in by_file[name]],
                             ["pkcs7", "certificate"])
            self.assertEqual(by_file[name][0]["embedded_certificates"], 1)
            self.assertEqual(by_file[name][0]["content_type"],
                             "signedData")
        # Embedded certificate validity is evaluated like any cert.
        self.assertEqual(by_file["bundle.p7b"][1]["validity_status"],
                         "expired")
        # A DER file has no PEM label; none is invented.
        for asset in report["assets"]:
            self.assertNotIn("pem_label", asset)
        summary = report["summary"]
        self.assertEqual(summary["certificate_revocation_lists"], 1)
        self.assertEqual(summary["pkcs7_containers"], 2)
        self.assertEqual(summary["certificates_expired"], 1)
        self.assertEqual(summary["malformed_der_files"], {})
        # CRL signature + 2 embedded RSA certs vulnerable; the two
        # containers stay unknown.
        self.assertEqual(summary["quantum_vulnerable"], 3)
        self.assertEqual(summary["unknown"], 2)

    def test_der_uppercase_suffix_and_no_nul_bytes(self):
        # A small DER file may hold no NUL in its first 4096 bytes;
        # the old NUL test routed it to the text path and lost it.
        crl = _crl_der()[:-2] + b"\x01\xff"  # signature unused-bits
        # signedData with no empty SETs (a zero length byte is a
        # NUL) and no embedded certificates.
        signed = _tlv(0x30, _tlv(0x02, b"\x01")
                      + _tlv(0x31, _tlv(0x30, _oid("2.16.840.1.101.3.4.2.1")))
                      + _tlv(0x30, _oid("1.2.840.113549.1.7.1"))
                      + _tlv(0x31, _tlv(0x30, _tlv(0x02, b"\x01"))))
        empty_bundle = _tlv(0x30, _oid("1.2.840.113549.1.7.2")
                            + _tlv(0xA0, signed))
        self.assertNotIn(b"\x00", crl)
        self.assertNotIn(b"\x00", empty_bundle)
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "CA.CRL").write_bytes(crl)
            Path(tmp, "EMPTY.P7B").write_bytes(empty_bundle)
            report = inventory(tmp, now=self.NOW)
        kinds = {(a["file"], a["kind"]) for a in report["assets"]}
        self.assertEqual(kinds, {("CA.CRL", "certificate-revocation-list"),
                                 ("EMPTY.P7B", "pkcs7")})
        self.assertEqual(report["summary"]["malformed_der_files"], {})

    def test_malformed_der_counted_per_suffix(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "junk.crl").write_bytes(b"\x30\x03\x02\x01\x00junk")
            Path(tmp, "junk.p7b").write_text("not a pkcs7\n")
            Path(tmp, "junk.p7c").write_bytes(
                _pkcs7_signed_der([_cert(_spki("1.3.101.112"))])[:10])
            # Private-key DER (PKCS#8 shape): never an asset, but
            # the file is counted, not silent.
            Path(tmp, "priv.der").write_bytes(_tlv(
                0x30, _tlv(0x02, b"\x00")
                + _tlv(0x30, _oid("1.3.101.112"))
                + _tlv(0x04, b"\x00" * 34)))
            Path(tmp, "junk.der").write_bytes(_tlv(0x30, _tlv(0x02, b"\x01")))
            Path(tmp, "empty.crt").write_bytes(b"")
            Path(tmp, "good.pem").write_text(
                _pem("CERTIFICATE", _cert(_spki("1.3.101.112"))))
            report = inventory(tmp, now=self.NOW)
        self.assertEqual([a["file"] for a in report["assets"]],
                         ["good.pem"])
        self.assertEqual(report["summary"]["malformed_der_files"],
                         {".crl": 1, ".p7b": 1, ".p7c": 1,
                          ".der": 2, ".crt": 1})
        self.assertEqual(report["summary"]["private_key_blocks_skipped"], 0)

    def test_pem_text_in_der_named_files_still_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "cert.crt").write_text(
                _pem("CERTIFICATE", _cert(_spki("1.3.101.112"))))
            Path(tmp, "ca.crl").write_text(_pem("X509 CRL", _crl_der()))
            Path(tmp, "bundle.p7b").write_text(_pem(
                "PKCS7", _pkcs7_signed_der(
                    [_cert(_spki("1.2.840.113549.1.1.1"))])))
            Path(tmp, "key.cer").write_text(
                _pem("PUBLIC KEY", _spki("1.3.101.112")))
            report = inventory(tmp, now=self.NOW)
        kinds = {(a["file"], a["kind"]) for a in report["assets"]}
        self.assertEqual(kinds, {
            ("cert.crt", "certificate"),
            ("ca.crl", "certificate-revocation-list"),
            ("bundle.p7b", "pkcs7"), ("bundle.p7b", "certificate"),
            ("key.cer", "public-key")})
        # PEM evidence keeps its label, unlike DER assets.
        labels = {a["file"]: a.get("pem_label")
                  for a in report["assets"] if a["kind"] != "certificate"
                  or a["file"] == "bundle.p7b"}
        self.assertEqual(labels["ca.crl"], "X509 CRL")
        self.assertEqual(labels["bundle.p7b"], "PKCS7")
        self.assertEqual(report["summary"]["malformed_der_files"], {})

    def test_der_parser_order_no_misclassification(self):
        empty = _tlv(0x30, b"")
        # v1 certificate: serial INTEGER first, no [0] version --
        # fits the CRL outer shape, must stay a certificate.
        tbs = _tlv(0x30, _tlv(0x02, b"\x01")
                   + _tlv(0x30, _oid("1.2.840.113549.1.1.11"))
                   + empty + empty + empty
                   + _spki("1.2.840.113549.1.1.1"))
        v1_cert = _tlv(0x30, tbs
                       + _tlv(0x30, _oid("1.2.840.113549.1.1.11"))
                       + _tlv(0x03, b"\x00\xff"))
        # PKCS#10 CSR: CRL outer shape, attributes [0] where a CRL
        # requires thisUpdate -- must not be read as a CRL.
        subject = _name([[("2.5.4.3", 0x0C, b"csr.example")]])
        info = _tlv(0x30, _tlv(0x02, b"\x00") + subject
                    + _spki("1.2.840.113549.1.1.1") + _tlv(0xA0, b""))
        csr = _tlv(0x30, info + _tlv(0x30, _oid("1.2.840.113549.1.1.11"))
                   + _tlv(0x03, b"\x00\xff"))
        # CRL without thisUpdate (RFC 5280 requires it): rejected
        # on both the DER and PEM paths, counted on both.
        issuer = _name([[("2.5.4.3", 0x0C, b"Test CA")]])
        no_time_tbs = _tlv(0x30, _tlv(0x02, b"\x01")
                           + _tlv(0x30, _oid("1.2.840.113549.1.1.11"))
                           + issuer)
        no_time_crl = _tlv(
            0x30, no_time_tbs + _tlv(0x30, _oid("1.2.840.113549.1.1.11"))
            + _tlv(0x03, b"\x00\xff"))
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "v1.der").write_bytes(v1_cert)
            Path(tmp, "req.der").write_bytes(csr)
            Path(tmp, "notime.crl").write_bytes(no_time_crl)
            report = inventory(tmp, now=self.NOW)
        self.assertEqual([(a["file"], a["kind"]) for a in report["assets"]],
                         [("v1.der", "certificate")])
        self.assertEqual(report["summary"]["malformed_der_files"],
                         {".der": 1, ".crl": 1})
        stats = {}
        assets, _ = inventory_text(_pem("X509 CRL", no_time_crl),
                                   "ca.crl", stats=stats)
        self.assertEqual(assets, [])
        self.assertEqual(stats["malformed_pem_blocks"], {"X509 CRL": 1})

    def test_der_structural_identification_across_suffixes(self):
        # Identification is structural, so a misnamed file still
        # inventories as what it is; a bare AlgorithmIdentifier
        # SEQUENCE { OID, NULL } is only a PKCS#7 container when
        # the .p7b suffix is the evidence (like a PKCS7 PEM label),
        # never guessed from a generic .der name.
        alg_id = _tlv(0x30, _oid("1.2.840.113549.1.1.1") + b"\x05\x00")
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "cert.p7b").write_bytes(
                _cert(_spki("1.3.101.112")))
            Path(tmp, "crl.p7c").write_bytes(_crl_der())
            Path(tmp, "bundle.der").write_bytes(_pkcs7_signed_der(
                [_cert(_spki("1.2.840.113549.1.1.1"))]))
            Path(tmp, "crl.der").write_bytes(_crl_der())
            Path(tmp, "alg.der").write_bytes(alg_id)
            Path(tmp, "weird.p7b").write_bytes(alg_id)
            report = inventory(tmp, now=self.NOW)
        kinds = {(a["file"], a["kind"]) for a in report["assets"]}
        self.assertEqual(kinds, {
            ("cert.p7b", "certificate"),
            ("crl.p7c", "certificate-revocation-list"),
            ("bundle.der", "pkcs7"), ("bundle.der", "certificate"),
            ("crl.der", "certificate-revocation-list"),
            ("weird.p7b", "pkcs7")})
        weird = [a for a in report["assets"]
                 if a["file"] == "weird.p7b"][0]
        self.assertEqual(weird["content_type"], "1.2.840.113549.1.1.1")
        self.assertIsNone(weird["quantum_vulnerable"])
        self.assertEqual(report["summary"]["malformed_der_files"],
                         {".der": 1})

    def test_der_crl_pkcs7_cbom(self):
        from pqc_lab.cbom import inventory_to_cbom
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "ca.crl").write_bytes(_crl_der())
            Path(tmp, "bundle.p7b").write_bytes(_pkcs7_signed_der(
                [_cert(_spki("1.2.840.113549.1.1.1"))]))
            report = inventory(tmp, now=self.NOW)
        cbom = inventory_to_cbom(report, timestamp="2026-12-30T00:00:00Z")
        by_ref = {c["bom-ref"]: c for c in cbom["components"]}
        crl = [c for r, c in by_ref.items()
               if r.startswith("crypto/certificate-revocation-list/")]
        self.assertEqual(len(crl), 1)
        self.assertEqual(
            crl[0]["cryptoProperties"]
            ["relatedCryptoMaterialProperties"]["type"], "other")
        pkcs7 = [c for r, c in by_ref.items()
                 if r.startswith("crypto/pkcs7/")]
        self.assertEqual(len(pkcs7), 1)
        self.assertNotIn(
            "algorithmRef",
            pkcs7[0]["cryptoProperties"]
            ["relatedCryptoMaterialProperties"])
        certs = [c for r, c in by_ref.items()
                 if r.startswith("crypto/certificate/")
                 and "subject-key" not in r]
        self.assertEqual(len(certs), 1)
        # No invented PEM label anywhere in the CBOM properties.
        prop_names = {p["name"] for c in cbom["components"]
                      for p in c.get("properties", [])}
        self.assertNotIn("pqc-lab:pem-label", prop_names)

    def test_hyphenated_and_other_labels_counted_unhandled(self):
        stats = {}
        text = (_pem("FOO-BAR KEY", b"\x30\x00")
                + _pem("foo-bar", b"\x30\x00")
                + _pem("FOO_BAR", b"\x30\x00")
                # Handled labels match exactly: lowercase is
                # counted, not parsed as a certificate.
                + _pem("certificate", _cert(_spki("1.3.101.112"))))
        assets, skipped = inventory_text(text, "x.pem", stats=stats)
        self.assertEqual(assets, [])
        self.assertEqual(skipped, 0)
        self.assertEqual(stats["unhandled_pem_labels"],
                         {"FOO-BAR KEY": 1, "foo-bar": 1,
                          "FOO_BAR": 1, "certificate": 1})

    def test_hyphenated_private_key_labels_skipped_never_parsed(self):
        cert = _cert(_spki("1.2.840.113549.1.1.1"))
        text = (_pem("PRIVATE-KEY", cert)
                + _pem("RSA-PRIVATE-KEY", cert)
                + _pem("private_key", cert)
                + _pem("OPENSSH-PRIVATE-KEY", cert)
                # Private END label on a mismatched block: still
                # counted private, body never parsed.
                + _pem("FOO", cert).replace("END FOO", "END PRIVATE-KEY"))
        stats = {}
        assets, skipped = inventory_text(text, "keys.pem", stats=stats)
        self.assertEqual(assets, [])
        self.assertEqual(skipped, 5)
        self.assertEqual(stats, {})

    def test_mismatched_end_label_counted_next_block_kept(self):
        good = _pem("CERTIFICATE", _cert(_spki("1.3.101.112")))
        stats = {}
        text = (_pem("CERTIFICATE", _cert(_spki("1.2.840.113549.1.1.1")))
                .replace("END CERTIFICATE", "END CERT")
                + _pem("FOO-BAR", b"\x30\x00")
                .replace("END FOO-BAR", "END BAZ")
                + good)
        assets, _ = inventory_text(text, "mixed.pem", stats=stats)
        self.assertEqual([a["kind"] for a in assets], ["certificate"])
        self.assertEqual(stats["malformed_pem_blocks"],
                         {"CERTIFICATE": 1, "FOO-BAR": 1})
        # A block with no END at all must not swallow the next
        # block either (the orphan BEGIN itself stays uncounted;
        # backlog, not silent asset loss).
        orphan = "-----BEGIN CERTIFICATE-----\nAAAA\n" + good
        assets, _ = inventory_text(orphan, "orphan.pem")
        self.assertEqual([a["kind"] for a in assets], ["certificate"])

    def test_handled_labels_no_regression(self):
        text = (_pem("CERTIFICATE", _cert(_spki("1.3.101.112")))
                + _pem("PUBLIC KEY", _spki("1.3.101.112"))
                + _pem("X509 CRL", _crl_der())
                + _pem("PKCS7", _pkcs7_signed_der(
                    [_cert(_spki("1.2.840.113549.1.1.1"))])))
        stats = {}
        assets, skipped = inventory_text(text, "all.pem", stats=stats)
        self.assertEqual([a["kind"] for a in assets],
                         ["certificate", "public-key",
                          "certificate-revocation-list", "pkcs7",
                          "certificate"])
        self.assertEqual(skipped, 0)
        self.assertEqual(stats, {})

    def test_summary_hyphen_label_and_der_crl_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "hyphen.pem").write_text(
                "-----BEGIN FOO-BAR KEY-----\nAAAA\n"
                "-----END FOO-BAR KEY-----\n")
            Path(tmp, "ca.crl").write_bytes(_crl_der())
            report = inventory(tmp, now=self.NOW)
        summary = report["summary"]
        self.assertEqual(summary["unhandled_pem_labels"],
                         {"FOO-BAR KEY": 1})
        self.assertEqual(summary["certificate_revocation_lists"], 1)
        self.assertEqual(summary["malformed_der_files"], {})
        self.assertEqual(summary["quantum_vulnerable"], 1)


class TestCrlSignatureMismatchIter50(unittest.TestCase):
    """Adversarial review of iteration 50 (F1): _crl_asset read
    only the outer signatureAlgorithm OID, so a CRL whose inner
    tbsCertList.signature was classical sha256WithRSAEncryption
    but whose outer field claimed ML-DSA-44 read post-quantum
    with no warning. RFC 5280 sections 5.1.1.2/5.1.2.2 require
    the outer field to contain the same algorithm identifier as
    the inner one -- the whole AlgorithmIdentifier (OID and
    parameters), not the OID alone. A mismatch is malformed on
    both the DER and PEM paths, counted, never classified.
    """

    NOW = "2026-12-30T00:00:00Z"
    CLASSICAL = "1.2.840.113549.1.1.11"  # sha256WithRSAEncryption
    PQC = "2.16.840.1.101.3.4.3.17"  # ML-DSA-44

    def _crl(self, inner_oid, outer_oid, version=True,
             inner_params=b"", outer_params=b""):
        issuer = _name([[("2.5.4.3", 0x0C, b"Test CA")]])
        tbs = _tlv(0x30, (_tlv(0x02, b"\x01") if version else b"")
                   + _tlv(0x30, _oid(inner_oid) + inner_params)
                   + issuer
                   + _tlv(0x17, b"261229141303Z")
                   + _tlv(0x17, b"270128141303Z"))
        return _tlv(0x30, tbs
                    + _tlv(0x30, _oid(outer_oid) + outer_params)
                    + _tlv(0x03, b"\x00\xff"))

    def test_mismatched_signature_der_counted_malformed(self):
        # Classical inner / PQC outer (the false post-quantum
        # reading) and the reverse (false vulnerable reading):
        # neither is an asset, both are counted malformed.
        for inner, outer in ((self.CLASSICAL, self.PQC),
                             (self.PQC, self.CLASSICAL)):
            with self.subTest(inner=inner, outer=outer):
                with tempfile.TemporaryDirectory() as tmp:
                    Path(tmp, "ca.crl").write_bytes(
                        self._crl(inner, outer))
                    report = inventory(tmp, now=self.NOW)
                self.assertEqual(report["assets"], [])
                self.assertEqual(
                    report["summary"]["malformed_der_files"],
                    {".crl": 1})
                self.assertEqual(
                    report["summary"]["quantum_vulnerable"], 0)
                self.assertEqual(
                    report["summary"]["post_quantum"], 0)

    def test_mismatched_signature_pem_counted_malformed(self):
        for inner, outer in ((self.CLASSICAL, self.PQC),
                             (self.PQC, self.CLASSICAL)):
            with self.subTest(inner=inner, outer=outer):
                stats = {}
                assets, _ = inventory_text(
                    _pem("X509 CRL", self._crl(inner, outer)),
                    "ca.crl.pem", stats=stats)
                self.assertEqual(assets, [])
                self.assertEqual(stats["malformed_pem_blocks"],
                                 {"X509 CRL": 1})
        # Same through a whole-tree inventory summary.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "ca.crl.pem").write_text(_pem(
                "X509 CRL", self._crl(self.CLASSICAL, self.PQC)))
            report = inventory(tmp, now=self.NOW)
        self.assertEqual(report["assets"], [])
        self.assertEqual(report["summary"]["malformed_pem_blocks"],
                         {"X509 CRL": 1})
        self.assertEqual(report["summary"]["post_quantum"], 0)

    def test_matching_signature_still_inventoried(self):
        # v1 CRL (no version INTEGER, as OpenSSL emits when no v2
        # fields are present), classical inner = outer, DER path.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "ca.crl").write_bytes(self._crl(
                self.CLASSICAL, self.CLASSICAL, version=False))
            report = inventory(tmp, now=self.NOW)
        self.assertEqual(len(report["assets"]), 1)
        asset = report["assets"][0]
        self.assertEqual(asset["kind"],
                         "certificate-revocation-list")
        self.assertIs(asset["quantum_vulnerable"], True)
        self.assertEqual(report["summary"]["malformed_der_files"],
                         {})
        # Matching PQC signature, PEM path: still post-quantum.
        stats = {}
        assets, _ = inventory_text(
            _pem("X509 CRL", self._crl(self.PQC, self.PQC,
                                       version=False)),
            "ca.crl.pem", stats=stats)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["algorithm"], "ML-DSA-44")
        self.assertIs(assets[0]["quantum_vulnerable"], False)
        self.assertEqual(stats, {})
        # OpenSSL style: NULL parameters on both sides, identical
        # AlgorithmIdentifier bytes -- accepted, not rejected for
        # carrying parameters.
        assets, _ = inventory_text(
            _pem("X509 CRL", self._crl(
                self.CLASSICAL, self.CLASSICAL,
                inner_params=b"\x05\x00", outer_params=b"\x05\x00")),
            "ca.crl.pem", stats=stats)
        self.assertEqual(len(assets), 1)
        self.assertIs(assets[0]["quantum_vulnerable"], True)
        self.assertEqual(stats, {})
        # Matching unknown OID stays unknown, not malformed.
        assets, _ = inventory_text(
            _pem("X509 CRL", self._crl("1.2.3.4.5", "1.2.3.4.5")),
            "ca.crl.pem", stats=stats)
        self.assertEqual(len(assets), 1)
        self.assertIsNone(assets[0]["quantum_vulnerable"])
        self.assertEqual(stats, {})

    def test_parameter_only_mismatch_is_malformed(self):
        # Same OID, different AlgorithmIdentifier: NULL parameters
        # inside, absent outside (and the reverse) is not the
        # "same algorithm identifier" RFC 5280 requires.
        for inner_params, outer_params in ((b"\x05\x00", b""),
                                           (b"", b"\x05\x00")):
            with self.subTest(inner_params=inner_params,
                              outer_params=outer_params):
                stats = {}
                assets, _ = inventory_text(
                    _pem("X509 CRL", self._crl(
                        self.CLASSICAL, self.CLASSICAL,
                        inner_params=inner_params,
                        outer_params=outer_params)),
                    "ca.crl.pem", stats=stats)
                self.assertEqual(assets, [])
                self.assertEqual(stats["malformed_pem_blocks"],
                                 {"X509 CRL": 1})
        # An AlgorithmIdentifier with a third field is malformed
        # even when both sides carry the same extra field.
        stats = {}
        assets, _ = inventory_text(
            _pem("X509 CRL", self._crl(
                self.CLASSICAL, self.CLASSICAL,
                inner_params=b"\x05\x00\x05\x00",
                outer_params=b"\x05\x00\x05\x00")),
            "ca.crl.pem", stats=stats)
        self.assertEqual(assets, [])
        self.assertEqual(stats["malformed_pem_blocks"],
                         {"X509 CRL": 1})


class TestExitCodeFalseCleanIter51(unittest.TestCase):
    """Backlog #53: incomplete inventory must not exit 0 (clean)."""

    def _run(self, files):
        import contextlib
        import io
        from pqc_lab.key_inventory import main
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in files.items():
                path = Path(tmp, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(content, bytes):
                    path.write_bytes(content)
                else:
                    path.write_text(content, encoding="utf-8")
            report = inventory(tmp)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main([tmp])
            return code, report["summary"], out.getvalue()

    def test_malformed_only_subdir_exits_2(self):
        code, summary, out = self._run(
            {"sub/bad.pem": "-----BEGIN CERTIFICATE-----\n"
                            "!!!not-base64!!!\n"
                            "-----END CERTIFICATE-----\n"})
        self.assertEqual(code, 2)
        self.assertFalse(summary["inventory_complete"])
        self.assertIn("malformed_pem_blocks",
                      summary["incomplete_reasons"])
        self.assertEqual(summary["exit_code"], 2)
        self.assertEqual(summary["exit_reason"], "inventory_incomplete")
        self.assertIn("exit_code=2", out)

    def test_clean_pqc_tree_still_exits_0(self):
        code, summary, _ = self._run(
            {"key.pem": _pem("PUBLIC KEY",
                             _spki("2.16.840.1.101.3.4.3.18",
                                   b"\x02" * 1952))})
        self.assertEqual(code, 0)
        self.assertTrue(summary["inventory_complete"])
        self.assertEqual(summary["incomplete_reasons"], [])
        self.assertEqual(summary["exit_reason"],
                         "no_quantum_vulnerable_assets_found")

    def test_vulnerable_exits_1_and_wins_over_incomplete(self):
        # Priority: 1 whenever vulnerable (unchanged from before
        # iteration 51, so `== 1` consumers keep working); the
        # incompleteness stays explicit in the summary fields.
        code, summary, _ = self._run({
            "key.pem": _pem("PUBLIC KEY", _spki("1.3.101.112")),
            "bad.pem": "-----BEGIN CERTIFICATE-----\n@@@\n"
                       "-----END CERTIFICATE-----\n"})
        self.assertEqual(code, 1)
        self.assertFalse(summary["inventory_complete"])
        self.assertEqual(
            summary["exit_reason"],
            "quantum_vulnerable_found_and_inventory_incomplete")

    def test_unhandled_label_only_exits_2(self):
        code, summary, _ = self._run(
            {"x.pem": _pem("FOO-BAR KEY", b"\x30\x00")})
        self.assertEqual(code, 2)
        self.assertIn("unhandled_pem_labels",
                      summary["incomplete_reasons"])

    def test_unknown_algorithm_only_exits_2(self):
        code, summary, _ = self._run(
            {"key.pem": _pem("PUBLIC KEY", _spki("1.2.3.4.5"))})
        self.assertEqual(code, 2)
        self.assertIn("unknown_assets", summary["incomplete_reasons"])

    def test_private_only_tree_exits_0_by_design(self):
        # Private blocks are counted, never parsed, by design; that
        # alone is not incompleteness (documented in README). Exit 0
        # makes no claim about the skipped block's algorithm.
        code, summary, _ = self._run(
            {"k.pem": _pem("PRIVATE KEY", b"\x30\x00")})
        self.assertEqual(code, 0)
        self.assertEqual(summary["private_key_blocks_skipped"], 1)
        self.assertTrue(summary["inventory_complete"])

    def test_malformed_der_only_exits_2(self):
        code, summary, _ = self._run({"bad.der": b"\x30\x03\x02\x01\x00\xff"})
        self.assertEqual(code, 2)
        self.assertIn("malformed_der_files",
                      summary["incomplete_reasons"])

    def test_every_incomplete_signal_counts(self):
        from pqc_lab.key_inventory import exit_code_for_summary
        base = {"quantum_vulnerable": 0, "unknown": 0,
                "files_failed": [], "malformed_pem_blocks": {},
                "malformed_der_files": {}, "malformed_ssh_lines": {},
                "post_processing_failures": [],
                "unhandled_pem_labels": {}}
        self.assertEqual(exit_code_for_summary(base)[0], 0)
        for field, value in (
                ("files_failed", ["a.pem"]),
                ("malformed_pem_blocks", {"CERTIFICATE": 2}),
                ("malformed_der_files", {".der": 1}),
                ("malformed_ssh_lines", {"ssh-rsa": 1}),
                ("post_processing_failures", ["link_chains"]),
                ("unhandled_pem_labels", {"FOO": 1}),
                ("unknown", 1)):
            with self.subTest(field=field):
                summary = {**base, field: value}
                code, complete, reasons, _ = \
                    exit_code_for_summary(summary)
                self.assertEqual(code, 2)
                self.assertFalse(complete)
                self.assertTrue(reasons)
        # Nested counters summing to zero are not incomplete.
        summary = {**base, "malformed_pem_blocks": {"CERTIFICATE": 0}}
        self.assertEqual(exit_code_for_summary(summary)[0], 0)

    def test_missing_target_exits_2_not_clean(self):
        import contextlib
        import io
        from pqc_lab.key_inventory import main
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp, "no-such-tree"))
            report = inventory(missing)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main([missing])
        self.assertEqual(code, 2)
        self.assertFalse(report["summary"]["inventory_complete"])
        self.assertIn("target_not_found",
                      report["summary"]["incomplete_reasons"])

    def test_unreadable_file_is_named_and_exits_2(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "key.pem").write_text(
                _pem("PUBLIC KEY",
                     _spki("2.16.840.1.101.3.4.3.18", b"\x02" * 1952)),
                encoding="utf-8")
            with mock.patch.object(Path, "read_bytes",
                                   side_effect=OSError("denied")):
                report = inventory(tmp)
        self.assertEqual(report["summary"]["files_failed"], ["key.pem"])
        self.assertEqual(report["summary"]["exit_code"], 2)

    def test_sshd_config_only_tree_exits_0(self):
        # sshd-config/KRL assets carry quantum_vulnerable=None as
        # not-applicable (not key material), not unknown algorithm.
        code, summary, _ = self._run({"sshd_config": "Port 22\n"})
        self.assertEqual(summary["unknown"], 1)
        self.assertEqual(summary["unknown_algorithm_assets"], 0)
        self.assertEqual(code, 0)

    def test_operational_errors_exit_3_not_1(self):
        import contextlib
        import io
        from pqc_lab.key_inventory import main
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "key.pem").write_text(
                _pem("PUBLIC KEY",
                     _spki("2.16.840.1.101.3.4.3.18", b"\x02" * 1952)),
                encoding="utf-8")
            for argv in ([tmp, "--now", "bogus"],
                         [tmp, "--json", "/nonexistent-dir-xyz/x.json"]):
                with self.subTest(argv=argv):
                    err = io.StringIO()
                    with contextlib.redirect_stdout(io.StringIO()), \
                            contextlib.redirect_stderr(err):
                        self.assertEqual(main(argv), 3)
                    self.assertIn("error", err.getvalue())
            # Usage errors are operational too, not incomplete (2).
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    main([])
            self.assertEqual(ctx.exception.code, 3)


def _der_int_bytes(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _tlv(0x02, raw)


def _rsa_spki(n, e):
    key = _tlv(0x30, _der_int_bytes(n) + _der_int_bytes(e))
    return _spki("1.2.840.113549.1.1.1", key, params=b"\x05\x00")


def _dsa_spki(p_, q, g, y):
    params = _tlv(0x30, _der_int_bytes(p_) + _der_int_bytes(q)
                  + _der_int_bytes(g))
    return _spki("1.2.840.10040.4.1", _der_int_bytes(y), params=params)


def _mpint(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return b"\x00" + raw if raw[0] & 0x80 else raw


class TestVerifySizeCapsIter52(unittest.TestCase):
    """Backlog #54: unbounded RSA/DSA exponents in verification.

    Oversized/implausible keys refuse verification
    (unverifiable_here, never verified, never invalid) while still
    being inventoried as assets. The SSH path previously checked
    nothing: an e=1 CA key "verified" a crafted signature equal to
    the padded DigestInfo.
    """

    _N2048 = (1 << 2047) + 12345

    def _cert_asset(self, sig_oid="1.2.840.113549.1.1.11"):
        assets, _ = inventory_text(
            _pem("CERTIFICATE", _cert(_spki("1.3.101.112"),
                                      sig_oid=sig_oid)), "leaf.pem")
        return assets[0]

    def _ssh_cert(self, ca_type, ca_fields, sig_alg, signature_fn):
        signed = b"".join([
            _ssh_str(b"ssh-xmss-cert-v01@openssh.com"),
            _ssh_str(b"\x01" * 32),
            _ssh_str(b"\x06" * 64),
            struct.pack(">Q", 9),
            struct.pack(">I", 1),
            _ssh_str(b"caps-1"),
            _ssh_str(_ssh_str(b"erin")),
            struct.pack(">Q", 0),
            struct.pack(">Q", 2 ** 64 - 1),
            _ssh_str(b""),
            _ssh_str(b""),
            _ssh_str(b""),
            _ssh_str(b"".join(_ssh_str(f)
                              for f in (ca_type,) + ca_fields)),
        ])
        blob = signed + _ssh_str(
            _ssh_str(sig_alg) + _ssh_str(signature_fn(signed)))
        text = ("ssh-xmss-cert-v01@openssh.com "
                + base64.b64encode(blob).decode() + " erin@test\n")
        assets, _ = inventory_text(text, "caps.pub")
        return assets[0]

    def test_x509_rsa_exponent_over_cap_unverifiable(self):
        cert = self._cert_asset()
        for e in ((1 << 256) + 1, (1 << 100000) + 1):
            with self.subTest(e_bits=e.bit_length()):
                status, note = verify_certificate_signature(
                    cert, _rsa_spki(self._N2048, e))
                self.assertEqual(status, "unverifiable_here")
                self.assertIn("256", note)

    def test_x509_rsa_modulus_over_cap_unverifiable(self):
        status, note = verify_certificate_signature(
            self._cert_asset(), _rsa_spki((1 << 16384) + 1, 65537))
        self.assertEqual(status, "unverifiable_here")
        self.assertIn("16384", note)

    def test_x509_rsa_pss_exponent_over_cap_unverifiable(self):
        cert = self._cert_asset(sig_oid="1.2.840.113549.1.1.10")
        status, note = verify_certificate_signature(
            cert, _rsa_spki(self._N2048, (1 << 300) + 1))
        self.assertEqual(status, "unverifiable_here")
        self.assertIn("256", note)

    def test_rsa_exponent_at_cap_still_verifies(self):
        # e exactly 256 bits is inside the cap: verification runs and
        # the garbage signature reads invalid, not refused.
        status, _note = verify_certificate_signature(
            self._cert_asset(), _rsa_spki(self._N2048, (1 << 255) + 1))
        self.assertEqual(status, "invalid")

    def test_oversized_key_still_inventoried(self):
        text = _ssh_line("ssh-rsa", [_mpint((1 << 100000) + 1),
                                     _mpint((1 << 16384) + 1)])
        assets, _ = inventory_text(text, "authorized_keys")
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["key_bits"], 16385)
        self.assertTrue(assets[0]["quantum_vulnerable"])

    def test_ssh_rsa_ca_e1_forgery_not_verified(self):
        import hashlib
        def forged(signed):
            digest_info = (bytes.fromhex(
                "3031300d060960864801650304020105000420")
                + hashlib.sha256(signed).digest())
            return (b"\x00\x01" + b"\xff" * (256 - len(digest_info) - 3)
                    + b"\x00" + digest_info)
        for e in (1, 2, 4):
            with self.subTest(e=e):
                cert = self._ssh_cert(
                    b"ssh-rsa", (_mpint(e), _mpint(self._N2048)),
                    b"rsa-sha2-256", forged)
                self.assertEqual(cert["signature_status"],
                                 "unverifiable_here")

    def test_ssh_rsa_ca_exponent_over_cap_unverifiable(self):
        cert = self._ssh_cert(
            b"ssh-rsa", (_mpint((1 << 300) + 1), _mpint(self._N2048)),
            b"rsa-sha2-256", lambda signed: b"\x02" * 256)
        self.assertEqual(cert["signature_status"], "unverifiable_here")
        self.assertIn("256", cert["signature_note"])

    def test_x509_dsa_over_cap_and_implausible_unverifiable(self):
        cert = self._cert_asset(sig_oid="1.2.840.10040.4.3")
        cases = [
            ((1 << 8192) + 1, (1 << 255) + 1, 2, 3),       # p over cap
            ((1 << 2047) + 1, (1 << 512) + 1, 2, 3),       # q over cap
            ((1 << 2047) + 1, (1 << 255) + 1,
             (1 << 2047) + 1, 3),                          # g >= p
            ((1 << 2047) + 1, (1 << 255) + 1, 1, 1),       # g/y below 2
        ]
        for key in cases:
            with self.subTest(p_bits=key[0].bit_length(),
                              q_bits=key[1].bit_length(), g=key[2]):
                status, _note = verify_certificate_signature(
                    cert, _dsa_spki(*key))
                self.assertEqual(status, "unverifiable_here")

    def test_ssh_dsa_ca_implausible_and_over_cap_unverifiable(self):
        # g = y = 1 makes v = 1, so r = 1 "verifies" for any s.
        forged = lambda signed: (1).to_bytes(20, "big") * 2
        cert = self._ssh_cert(
            b"ssh-dss",
            tuple(_mpint(v) for v in
                  ((1 << 2047) + 1, (1 << 159) + 1, 1, 1)),
            b"ssh-dss", forged)
        self.assertEqual(cert["signature_status"], "unverifiable_here")
        cert = self._ssh_cert(
            b"ssh-dss",
            tuple(_mpint(v) for v in
                  ((1 << 8192) + 1, (1 << 159) + 1, 2, 3)),
            b"ssh-dss", forged)
        self.assertEqual(cert["signature_status"], "unverifiable_here")
        self.assertIn("8192", cert["signature_note"])

    def test_ambiguous_issuers_all_refused_unverifiable(self):
        ca_name = _name([[("2.5.4.3", 0x0C, b"Caps CA")]])
        leaf_name = _name([[("2.5.4.3", 0x0C, b"Leaf")]])
        validity = _tlv(0x30, _tlv(0x17, b"260101000000Z")
                        + _tlv(0x17, b"270101000000Z"))
        ders = [
            _cert_full(_rsa_spki(self._N2048 + offset, (1 << 300) + 1),
                       ca_name, validity, ca_name)
            for offset in (0, 2)]
        ders.append(_cert_full(_spki("1.3.101.112"), ca_name,
                               validity, leaf_name))
        text = "".join(_pem("CERTIFICATE", der) for der in ders)
        assets, _ = inventory_text(text, "ambiguous.pem")
        link_chains(assets)
        leaf = [a for a in assets if a.get("subject") == "CN=Leaf"][0]
        self.assertEqual(leaf["signature_status"], "unverifiable_here")
