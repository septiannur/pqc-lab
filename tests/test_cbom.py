import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqc_lab.cbom import to_cbom  # noqa: E402
from pqc_lab.scanner import scan  # noqa: E402


class TestCbom(unittest.TestCase):
    def test_dedupes_algorithms_and_preserves_occurrences(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(
                "key = rsa.generate_private_key(65537, 2048)  # RSA\n"
                "other = 'RSA OAEP padding'\n"
                "sig = 'Ed25519'\n"
                "legacy = 'SHA1'\n",
                encoding="utf-8",
            )
            Path(tmp, "requirements.txt").write_text("liboqs-python==0.17.0\n", encoding="utf-8")
            report = scan(tmp)
            cbom = to_cbom(report, timestamp="2026-12-25T00:00:00Z")

            self.assertEqual(cbom["bomFormat"], "CycloneDX")
            self.assertEqual(cbom["specVersion"], "1.6")
            self.assertTrue(cbom["serialNumber"].startswith("urn:uuid:"))
            by_name = {c["name"]: c for c in cbom["components"]}
            # One component per distinct algorithm label, none lost/invented.
            self.assertEqual(set(by_name), set(report["summary"]["by_algorithm"]))
            total_occurrences = sum(
                len(c["evidence"]["occurrences"]) for c in cbom["components"]
            )
            self.assertEqual(total_occurrences, report["summary"]["total"])

            rsa = by_name["RSA"]
            self.assertEqual(rsa["type"], "cryptographic-asset")
            self.assertEqual(rsa["cryptoProperties"]["assetType"], "algorithm")
            self.assertEqual(
                rsa["cryptoProperties"]["algorithmProperties"],
                {"primitive": "pke", "nistQuantumSecurityLevel": 0},
            )
            self.assertGreaterEqual(len(rsa["evidence"]["occurrences"]), 2)
            for occ in rsa["evidence"]["occurrences"]:
                self.assertIn("location", occ)
                self.assertIsInstance(occ["line"], int)

            # Legacy hash + PQC signal: no invented quantum security level.
            for name in ("SHA-1/MD5 (legacy)", "ML-KEM/ML-DSA (PQC)"):
                props = by_name[name]["cryptoProperties"]["algorithmProperties"]
                self.assertNotIn("nistQuantumSecurityLevel", props)
            pqc_props = {
                p["name"]: p["value"] for p in by_name["ML-KEM/ML-DSA (PQC)"]["properties"]
            }
            self.assertEqual(pqc_props["pqc-lab:quantum-vulnerable"], "false")

            refs = {c["bom-ref"] for c in cbom["components"]}
            self.assertEqual(len(refs), len(cbom["components"]))  # unique refs
            self.assertEqual(set(cbom["dependencies"][0]["dependsOn"]), refs)

    def test_clean_scan_exports_empty_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "ok.py").write_text("import hashlib\n", encoding="utf-8")
            cbom = to_cbom(scan(tmp))
            self.assertEqual(cbom["components"], [])
            self.assertEqual(cbom["dependencies"][0]["dependsOn"], [])


if __name__ == "__main__":
    unittest.main()


INVENTORY = {
    "target": "tree",
    "assets": [
        {"kind": "certificate", "algorithm": "RSA", "oid": "1.2.840.113549.1.1.1",
         "quantum_vulnerable": True, "key_bits": 2048, "public_key_bytes": 270,
         "signature_algorithm": "sha256WithRSAEncryption",
         "signature_oid": "1.2.840.113549.1.1.11", "file": "rsa-cert.pem",
         "subject": "CN=example.test, O=Example", "issuer": "CN=Example CA",
         "not_valid_before": "2026-01-01T00:00:00Z",
         "not_valid_after": "2027-01-01T00:00:00Z"},
        {"kind": "public-key", "algorithm": "ML-DSA-65",
         "oid": "2.16.840.1.101.3.4.3.18", "quantum_vulnerable": False,
         "public_key_bytes": 1952, "file": "mldsa-pub.pem"},
        {"kind": "ssh-public-key", "algorithm": "Ed25519",
         "ssh_type": "ssh-ed25519", "quantum_vulnerable": True,
         "file": "authorized_keys"},
        {"kind": "public-key", "algorithm": "unknown (1.2.3.4)",
         "oid": "1.2.3.4", "quantum_vulnerable": None, "file": "odd.pem"},
    ],
    "summary": {"total": 4, "quantum_vulnerable": 2, "post_quantum": 1,
                "unknown": 1, "private_key_blocks_skipped": 1},
    "caveat": "inventory caveat",
}


class TestCbomAssets(unittest.TestCase):
    def test_inventory_components_counts_refs_and_levels(self):
        from pqc_lab.cbom import inventory_to_cbom

        cbom = inventory_to_cbom(INVENTORY, timestamp="2026-12-27T00:00:00Z")
        comps = cbom["components"]
        by_type = {}
        for c in comps:
            by_type.setdefault(c["cryptoProperties"]["assetType"], []).append(c)
        # 1 certificate + its subject key + 3 standalone keys; counts
        # match the inventory (4 assets, 1 of them a certificate).
        self.assertEqual(len(by_type["certificate"]), 1)
        self.assertEqual(len(by_type["related-crypto-material"]), 4)
        # Algorithms: RSA, sha256WithRSAEncryption, ML-DSA-65, Ed25519,
        # unknown -- deduplicated, none invented.
        self.assertEqual({c["name"] for c in by_type["algorithm"]},
                         {"RSA", "sha256WithRSAEncryption", "ML-DSA-65",
                          "Ed25519", "unknown (1.2.3.4)"})
        refs = {c["bom-ref"] for c in comps}
        self.assertEqual(len(refs), len(comps))
        self.assertEqual(set(cbom["dependencies"][0]["dependsOn"]), refs)
        # Every cross-reference resolves to an emitted component.
        for c in comps:
            cp = c["cryptoProperties"]
            for key in ("certificateProperties",
                        "relatedCryptoMaterialProperties"):
                for field in ("signatureAlgorithmRef", "subjectPublicKeyRef",
                              "algorithmRef"):
                    if field in cp.get(key, {}):
                        self.assertIn(cp[key][field], refs)
        cert = by_type["certificate"][0]
        self.assertEqual(
            cert["cryptoProperties"]["certificateProperties"]
                ["certificateFormat"], "X.509")
        self.assertEqual(
            cert["cryptoProperties"]["certificateProperties"]
                ["certificateExtension"], "pem")
        cert_props = cert["cryptoProperties"]["certificateProperties"]
        self.assertEqual(cert_props["subjectName"],
                         "CN=example.test, O=Example")
        self.assertEqual(cert_props["issuerName"], "CN=Example CA")
        self.assertEqual(cert_props["notValidBefore"],
                         "2026-01-01T00:00:00Z")
        self.assertEqual(cert_props["notValidAfter"],
                         "2027-01-01T00:00:00Z")
        levels = {c["name"]: c["cryptoProperties"]["algorithmProperties"]
                  .get("nistQuantumSecurityLevel")
                  for c in by_type["algorithm"]}
        self.assertEqual(levels["RSA"], 0)
        self.assertEqual(levels["ML-DSA-65"], 3)  # FIPS 204 category 3
        self.assertIsNone(levels["unknown (1.2.3.4)"])  # never guessed
        prims = {c["name"]: c["cryptoProperties"]["algorithmProperties"]
                 ["primitive"] for c in by_type["algorithm"]}
        self.assertEqual(prims["sha256WithRSAEncryption"], "signature")
        self.assertEqual(prims["ML-DSA-65"], "signature")


    def test_ssh_certificate_component_and_signature_level(self):
        from pqc_lab.cbom import inventory_to_cbom
        inventory = {"assets": [
            {"kind": "ssh-certificate", "algorithm": "Ed25519",
             "ssh_type": "ssh-ed25519-cert-v01@openssh.com",
             "quantum_vulnerable": True, "key_id": "user-1",
             "principals": ["alice"], "ca_algorithm": "ECDSA P-384",
             "ca_quantum_vulnerable": True,
             "signature_algorithm": "ecdsa-sha2-nistp384",
             "not_valid_before": "2026-01-01T00:00:00Z",
             "not_valid_after": "2027-01-01T00:00:00Z",
             "file": "user-cert.pub"},
            # PQC subject, classical issuer signature: the signature
            # algorithm component must still carry level 0.
            {"kind": "certificate", "algorithm": "ML-DSA-65",
             "quantum_vulnerable": False,
             "signature_algorithm": "sha256WithRSAEncryption",
             "file": "mldsa.pem"},
        ], "summary": {}, "caveat": "c"}
        cbom = inventory_to_cbom(inventory,
                                 timestamp="2026-12-28T00:00:00Z")
        certs = [c for c in cbom["components"]
                 if c["cryptoProperties"]["assetType"] == "certificate"]
        self.assertEqual(len(certs), 2)
        formats = {c["cryptoProperties"]["certificateProperties"]
                   ["certificateFormat"] for c in certs}
        self.assertEqual(formats, {"OpenSSH", "X.509"})
        levels = {c["name"]: c["cryptoProperties"]["algorithmProperties"]
                  .get("nistQuantumSecurityLevel")
                  for c in cbom["components"]
                  if c["cryptoProperties"]["assetType"] == "algorithm"}
        self.assertEqual(levels["sha256WithRSAEncryption"], 0)
        self.assertEqual(levels["ecdsa-sha2-nistp384"], 0)
        self.assertEqual(levels["ML-DSA-65"], 3)

    def test_merge_with_scan_dedupes_algorithm_components(self):
        report = {"target": "tree", "readiness_score": 90, "caveat": "c",
                  "findings": [{"algorithm": "RSA", "severity": "high",
                                "file": "app.py", "line": 1,
                                "recommendation": "migrate"}]}
        cbom = to_cbom(report, inventory=INVENTORY)
        rsa = [c for c in cbom["components"] if c["name"] == "RSA"]
        self.assertEqual(len(rsa), 1)  # scanner + inventory share one
        self.assertEqual(len(rsa[0]["evidence"]["occurrences"]), 1)
