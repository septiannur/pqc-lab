import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqc_lab import cbom_validate  # noqa: E402
from pqc_lab.cbom import to_cbom  # noqa: E402
from pqc_lab.scanner import scan  # noqa: E402

try:
    import jsonschema  # noqa: F401

    HAS_JSONSCHEMA = True
except ImportError:
    HAS_JSONSCHEMA = False


def _mini_schemas() -> dict:
    """Tiny draft-07 stand-in with an external $ref, for offline wiring tests.

    This is NOT the CycloneDX schema; the real pinned schemas are exercised
    by running the CLI (see research/LOG.md iteration 6). These tests prove
    the resolver/store/error-reporting logic without network access.
    """
    return {
        cbom_validate.MAIN_SCHEMA: {
            "$id": "http://example.invalid/bom-1.6.schema.json",
            "type": "object",
            "required": ["bomFormat", "specVersion", "components"],
            "properties": {
                "bomFormat": {"const": "CycloneDX"},
                "specVersion": {"const": "1.6"},
                "components": {
                    "type": "array",
                    "items": {"$ref": "spdx.schema.json#/definitions/component"},
                },
            },
        },
        "spdx.schema.json": {
            "$id": "http://example.invalid/spdx.schema.json",
            "definitions": {
                "component": {
                    "type": "object",
                    "required": ["type", "name"],
                    "properties": {
                        "type": {"enum": ["cryptographic-asset", "application"]},
                        "name": {"type": "string"},
                    },
                }
            },
        },
        "jsf-0.82.schema.json": {"$id": "http://example.invalid/jsf.schema.json"},
    }


class TestPinning(unittest.TestCase):
    def test_check_pin_rejects_tampered_bytes(self):
        with self.assertRaises(cbom_validate.SchemaPinError):
            cbom_validate.check_pin(cbom_validate.MAIN_SCHEMA, b"{}")

    def test_load_schemas_verifies_pin_before_caching(self):
        good = {name: json.dumps({"name": name}).encode() for name in cbom_validate.PINNED_SCHEMAS}
        pins = {name: hashlib.sha256(data).hexdigest() for name, data in good.items()}
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            with mock.patch.dict(cbom_validate.PINNED_SCHEMAS, pins, clear=True):
                schemas = cbom_validate.load_schemas(cache, fetch=lambda n: good[n])
                self.assertEqual(set(schemas), set(good))
                # Second load comes from cache: fetch must not be called.
                def boom(name):
                    raise AssertionError("fetch called despite cache")

                schemas2 = cbom_validate.load_schemas(cache, fetch=boom)
                self.assertEqual(schemas2, schemas)
                # Tampered cache bytes are rejected, not trusted.
                (cache / cbom_validate.MAIN_SCHEMA).write_bytes(b"{}")
                with self.assertRaises(cbom_validate.SchemaPinError):
                    cbom_validate.load_schemas(cache, fetch=boom)


@unittest.skipUnless(HAS_JSONSCHEMA, "jsonschema not installed")
class TestValidateWiring(unittest.TestCase):
    def test_generated_cbom_passes_and_broken_cbom_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text("sig = 'Ed25519'\n", encoding="utf-8")
            cbom = to_cbom(scan(tmp), timestamp="2026-12-26T00:00:00Z")
            self.assertEqual(cbom_validate.validate_cbom(cbom, _mini_schemas()), [])

            broken = json.loads(json.dumps(cbom))
            broken["specVersion"] = "9.9"
            broken["components"][0]["type"] = "not-a-real-type"
            errors = cbom_validate.validate_cbom(broken, _mini_schemas())
            self.assertEqual(len(errors), 2)
            self.assertTrue(any(e.startswith("specVersion:") for e in errors))
            self.assertTrue(any(e.startswith("components/0/type:") for e in errors))


if __name__ == "__main__":
    unittest.main()
