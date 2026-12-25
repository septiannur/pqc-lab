"""Validate a CycloneDX 1.6 CBOM against the official JSON schema.

The schemas are fetched from the CycloneDX specification repository and
pinned by SHA-256: if upstream bytes change, validation fails loudly
instead of silently validating against a different schema than the one
this project recorded. The main schema references ``spdx.schema.json``
and ``jsf-0.82.schema.json``, so all three are fetched and registered
in the resolver store; no other network access happens.

Requires the optional ``jsonschema`` package
(``pip install 'pqc-lab[validate]'`` or ``pip install jsonschema``).
Everything else is stdlib.

Usage:
    python3 -m pqc_lab.cbom_validate cbom.json [--cache-dir DIR]

Exit code 0 = valid, 1 = schema errors, 2 = could not validate
(missing dependency, fetch failure, or pinned-hash mismatch).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

SCHEMA_BASE = "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/"
# filename -> SHA-256 of the official schema bytes, recorded 2026-12-26.
PINNED_SCHEMAS: dict[str, str] = {
    "bom-1.6.schema.json": "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d",
    "spdx.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}
MAIN_SCHEMA = "bom-1.6.schema.json"


class SchemaPinError(RuntimeError):
    """Fetched/cached schema bytes do not match the pinned SHA-256."""


def check_pin(name: str, data: bytes) -> None:
    digest = hashlib.sha256(data).hexdigest()
    expected = PINNED_SCHEMAS[name]
    if digest != expected:
        raise SchemaPinError(
            f"{name}: SHA-256 {digest} != pinned {expected}. Upstream schema "
            "changed or the download is corrupt; re-verify and update the "
            "pin deliberately, do not validate against unrecorded bytes."
        )


def load_schemas(cache_dir: Path | None = None, *, fetch=None) -> dict[str, dict]:
    """Return {filename: schema dict}, from cache when present, else fetched.

    Every byte stream is checked against its pin before use, cached or not.
    ``fetch`` is injectable for tests: fetch(filename) -> bytes.
    """
    if fetch is None:
        def fetch(name: str) -> bytes:  # noqa: F811
            req = urllib.request.Request(
                SCHEMA_BASE + name, headers={"User-Agent": "pqc-lab-cbom-validate/0.1"}
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.read()

    schemas: dict[str, dict] = {}
    for name in PINNED_SCHEMAS:
        cached = cache_dir / name if cache_dir else None
        if cached is not None and cached.exists():
            data = cached.read_bytes()
        else:
            data = fetch(name)
            check_pin(name, data)  # never cache unpinned bytes
            if cached is not None:
                cached.parent.mkdir(parents=True, exist_ok=True)
                cached.write_bytes(data)
        check_pin(name, data)
        schemas[name] = json.loads(data)
    return schemas


def validate_cbom(cbom: dict, schemas: dict[str, dict]) -> list[str]:
    """Return sorted schema-error strings; empty list means valid."""
    try:
        import jsonschema
    except ImportError as exc:
        raise RuntimeError(
            "jsonschema is not installed; run: pip install jsonschema"
        ) from exc

    main = schemas[MAIN_SCHEMA]
    store: dict[str, dict] = {}
    for name, schema in schemas.items():
        store[name] = schema
        if schema.get("$id"):
            store[schema["$id"]] = schema
    resolver = jsonschema.RefResolver(
        base_uri=main.get("$id", MAIN_SCHEMA), referrer=main, store=store
    )
    validator = jsonschema.Draft7Validator(main, resolver=resolver)
    errors = sorted(
        validator.iter_errors(cbom),
        key=lambda e: [str(p) for p in e.absolute_path],
    )
    return [
        f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
        for e in errors
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cbom", help="Path to a CycloneDX 1.6 CBOM JSON file")
    parser.add_argument(
        "--cache-dir",
        default=None,
        help="Directory to cache the pinned official schemas in",
    )
    args = parser.parse_args(argv)

    try:
        cbom = json.loads(Path(args.cbom).read_text(encoding="utf-8"))
        schemas = load_schemas(Path(args.cache_dir) if args.cache_dir else None)
        errors = validate_cbom(cbom, schemas)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"cannot validate: {exc}", file=sys.stderr)
        return 2

    if errors:
        print(f"INVALID: {len(errors)} schema error(s) in {args.cbom}")
        for err in errors:
            print(f"  {err}")
        return 1
    print(
        f"VALID: {args.cbom} conforms to the official CycloneDX 1.6 "
        f"schema (pinned SHA-256 {PINNED_SCHEMAS[MAIN_SCHEMA][:12]}…)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
