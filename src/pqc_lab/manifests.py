"""Dependency-manifest scanning for known cryptography libraries.

Maps well-known crypto packages in requirements.txt, pyproject.toml,
Pipfile, package.json, Cargo.toml, go.mod, Maven pom.xml, and Gradle
build.gradle/build.gradle.kts to the quantum-vulnerable (or post-quantum)
algorithms they typically provide. Triage only: presence of a library
does not prove which algorithm a project actually uses, and absence
does not prove post-quantum readiness (stdlib crypto is invisible here).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

# normalized package name -> (algorithm label, severity, recommendation)
KNOWN: dict[str, tuple[str, str, str]] = {
    # Python
    "rsa": ("RSA", "high", "Replace RSA with ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."),
    "ecdsa": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "pynacl": ("Ed25519/X25519", "high", "Ed25519/X25519 fall to Shor; plan ML-DSA + hybrid X25519+ML-KEM-768."),
    "coincurve": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "secp256k1": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "eth-keys": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "cryptography": ("RSA/ECDSA/Ed25519 (library)", "medium", "Audit which algorithms are used; library also supports hybrid/PQC in recent versions."),
    "pycryptodome": ("RSA/ECDSA (library)", "medium", "Audit which algorithms are used; plan ML-KEM/ML-DSA migration."),
    "paramiko": ("RSA/ECDSA/Ed25519 (SSH)", "medium", "Check SSH host/key-exchange algorithms; prefer hybrid PQC key exchange where supported."),
    # npm
    "node-forge": ("RSA", "high", "Replace RSA with ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."),
    "elliptic": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "tweetnacl": ("Ed25519/X25519", "high", "Ed25519/X25519 fall to Shor; plan ML-DSA + hybrid X25519+ML-KEM-768."),
    "ethers": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "bitcoinjs-lib": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "@noble/curves": ("ECDSA/Ed25519/X25519 (library)", "medium", "Audit which curves are used; consider @noble/post-quantum for ML-KEM/ML-DSA."),
    "libsodium-wrappers": ("Ed25519/X25519 (library)", "medium", "Audit which primitives are used; plan ML-DSA + hybrid key exchange."),
    # Cargo
    "p256": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "k256": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "ed25519-dalek": ("Ed25519", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "x25519-dalek": ("Diffie-Hellman/ECDH", "high", "Use hybrid X25519+ML-KEM-768 key exchange."),
    "secp256k1-rs": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "ring": ("RSA/ECDSA/Ed25519 (library)", "medium", "Audit which algorithms are used; plan ML-KEM/ML-DSA migration."),
    # Go modules (full module paths)
    "github.com/ethereum/go-ethereum": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "github.com/btcsuite/btcd": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "golang.org/x/crypto": ("Ed25519/X25519 (library)", "medium", "Audit which packages are imported; Go stdlib offers ML-KEM (crypto/mlkem) in recent versions."),
    "filippo.io/edwards25519": ("Ed25519/X25519", "high", "Ed25519/X25519 fall to Shor; plan ML-DSA + hybrid key exchange."),
    # Maven artifacts (artifactId)
    "bcprov-jdk18on": ("RSA/ECDSA/Ed25519 (library)", "medium", "Bouncy Castle: audit which algorithms are used; it also ships ML-KEM/ML-DSA in recent versions."),
    "bcprov-jdk15on": ("RSA/ECDSA/Ed25519 (library)", "medium", "Bouncy Castle (old): audit algorithms; upgrade for ML-KEM/ML-DSA support."),
    "bcpkix-jdk18on": ("RSA/ECDSA (library)", "medium", "Bouncy Castle PKIX: audit certificate/signature algorithms; plan ML-DSA migration."),
    "bitcoinj-core": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "curve25519-java": ("Ed25519/X25519", "high", "Ed25519/X25519 fall to Shor; plan ML-DSA + hybrid X25519+ML-KEM-768."),
    # Post-quantum libraries (positive signal, no score deduction)
    "liboqs-python": ("ML-KEM/ML-DSA (PQC)", "info", "PQC library present; verify standardized parameter sets (ML-KEM-768, ML-DSA-65)."),
    "pqcrypto": ("ML-KEM/ML-DSA (PQC)", "info", "PQC library present; verify standardized parameter sets (ML-KEM-768, ML-DSA-65)."),
    "@noble/post-quantum": ("ML-KEM/ML-DSA (PQC)", "info", "PQC library present; verify standardized parameter sets (ML-KEM-768, ML-DSA-65)."),
    "ml-kem": ("ML-KEM (PQC)", "info", "PQC library present; verify ML-KEM-768 parameter set."),
    "liboqs": ("ML-KEM/ML-DSA (PQC)", "info", "PQC library present; verify standardized parameter sets (ML-KEM-768, ML-DSA-65)."),
}

MANIFEST_NAMES = {"requirements.txt", "pyproject.toml", "pipfile", "package.json", "cargo.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts"}


def _norm(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _finding(name: str, rel: str, line: int) -> dict | None:
    hit = KNOWN.get(_norm(name)) or KNOWN.get(name.strip().lower())
    if not hit:
        return None
    algo, sev, rec = hit
    return {
        "algorithm": algo,
        "severity": sev,
        "file": rel,
        "line": line,
        "snippet": f"dependency: {name}",
        "recommendation": rec,
        "source": "manifest",
    }


def _parse_requirements(text: str, rel: str) -> list[dict]:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        name = re.split(r"[\[<>=!~;\s]", line, 1)[0]
        f = _finding(name, rel, i)
        if f:
            out.append(f)
    return out


def _parse_package_json(text: str, rel: str) -> list[dict]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    out = []
    lines = text.splitlines()
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name in deps:
            lineno = next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), 1)
            f = _finding(name, rel, lineno)
            if f:
                out.append(f)
    return out


def _parse_cargo_toml(text: str, rel: str) -> list[dict]:
    out = []
    in_deps = False
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("["):
            in_deps = bool(re.match(r"\[(dev-|build-)?dependencies\]", line)) or line.endswith(".dependencies]")
            continue
        if not in_deps or not line or line.startswith("#"):
            continue
        m = re.match(r"([A-Za-z0-9_-]+)\s*=", line)
        if m:
            # Cargo crate named `rsa`/`ring` etc.; `secp256k1` crate maps via alias below.
            name = "secp256k1-rs" if m.group(1) == "secp256k1" else m.group(1)
            f = _finding(name, rel, i)
            if f:
                out.append(f)
    return out


def _parse_go_mod(text: str, rel: str) -> list[dict]:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("//") or line.startswith("module ") or line.startswith("go "):
            continue
        line = line.removeprefix("require ").strip("()").strip()
        m = re.match(r"([^\s]+)\s+v[0-9]", line)
        if m:
            f = _finding(m.group(1), rel, i)
            if f:
                out.append(f)
    return out


def _line_of(lines: list[str], needle: str) -> int:
    return next((i for i, l in enumerate(lines, 1) if needle.lower() in l.lower()), 1)


def _parse_pyproject(text: str, rel: str) -> list[dict]:
    """PEP 621 [project] dependencies/optional-dependencies + Poetry deps."""
    names: list[str] = []
    try:
        import tomllib
        data = tomllib.loads(text)
    except Exception:
        data = None
    if isinstance(data, dict):
        project = data.get("project") or {}
        for dep in project.get("dependencies") or []:
            names.append(re.split(r"[\[<>=!~;\s]", str(dep), 1)[0])
        for group in (project.get("optional-dependencies") or {}).values():
            for dep in group or []:
                names.append(re.split(r"[\[<>=!~;\s]", str(dep), 1)[0])
        poetry = ((data.get("tool") or {}).get("poetry") or {})
        for section in [poetry.get("dependencies") or {}] + [
                (g or {}).get("dependencies") or {}
                for g in (poetry.get("group") or {}).values()]:
            names.extend(k for k in section if k.lower() != "python")
    else:  # Python <3.11 / malformed TOML: quoted requirement strings only
        names = [re.split(r"[\[<>=!~;\s]", m, 1)[0]
                 for m in re.findall(r'"([A-Za-z0-9_.-]+(?:\[[^]]*\])?\s*[<>=!~][^"]*)"', text)]
    lines = text.splitlines()
    out, seen = [], set()
    for name in names:
        if _norm(name) in seen:
            continue
        seen.add(_norm(name))
        f = _finding(name, rel, _line_of(lines, name))
        if f:
            out.append(f)
    return out


def _parse_pom_xml(text: str, rel: str) -> list[dict]:
    """Maven pom.xml: match on <artifactId> (groupId shown in snippet)."""
    lines = text.splitlines()
    out = []
    for m in re.finditer(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", text):
        artifact = m.group(1)
        # Skip the project's own artifactId (first one, outside <dependencies>)
        if "<dependencies>" not in text[:m.start()] and "<dependencyManagement>" not in text[:m.start()]:
            continue
        f = _finding(artifact, rel, _line_of(lines, artifact))
        if f:
            out.append(f)
    return out


def _parse_gradle(text: str, rel: str) -> list[dict]:
    """Gradle Groovy/Kotlin DSL: 'group:artifact[:version]' coordinates
    and map notation (group: 'g', name: 'a'). ArtifactId is matched, so
    a project merely named like a library never self-flags; commented
    lines are ignored."""
    out, seen = [], set()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("//") or line.startswith("*"):
            continue
        artifacts = [m.group(1) for m in re.finditer(
            r"""['"][\w.-]+:([\w.-]+)(?::[^'"]*)?['"]""", line)]
        if re.search(r"\bgroup\s*[:=]", line):  # map notation only, not rootProject.name
            artifacts += [m.group(1) for m in re.finditer(
                r"""\bname\s*[:=]\s*['"]([\w.-]+)['"]""", line)]
        for artifact in artifacts:
            if _norm(artifact) in seen:
                continue
            seen.add(_norm(artifact))
            f = _finding(artifact, rel, i)
            if f:
                out.append(f)
    return out


def _parse_pipfile(text: str, rel: str) -> list[dict]:
    """Pipfile: [packages] / [dev-packages] keys (TOML)."""
    names: list[str] = []
    try:
        import tomllib
        data = tomllib.loads(text)
    except Exception:
        data = None
    if isinstance(data, dict):
        for section in ("packages", "dev-packages"):
            deps = data.get(section)
            if isinstance(deps, dict):
                names.extend(k for k in deps if k.lower() != "python")
    else:  # malformed TOML fallback: keys inside the two sections only
        section = None
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("["):
                section = line.strip("[]").strip()
            elif section in ("packages", "dev-packages"):
                m = re.match(r'"?([A-Za-z0-9_.-]+)"?\s*=', line)
                if m and m.group(1).lower() != "python":
                    names.append(m.group(1))
    lines = text.splitlines()
    out, seen = [], set()
    for name in names:
        if _norm(name) in seen:
            continue
        seen.add(_norm(name))
        f = _finding(name, rel, _line_of(lines, name))
        if f:
            out.append(f)
    return out


_PARSERS = {
    "requirements.txt": _parse_requirements,
    "package.json": _parse_package_json,
    "cargo.toml": _parse_cargo_toml,
    "go.mod": _parse_go_mod,
    "pyproject.toml": _parse_pyproject,
    "pom.xml": _parse_pom_xml,
    "build.gradle": _parse_gradle,
    "build.gradle.kts": _parse_gradle,
    "pipfile": _parse_pipfile,
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


def scan_manifests(root: str | Path) -> list[dict]:
    root = Path(root)
    findings: list[dict] = []
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        parser = _PARSERS.get(path.name.lower())
        if not parser or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(parser(text, str(path.relative_to(root))))
    return findings
