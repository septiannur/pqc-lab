"""Dependency-manifest scanning for known cryptography libraries.

Maps well-known crypto packages in requirements.txt, pyproject.toml,
Pipfile, package.json, Cargo.toml, go.mod, Maven pom.xml, Gradle
build.gradle/build.gradle.kts, Gradle version catalogs
(*.versions.toml), composer.json, Gemfile, *.gemspec, NuGet *.csproj/*.fsproj/*.vbproj,
Directory.Packages.props, Directory.Build.props/Directory.Build.targets,
legacy packages.config, *.nuspec, Paket paket.dependencies/
paket.references (incl. per-project *.paket.references),
Dart/Flutter pubspec.yaml, SwiftPM Package.swift, CocoaPods Podfile/
*.podspec (+ *.podspec.json), Conda environment.yml/environment.yaml,
and lockfiles
(Pipfile.lock, package-lock.json,
Cargo.lock, go.sum, yarn.lock, pnpm-lock.yaml, poetry.lock, uv.lock,
composer.lock, Gemfile.lock, packages.lock.json, project.assets.json,
paket.lock, pubspec.lock, Package.resolved, Podfile.lock) to the
quantum-vulnerable (or post-quantum)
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
    # PHP (Composer vendor/package)
    "phpseclib/phpseclib": ("RSA/ECDSA/Ed25519 (library)", "medium", "Audit which algorithms are used; plan ML-KEM/ML-DSA migration."),
    "mdanter/ecc": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "simplito/elliptic-php": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "paragonie/sodium-compat": ("Ed25519/X25519 (library)", "medium", "Audit which primitives are used; plan ML-DSA + hybrid key exchange."),
    # Ruby gems
    "ed25519": ("Ed25519", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "rbnacl": ("Ed25519/X25519", "high", "Ed25519/X25519 fall to Shor; plan ML-DSA + hybrid X25519+ML-KEM-768."),
    "rbsecp256k1": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "eth": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "jwt": ("RSA/ECDSA (library)", "medium", "Audit JWT signing algorithms; plan ML-DSA migration for asymmetric tokens."),
    # NuGet (.NET package ids, case-insensitive)
    "bouncycastle.cryptography": ("RSA/ECDSA/Ed25519 (library)", "medium", "Bouncy Castle: audit which algorithms are used; it also ships ML-KEM/ML-DSA in recent versions."),
    "portable.bouncycastle": ("RSA/ECDSA/Ed25519 (library)", "medium", "Bouncy Castle (old portable): audit algorithms; upgrade for ML-KEM/ML-DSA support."),
    "nbitcoin": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "nbitcoin.secp256k1": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "nethereum.signer": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "nsec.cryptography": ("Ed25519/X25519 (library)", "medium", "Audit which primitives are used; plan ML-DSA + hybrid X25519+ML-KEM-768."),
    "sodium.core": ("Ed25519/X25519 (library)", "medium", "Audit which primitives are used; plan ML-DSA + hybrid X25519+ML-KEM-768."),
    "microsoft.identitymodel.tokens": ("RSA/ECDSA (library)", "medium", "Audit token signing algorithms; plan ML-DSA migration for asymmetric tokens."),
    # Post-quantum libraries (positive signal, no score deduction)
    "liboqs-python": ("ML-KEM/ML-DSA (PQC)", "info", "PQC library present; verify standardized parameter sets (ML-KEM-768, ML-DSA-65)."),
    "pqcrypto": ("ML-KEM/ML-DSA (PQC)", "info", "PQC library present; verify standardized parameter sets (ML-KEM-768, ML-DSA-65)."),
    "@noble/post-quantum": ("ML-KEM/ML-DSA (PQC)", "info", "PQC library present; verify standardized parameter sets (ML-KEM-768, ML-DSA-65)."),
    "ml-kem": ("ML-KEM (PQC)", "info", "PQC library present; verify ML-KEM-768 parameter set."),
    "liboqs": ("ML-KEM/ML-DSA (PQC)", "info", "PQC library present; verify standardized parameter sets (ML-KEM-768, ML-DSA-65)."),
}

# Dart/Flutter (pub.dev) package names, matched ONLY in pubspec
# files: several names (encrypt, sodium, basic_utils) are generic
# enough that matching them in other ecosystems would false-positive.
DART_KNOWN: dict[str, tuple[str, str, str]] = {
    "pointycastle": ("RSA/ECDSA (library)", "medium", "PointyCastle (Bouncy Castle port): audit which algorithms are used; plan ML-KEM/ML-DSA migration."),
    "encrypt": ("RSA (library)", "medium", "Audit RSA use (encrypt also wraps AES/Salsa20); replace RSA with ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."),
    "pinenacl": ("Ed25519/X25519", "high", "Ed25519/X25519 fall to Shor; plan ML-DSA + hybrid X25519+ML-KEM-768."),
    "fast-rsa": ("RSA", "high", "Replace RSA with ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."),
    "basic-utils": ("RSA/ECDSA (library)", "medium", "Audit which algorithms are used; plan ML-KEM/ML-DSA migration."),
    "sodium": ("Ed25519/X25519 (library)", "medium", "libsodium bindings: audit which primitives are used; plan ML-DSA + hybrid key exchange."),
    "cryptography-max": ("RSA/ECDSA/Ed25519 (library)", "medium", "Audit which algorithms are used; plan ML-KEM/ML-DSA migration."),
}

# SwiftPM package identities (repository basename, lowercased),
# matched ONLY in Package.swift/Package.resolved: identities are
# repo names, not globally unique package names.
SWIFT_KNOWN: dict[str, tuple[str, str, str]] = {
    "swift-crypto": ("ECDSA/Ed25519/X25519 (library)", "medium", "CryptoKit API (incl. RSA in CryptoExtras): audit which algorithms are used; plan ML-DSA + hybrid X25519+ML-KEM-768."),
    "cryptoswift": ("RSA (library)", "medium", "Audit RSA use; replace RSA with ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."),
    "swift-sodium": ("Ed25519/X25519 (library)", "medium", "libsodium bindings: audit which primitives are used; plan ML-DSA + hybrid key exchange."),
    "swift-secp256k1": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "secp256k1.swift": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "swiftyrsa": ("RSA", "high", "Replace RSA with ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."),
    "web3swift": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "web3.swift": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
}

# CocoaPods pod names (lowercased; subspecs match on the root pod),
# matched ONLY in Podfile/Podfile.lock/*.podspec: names like Sodium are generic
# and pod names are not globally unique package names. Verified
# against official repos/podspecs/CocoaPods pages 2026-12-26.
POD_KNOWN: dict[str, tuple[str, str, str]] = {
    "cryptoswift": ("RSA (library)", "medium", "Audit RSA use; replace RSA with ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."),
    "swiftyrsa": ("RSA", "high", "Replace RSA with ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."),
    "openssl-universal": ("RSA/ECDSA/Ed25519 (library)", "medium", "OpenSSL: audit which algorithms are used; recent OpenSSL supports ML-KEM/ML-DSA/hybrid groups."),
    "sodium": ("Ed25519/X25519 (library)", "medium", "libsodium bindings (Swift-Sodium): audit which primitives are used; plan ML-DSA + hybrid key exchange."),
    "web3swift": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "web3.swift": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "secp256k1.swift": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "secp256k1-swift": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "swift-secp256k1": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
    "joseswift": ("RSA/ECDSA (library)", "medium", "Audit JOSE/JWS signing algorithms; plan ML-DSA migration for asymmetric tokens."),
}

# Conda package names, matched ONLY in environment.yml/.yaml:
# native-library names (openssl, libsodium, botan) are generic
# across ecosystems and must not flag elsewhere.
CONDA_KNOWN: dict[str, tuple[str, str, str]] = {
    "openssl": ("RSA/ECDSA/Ed25519 (library)", "medium", "OpenSSL: audit which algorithms are used; recent OpenSSL supports ML-KEM/ML-DSA/hybrid groups."),
    "libopenssl": ("RSA/ECDSA/Ed25519 (library)", "medium", "OpenSSL: audit which algorithms are used; recent OpenSSL supports ML-KEM/ML-DSA/hybrid groups."),
    "pyopenssl": ("RSA/ECDSA (library)", "medium", "OpenSSL wrapper: audit certificate/signature algorithms; plan ML-DSA migration."),
    "libsodium": ("Ed25519/X25519 (library)", "medium", "Audit which primitives are used; plan ML-DSA + hybrid key exchange."),
    "m2crypto": ("RSA/ECDSA (library)", "medium", "OpenSSL wrapper: audit which algorithms are used; plan ML-KEM/ML-DSA migration."),
    "botan": ("RSA/ECDSA/Ed25519 (library)", "medium", "Botan: audit which algorithms are used; recent Botan supports ML-KEM/ML-DSA."),
    "mbedtls": ("RSA/ECDSA (library)", "medium", "Mbed TLS: audit which algorithms are used; plan ML-KEM/ML-DSA migration."),
    "gnutls": ("RSA/ECDSA/Ed25519 (library)", "medium", "GnuTLS: audit which algorithms are used; plan ML-KEM/ML-DSA migration."),
    "libsecp256k1": ("ECDSA/secp256k1", "high", "Plan ML-DSA/SLH-DSA signature migration."),
}


MANIFEST_NAMES = {"requirements.txt", "pyproject.toml", "pipfile", "package.json", "cargo.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "pipfile.lock", "package-lock.json", "cargo.lock", "go.sum", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "composer.lock", "gemfile.lock", "composer.json", "gemfile", "directory.packages.props", "packages.config", "packages.lock.json", "project.assets.json", "directory.build.props", "directory.build.targets", "paket.dependencies", "paket.lock", "paket.references", "pubspec.yaml", "pubspec.lock", "package.swift", "package.resolved", "podfile", "podfile.lock", "environment.yml", "environment.yaml", "uv.lock"}  # plus *.versions.toml, *.gemspec, *.podspec/*.podspec.json, *.csproj/*.fsproj/*.vbproj, *.nuspec, *.paket.references

# Suffix-matched manifest families (parser chosen by suffix in
# _parser_for below). Kept next to MANIFEST_NAMES so the scanner's
# pattern pass can leave every manifest-parser file to the manifest
# pass alone (issue #10 item 4: one dependency, one finding).
MANIFEST_SUFFIXES = (".versions.toml", ".gemspec", ".csproj", ".fsproj",
                     ".vbproj", ".nuspec", ".paket.references",
                     ".podspec.json", ".podspec")


def is_manifest_path(path: str | Path) -> bool:
    """True when a manifest parser owns this file name.

    Name-based only. The scanner uses this to keep manifest files out
    of the pattern pass, so e.g. ``rsa>=4.9`` in requirements.txt is
    one manifest finding, not a pattern finding plus a manifest one,
    and ``"integrity": "sha1-..."`` lines in package-lock.json do not
    each become a legacy-hash finding. Trade-off, stated plainly:
    crypto named in a manifest outside a dependency entry (a
    package.json script, a pyproject comment) is not pattern-scanned.
    """
    name = Path(path).name.lower()
    return (name in MANIFEST_NAMES or name.endswith(MANIFEST_SUFFIXES)
            or (name.startswith("requirements")
                and name.endswith(".txt")))


# Manifests that are executed code/DSL, not declarations: a
# Package.swift/Gemfile/Podfile/Gradle build script can call crypto
# APIs directly, so excluding them from the pattern pass would be a
# false-clean hole. They are pattern-scanned as well as
# manifest-parsed; the scanner's family-overlap dedupe keeps a
# dependency declaration on one line from counting twice.
EXECUTABLE_MANIFEST_NAMES = {"package.swift", "gemfile", "podfile",
                             "build.gradle", "build.gradle.kts"}
EXECUTABLE_MANIFEST_SUFFIXES = (".gemspec", ".podspec")


def manifest_pattern_scanned(path: str | Path) -> bool:
    """True when this manifest file also goes through the pattern pass."""
    name = Path(path).name.lower()
    return (name in EXECUTABLE_MANIFEST_NAMES
            or name.endswith(EXECUTABLE_MANIFEST_SUFFIXES))


def _norm(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _ecosystem_for(rel: str) -> str:
    """Dependency ecosystem of a manifest path, for score dedupe.

    The same dependency named by a manifest and its lockfile in one
    directory is one exposure; the same name in another ecosystem or
    directory is a separate one (issue #10 item 4).
    """
    name = Path(rel).name.lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        return "python"
    table = (
        (("requirements.txt", "pyproject.toml", "pipfile", "pipfile.lock",
          "poetry.lock", "uv.lock"), "python"),
        (("package.json", "package-lock.json", "yarn.lock",
          "pnpm-lock.yaml"), "npm"),
        (("cargo.toml", "cargo.lock"), "cargo"),
        (("go.mod", "go.sum"), "go"),
        (("pom.xml", "build.gradle", "build.gradle.kts"), "jvm"),
        (("composer.json", "composer.lock"), "php"),
        (("gemfile", "gemfile.lock"), "ruby"),
        (("directory.packages.props", "packages.config",
          "packages.lock.json", "project.assets.json",
          "directory.build.props", "directory.build.targets"), "nuget"),
        (("paket.dependencies", "paket.lock", "paket.references"),
         "paket"),
        (("pubspec.yaml", "pubspec.lock"), "dart"),
        (("package.swift", "package.resolved"), "swiftpm"),
        (("podfile", "podfile.lock"), "cocoapods"),
        (("environment.yml", "environment.yaml"), "conda"),
    )
    for names, ecosystem in table:
        if name in names:
            return ecosystem
    for suffix, ecosystem in ((".versions.toml", "jvm"),
                              (".gemspec", "ruby"),
                              ((".csproj", ".fsproj", ".vbproj",
                                ".nuspec"), "nuget"),
                              (".paket.references", "paket"),
                              ((".podspec.json", ".podspec"), "cocoapods")):
        suffixes = suffix if isinstance(suffix, tuple) else (suffix,)
        if name.endswith(suffixes):
            return ecosystem
    return "manifest"


def _finding(name: str, rel: str, line: int, kind: str = "direct",
             extra_known: dict | None = None) -> dict | None:
    hit = ((extra_known or {}).get(_norm(name))
           or KNOWN.get(_norm(name)) or KNOWN.get(name.strip().lower()))
    if not hit:
        return None
    algo, sev, rec = hit
    return {
        "algorithm": algo,
        "severity": sev,
        "file": rel,
        "line": line,
        "snippet": f"dependency: {name}" + ("" if kind == "direct" else f" ({kind})"),
        "dependency_kind": kind,
        "dependency": name,
        "ecosystem": _ecosystem_for(rel),
        "recommendation": rec,
        "source": "manifest",
        "context": "manifest",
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


def _emit(names_kinds, text, rel, extra_known=None):
    """Dedupe (name, kind) pairs, preferring direct over transitive."""
    lines = text.splitlines()
    best: dict[str, str] = {}
    order: list[str] = []
    for name, kind in names_kinds:
        key = _norm(name)
        if key not in best:
            best[key] = kind
            order.append(name)
        elif kind == "direct":
            best[key] = kind
    out = []
    for name in order:
        f = _finding(name, rel, _line_of(lines, name), best[_norm(name)],
                     extra_known)
        if f:
            out.append(f)
    return out


def _parse_version_catalog(text: str, rel: str) -> list[dict]:
    """Gradle version catalog: [libraries] only (versions/plugins/bundles
    entries must not self-flag). Values: {group, name}, {module = "g:a"},
    or a plain "g:a[:v]" coordinate string."""
    artifacts: list[str] = []
    try:
        import tomllib
        data = tomllib.loads(text)
    except Exception:
        data = None
    if isinstance(data, dict):
        for value in (data.get("libraries") or {}).values():
            if isinstance(value, dict):
                if value.get("name"):
                    artifacts.append(str(value["name"]))
                elif value.get("module"):
                    artifacts.append(str(value["module"]).split(":")[-1])
            elif isinstance(value, str) and ":" in value:
                artifacts.append(value.split(":")[1])
    else:  # malformed TOML fallback: [libraries] section only
        section = None
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("["):
                section = line.strip("[]").strip()
            elif section == "libraries" and not line.startswith("#"):
                artifacts += re.findall(r'\bname\s*=\s*"([\w.-]+)"', line)
                artifacts += [m.split(":")[-1] for m in
                              re.findall(r'\bmodule\s*=\s*"([\w.:-]+)"', line)]
                m = re.match(r'[\w.-]+\s*=\s*"[\w.-]+:([\w.-]+)(?::[^"]*)?"', line)
                if m:
                    artifacts.append(m.group(1))
    return _emit([(a, "catalog") for a in artifacts], text, rel)


def _parse_pipfile_lock(text: str, rel: str) -> list[dict]:
    """Pipfile.lock: resolved default/develop sets. Direct vs transitive
    is not recorded, so findings are labeled lockfile-resolved."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    names = []
    for section in ("default", "develop"):
        deps = data.get(section)
        if isinstance(deps, dict):
            names.extend(deps)
    return _emit([(n, "lockfile-resolved") for n in names], text, rel)


def _parse_package_lock(text: str, rel: str) -> list[dict]:
    """package-lock.json (lockfileVersion 2/3 `packages`, v1 nested
    `dependencies`). Names in the root package's dependency sections are
    direct; every other resolved package is transitive."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    pairs: list[tuple[str, str]] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        root = packages.get("") or {}
        direct = set()
        for section in ("dependencies", "devDependencies",
                        "peerDependencies", "optionalDependencies"):
            if isinstance(root.get(section), dict):
                direct.update(root[section])
        for path in packages:
            if "node_modules/" not in path:
                continue
            tail = path.rsplit("node_modules/", 1)[1]
            parts = tail.split("/")
            name = "/".join(parts[:2]) if tail.startswith("@") else parts[0]
            pairs.append((name, "direct" if name in direct else "transitive"))
    else:  # lockfileVersion 1: nested dependencies tree
        def walk(deps, kind):
            if not isinstance(deps, dict):
                return
            for name, meta in deps.items():
                pairs.append((name, kind))
                if isinstance(meta, dict):
                    walk(meta.get("dependencies"), "transitive")
        walk(data.get("dependencies"), "direct")
    return _emit(pairs, text, rel)


def _parse_cargo_lock(text: str, rel: str) -> list[dict]:
    """Cargo.lock: [[package]] entries. Packages without a `source` are
    local workspace roots (skipped, never self-flag); their dependency
    list marks direct deps, other resolved packages are transitive."""
    packages = None
    try:
        import tomllib
        packages = tomllib.loads(text).get("package")
    except Exception:
        packages = None
    if not isinstance(packages, list):
        packages = []
        for block in re.split(r"\[\[package\]\]", text)[1:]:
            name = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
            if name:
                packages.append({"name": name.group(1),
                                 "source": "registry" if re.search(
                                     r"(?m)^source\s*=", block) else None,
                                 "dependencies": re.findall(
                                     r'"([A-Za-z0-9_-]+)(?: [^"]*)?"',
                                     (re.search(r"(?ms)^dependencies\s*=\s*\[(.*?)\]",
                                                block) or [None, ""])[1])})
    direct = set()
    for pkg in packages:
        if not pkg.get("source"):
            for dep in pkg.get("dependencies") or []:
                direct.add(str(dep).split(" ")[0])
    pairs = []
    for pkg in packages:
        if not pkg.get("source") or not pkg.get("name"):
            continue
        name = "secp256k1-rs" if pkg["name"] == "secp256k1" else pkg["name"]
        pairs.append((name, "direct" if pkg["name"] in direct else "transitive"))
    return _emit(pairs, text, rel)


def _parse_go_sum(text: str, rel: str) -> list[dict]:
    """go.sum: '<module> <version>[/go.mod] h1:...' lines. The full
    module path is matched (a module merely ending in a library name
    never flags); direct vs transitive is not recorded, so findings
    are labeled lockfile-resolved. The /go.mod hash lines dedupe."""
    names = []
    for raw in text.splitlines():
        m = re.match(r"^(\S+)\s+v[^\s/]+(?:/go\.mod)?\s+h1:", raw.strip())
        if m:
            names.append(m.group(1))
    return _emit([(n, "lockfile-resolved") for n in names], text, rel)


def _yarn_entry_name(header: str) -> str | None:
    """First descriptor of a yarn.lock entry header -> package name.
    Handles v1 'elliptic@^6.5.0:' / '"@noble/post-quantum@^0.2.0":'
    and Berry '"elliptic@npm:^6.5.0":'. Workspace entries (the
    project's own packages) return None so they never self-flag."""
    first = header.strip().rstrip(":").split(",")[0].strip().strip('"\'')
    if "@workspace:" in first or first == "__metadata":
        return None
    m = re.match(r"(@[^/]+/[^@]+|[^@]+)@", first)
    return m.group(1) if m else None


def _parse_yarn_lock(text: str, rel: str) -> list[dict]:
    """yarn.lock v1 and Berry (v2+). Only column-0 entry headers are
    authoritative (names inside dependencies: blocks would double
    count). Berry workspace entries record direct dependencies, so
    other resolved packages are transitive; v1 records no root, so
    findings are labeled lockfile-resolved."""
    names: list[str] = []
    direct: set[str] = set()
    in_workspace = False
    in_ws_deps = False
    for raw in text.splitlines():
        if raw and not raw[0].isspace() and raw.rstrip().endswith(":"):
            in_workspace = "@workspace:" in raw
            in_ws_deps = False
            name = _yarn_entry_name(raw)
            if name:
                names.append(name)
            continue
        if in_workspace:
            if re.match(r"^\s{2}dependencies:\s*$", raw):
                in_ws_deps = True
                continue
            if in_ws_deps:
                m = re.match(r"^\s{4}(\"?@?[\w./-]+\"?)\s*:", raw)
                if m:
                    direct.add(_norm(m.group(1).strip('"')))
                elif raw.strip():
                    in_ws_deps = False
    if direct:
        pairs = [(n, "direct" if _norm(n) in direct else "transitive")
                 for n in names]
    else:
        pairs = [(n, "lockfile-resolved") for n in names]
    return _emit(pairs, text, rel)


def _pnpm_package_name(key: str) -> str | None:
    """pnpm packages: key -> name. v9 'elliptic@6.5.7' /
    "'@noble/post-quantum@0.2.0'", peer suffix '(...)' stripped;
    v5 '/elliptic/6.5.7' / '/@noble/post-quantum/0.2.0'."""
    key = key.strip().strip('"\'')
    if key.startswith("/"):
        parts = key[1:].split("/")
        if key.startswith("/@") and len(parts) >= 2:
            return "/".join(parts[:2])
        return parts[0] or None
    key = key.split("(", 1)[0]
    m = re.match(r"(@[^/]+/[^@]+|[^@]+)@", key)
    return m.group(1) if m else None


def _parse_pnpm_lock(text: str, rel: str) -> list[dict]:
    """pnpm-lock.yaml (v5-v9), indentation-scoped, no YAML library.
    Direct deps come from importers.*.dependencies/devDependencies
    (v6+) or top-level dependencies/devDependencies (v5); resolved
    packages: entries not in that set are transitive. Specifier
    values and snapshot dependency lists never self-flag."""
    direct: set[str] = set()
    resolved: list[str] = []
    section = None        # top-level key
    in_importer_deps = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        stripped = raw.strip()
        if indent == 0 and stripped.endswith(":"):
            section = stripped[:-1].strip('"\'')
            in_importer_deps = False
            continue
        if section == "importers":
            if indent == 4 and stripped.rstrip(":") in (
                    "dependencies", "devDependencies",
                    "optionalDependencies"):
                in_importer_deps = True
                continue
            if indent <= 4:
                in_importer_deps = False
            if in_importer_deps and indent == 6 and stripped.endswith(":"):
                direct.add(_norm(stripped[:-1].strip('"\'')))
        elif section in ("dependencies", "devDependencies",
                         "optionalDependencies"):
            # v5 top-level direct deps: '  elliptic: 6.5.7'
            if indent == 2:
                m = re.match(r"(\"?@?[\w./-]+\"?)\s*:", stripped)
                if m:
                    direct.add(_norm(m.group(1).strip('"')))
        elif section == "packages" and indent == 2 and stripped.endswith(":"):
            name = _pnpm_package_name(stripped[:-1])
            if name:
                resolved.append(name)
    pairs = [(n, "direct" if _norm(n) in direct else "transitive")
             for n in resolved]
    # Direct deps with no packages: entry (e.g. link:/workspace:) are
    # still declared exposure; include them as direct.
    resolved_norm = {_norm(n) for n in resolved}
    pairs += [(n, "direct") for n in sorted(direct)
              if n not in resolved_norm]
    return _emit(pairs, text, rel)


def _parse_poetry_lock(text: str, rel: str) -> list[dict]:
    """poetry.lock: [[package]] entries only (names inside
    [package.dependencies] tables and descriptions never self-flag).
    Direct vs transitive is not recorded, so findings are labeled
    lockfile-resolved."""
    names: list[str] = []
    try:
        import tomllib
        packages = tomllib.loads(text).get("package")
    except Exception:
        packages = None
    if isinstance(packages, list):
        names = [str(pkg["name"]) for pkg in packages
                 if isinstance(pkg, dict) and pkg.get("name")]
    else:  # malformed TOML fallback: name = in each [[package]] block
        for block in re.split(r"\[\[package\]\]", text)[1:]:
            m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
            if m:
                names.append(m.group(1))
    return _emit([(n, "lockfile-resolved") for n in names], text, rel)


def _parse_uv_lock(text: str, rel: str) -> list[dict]:
    """uv.lock: [[package]] entries only (names inside nested
    dependency lists, [package.metadata] requires-dist and the
    [manifest] members list never self-flag). The root/workspace
    packages themselves (source editable/virtual) are the project,
    not dependencies, and are skipped; their dependencies,
    optional-dependencies and dev-dependencies mark `direct`, other
    resolved packages are `transitive`. With no root package in the
    file, direct vs transitive is unrecorded, so findings are
    labeled lockfile-resolved. Forked duplicate entries for one
    package dedupe to a single finding."""
    try:
        import tomllib
        packages = tomllib.loads(text).get("package")
    except Exception:
        packages = None
    if not isinstance(packages, list):
        # malformed TOML fallback: name = in each [[package]] block,
        # root-ness unknowable, so lockfile-resolved like poetry.lock
        names = []
        for block in re.split(r"\[\[package\]\]", text)[1:]:
            m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
            if m:
                names.append(m.group(1))
        return _emit([(n, "lockfile-resolved") for n in names], text, rel)

    def dep_names(entries) -> list[str]:
        if not isinstance(entries, list):
            return []
        return [str(e["name"]) for e in entries
                if isinstance(e, dict) and e.get("name")]

    roots, resolved = [], []
    for pkg in packages:
        if not isinstance(pkg, dict) or not pkg.get("name"):
            continue
        source = pkg.get("source")
        if isinstance(source, dict) and ("editable" in source
                                         or "virtual" in source):
            roots.append(pkg)
        else:
            resolved.append(str(pkg["name"]))
    if not roots:
        return _emit([(n, "lockfile-resolved") for n in resolved],
                     text, rel)
    direct: set[str] = set()
    for root in roots:
        direct.update(_norm(n) for n in dep_names(root.get("dependencies")))
        for section in ("optional-dependencies", "dev-dependencies"):
            groups = root.get(section)
            if isinstance(groups, dict):
                for entries in groups.values():
                    direct.update(_norm(n) for n in dep_names(entries))
    return _emit([(n, "direct" if _norm(n) in direct else "transitive")
                  for n in resolved], text, rel)


def _parse_composer_lock(text: str, rel: str) -> list[dict]:
    """composer.lock: `name` of packages/packages-dev entries only
    (require keys and descriptions inside entries never self-flag).
    Direct vs transitive is not recorded, so findings are labeled
    lockfile-resolved."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    names = []
    for section in ("packages", "packages-dev"):
        entries = data.get(section)
        if isinstance(entries, list):
            names.extend(str(e["name"]) for e in entries
                         if isinstance(e, dict) and e.get("name"))
    return _emit([(n, "lockfile-resolved") for n in names], text, rel)


def _parse_gemfile_lock(text: str, rel: str) -> list[dict]:
    """Gemfile.lock: resolved gems are the 4-space `specs:` entries
    under GEM/GIT (6-space nested dependency lines never self-flag;
    PATH specs are the project's own/local gems and are skipped).
    DEPENDENCIES records direct gems, so other resolved gems are
    transitive; a name only in DEPENDENCIES is not resolved here."""
    resolved: list[str] = []
    direct: set[str] = set()
    section = None
    in_specs = False
    for raw in text.splitlines():
        if raw and not raw[0].isspace():
            section = raw.strip()
            in_specs = False
            continue
        if section in ("GEM", "GIT"):
            if raw.strip() == "specs:":
                in_specs = True
                continue
            if in_specs:
                m = re.match(r"^    ([A-Za-z0-9_.-]+) \(", raw)
                if m:
                    resolved.append(m.group(1))
        elif section == "DEPENDENCIES":
            m = re.match(r"^  ([A-Za-z0-9_.-]+)(?:\s|!|$)", raw)
            if m:
                direct.add(_norm(m.group(1)))
    pairs = [(n, "direct" if _norm(n) in direct else "transitive")
             for n in resolved]
    return _emit(pairs, text, rel)


def _parse_composer_json(text: str, rel: str) -> list[dict]:
    """composer.json: `require`/`require-dev` keys only, labeled
    direct. The project's own `name`, and `suggest`/`conflict`/
    `provide`/`replace` mentions (not installed dependencies), never
    self-flag."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    names = []
    for section in ("require", "require-dev"):
        deps = data.get(section)
        if isinstance(deps, dict):
            names.extend(deps)
    return _emit([(n, "direct") for n in names], text, rel)


def _parse_gemfile(text: str, rel: str) -> list[dict]:
    """Gemfile: `gem 'name'` declarations (incl. inside `group` blocks
    and parenthesized form), labeled direct. Commented-out gems never
    flag; a same-line `path:` option is a local/own gem and is
    skipped (mirroring Gemfile.lock PATH handling), while `git:`/
    `github:` gems are external and kept. The `gemspec` directive's
    dependencies live in the .gemspec file (parsed separately)."""
    out, seen = [], set()
    for i, raw in enumerate(text.splitlines(), 1):
        if raw.strip().startswith("#"):
            continue
        m = re.match(r"""\s*gem\s*\(?\s*['"]([A-Za-z0-9_.-]+)['"](.*)""", raw)
        if not m or _norm(m.group(1)) in seen:
            continue
        if re.search(r"(?:\bpath\s*:|:path\s*=>)", m.group(2)):
            continue
        seen.add(_norm(m.group(1)))
        f = _finding(m.group(1), rel, i)
        if f:
            out.append(f)
    return out


def _parse_gemspec(text: str, rel: str) -> list[dict]:
    """*.gemspec: `spec.add_dependency` / `add_runtime_dependency`
    declarations (any receiver name, parenthesized or not, quoted or
    symbol name), labeled direct; `add_development_dependency` is
    labeled development (installed exposure, not shipped runtime —
    mirroring dev-dependency handling in other manifests, but kept
    distinguishable). The gem's own `spec.name =`, summary/description
    mentions and commented-out declarations never self-flag: only a
    line-anchored dependency call matches. A name declared both ways
    is reported once, as direct."""
    best: dict[str, tuple[str, int, str]] = {}  # norm -> (name, line, kind)
    order: list[str] = []
    for i, raw in enumerate(text.splitlines(), 1):
        if raw.strip().startswith("#"):
            continue
        m = re.match(
            r"""\s*(?:[A-Za-z_]\w*\.)?add_(development_|runtime_)?dependency"""
            r"""\s*\(?\s*(?:['"]([A-Za-z0-9_.-]+)['"]|:([A-Za-z0-9_.-]+))""",
            raw)
        if not m:
            continue
        name = m.group(2) or m.group(3)
        kind = "development" if m.group(1) == "development_" else "direct"
        key = _norm(name)
        if key not in best:
            best[key] = (name, i, kind)
            order.append(key)
        elif kind == "direct" and best[key][2] != "direct":
            best[key] = (name, i, kind)
    out = []
    for key in order:
        name, line, kind = best[key]
        f = _finding(name, rel, line, kind)
        if f:
            out.append(f)
    return out


def _blank_xml_comments(text: str) -> str:
    """Blank XML comments but keep their newlines so line numbers
    stay true and a commented-out reference never flags."""
    return re.sub(r"<!--.*?-->",
                  lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)


def _xml_items(text: str, rel: str, tags_kinds) -> list[dict]:
    """Shared NuGet XML item scan: <Tag Include=/Update="id"> for each
    (tag, kind[, include_only]) in tags_kinds. Remove= items never
    match (explicitly removed); a name declared under two kinds is
    reported once, with direct winning over catalog/development.
    Attribute order and single/double quotes vary. MSBuild item lists
    are semicolon-separated, so Include="A;B" yields both ids;
    property/item expressions ($(..), @(..)) and wildcards are not
    literal ids and never flag."""
    text = _blank_xml_comments(text)
    best: dict[str, tuple[str, int, str]] = {}
    order: list[str] = []
    for entry in tags_kinds:
        tag, kind = entry[0], entry[1]
        include_only = len(entry) > 2 and entry[2]
        attr = "Include" if include_only else "(?:Include|Update)"
        for m in re.finditer(rf"<{tag}\b([^>]*)>", text):
            inc = re.search(rf"""\b{attr}\s*=\s*(['"])([^'"]+)\1""",
                            m.group(1))
            if not inc:
                continue
            line = text.count("\n", 0, m.start()) + 1
            for name in (n.strip() for n in inc.group(2).split(";")):
                if not name or any(c in name for c in "$@*%"):
                    continue
                key = _norm(name)
                if key not in best:
                    best[key] = (name, line, kind)
                    order.append(key)
                elif kind == "direct" and best[key][2] != "direct":
                    best[key] = (name, line, kind)
    out = []
    for key in order:
        name, line, kind = best[key]
        f = _finding(name, rel, line, kind)
        if f:
            out.append(f)
    return out


def _parse_dotnet_project(text: str, rel: str) -> list[dict]:
    """NuGet *.csproj/*.fsproj/*.vbproj: <PackageReference
    Include="..."/> (and Update=, which re-pins a centrally declared
    package) labeled direct. The project's own
    <AssemblyName>/<PackageId>, <ProjectReference> paths, plain
    assembly <Reference> items and <PackageReference Remove="..."/>
    never self-flag. A child <Version> element form still carries
    Include=. PrivateAssets="all" still installs the package, so it
    stays direct."""
    return _xml_items(text, rel, [("PackageReference", "direct")])


_parse_csproj = _parse_dotnet_project


def _parse_directory_packages_props(text: str, rel: str) -> list[dict]:
    """Central package management Directory.Packages.props:
    <PackageVersion Include="..."/> declares a central version,
    labeled catalog — a declared version is not proof any project
    references it (the referencing <PackageReference> in a project
    file is the direct finding). <GlobalPackageReference> applies to
    every project under the directory, so it is labeled direct and
    wins over a catalog entry for the same package. Commented-out
    and Remove= items never flag."""
    return _xml_items(text, rel, [("PackageVersion", "catalog"),
                                  ("GlobalPackageReference", "direct")])


def _parse_packages_config(text: str, rel: str) -> list[dict]:
    """Legacy NuGet packages.config: <package id="..." version="..."/>
    labeled direct, or development when developmentDependency="true"
    (installed exposure, not shipped runtime). Commented-out entries
    never flag; only the id attribute is matched, so a version or
    targetFramework string naming a library cannot self-flag."""
    text = _blank_xml_comments(text)
    out, seen = [], set()
    for m in re.finditer(r"<package\b([^>]*)>", text):
        attrs = m.group(1)
        idm = re.search(r"""\bid\s*=\s*(['"])([^'"]+)\1""", attrs,
                        flags=re.I)
        if not idm or _norm(idm.group(2)) in seen:
            continue
        seen.add(_norm(idm.group(2)))
        dev = re.search(
            r"""\bdevelopmentDependency\s*=\s*(['"])true\1""",
            attrs, flags=re.I)
        f = _finding(idm.group(2), rel,
                     text.count("\n", 0, m.start()) + 1,
                     "development" if dev else "direct")
        if f:
            out.append(f)
    return out


def _parse_directory_build(text: str, rel: str) -> list[dict]:
    """Shared MSBuild Directory.Build.props/Directory.Build.targets:
    MSBuild auto-imports the nearest such file into every project
    under its directory, so a <PackageReference Include="..."/> here
    applies to all of them — labeled shared-direct (a Condition=
    still counts: conditional exposure is exposure). Only Include=
    adds a package here: Update= merely modifies a reference the
    project itself declares (that declaration is the direct
    finding), and <PackageVersion>/<GlobalPackageReference> are
    inert outside Directory.Packages.props, so none of those flag.
    Commented-out and Remove= items never flag. Caveat: a nearer
    Directory.Build.* shadowing this one for some projects is not
    modeled."""
    return _xml_items(text, rel, [("PackageReference", "shared-direct", True)])


def _parse_packages_lock_json(text: str, rel: str) -> list[dict]:
    """NuGet packages.lock.json: dependencies.<tfm>.<id> entries with
    a type field — Direct is direct, Transitive (incl.
    CentralTransitive pinning) is transitive; a missing/unknown type
    is lockfile-resolved. Only resolved entry keys are matched, so a
    name appearing inside an entry's own dependencies map or a
    requested/resolved version string never self-flags. A package
    direct under any target framework is reported direct."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    names_kinds = []
    for section in (data.get("dependencies") or {}).values():
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            dep_type = str((spec or {}).get("type", "")).lower() \
                if isinstance(spec, dict) else ""
            if dep_type == "direct":
                kind = "direct"
            elif "transitive" in dep_type:
                kind = "transitive"
            else:
                kind = "lockfile-resolved"
            names_kinds.append((name, kind))
    return _emit(names_kinds, text, rel)


def _parse_project_assets_json(text: str, rel: str) -> list[dict]:
    """NuGet restore output project.assets.json (usually under obj/):
    project.frameworks.<tfm>.dependencies records the project's own
    references (target Package = direct; target Project is a project
    reference, never a package), while targets/libraries entries of
    type package are the resolved graph — anything resolved but not
    direct is transitive. Entries of type project (the project
    itself / project references, even when named like a library) and
    names appearing only inside a package's dependencies map or in
    restore metadata never flag."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    names_kinds = []
    project = data.get("project") or {}
    for framework in (project.get("frameworks") or {}).values():
        if not isinstance(framework, dict):
            continue
        for name, spec in (framework.get("dependencies") or {}).items():
            target = str((spec or {}).get("target", "")).lower() \
                if isinstance(spec, dict) else ""
            if target == "project":
                continue
            names_kinds.append((name, "direct"))
    for section_name in ("targets", "libraries"):
        section = data.get(section_name) or {}
        if not isinstance(section, dict):
            continue
        # targets is {tfm: {"Id/Version": {...}}}; libraries is flat.
        groups = section.values() if section_name == "targets" else [section]
        for group in groups:
            if not isinstance(group, dict):
                continue
            for key, spec in group.items():
                if not isinstance(spec, dict) or \
                        str(spec.get("type", "")).lower() != "package":
                    continue
                names_kinds.append((key.rsplit("/", 1)[0], "transitive"))
    return _emit(names_kinds, text, rel)


def _parse_nuspec(text: str, rel: str) -> list[dict]:
    """NuGet package manifest *.nuspec: <dependency id="..."/> under
    <dependencies>, plain or inside a target-framework <group>, is a
    direct dependency of the package being described. The package's
    own <id>/<title>/<description>, version strings, replacement
    tokens ($...$) and commented-out dependencies never flag."""
    text = _blank_xml_comments(text)
    out, seen = [], set()
    for m in re.finditer(r"<dependency\b([^>]*)>", text, flags=re.I):
        idm = re.search(r"""\bid\s*=\s*(['"])([^'"]+)\1""", m.group(1),
                        flags=re.I)
        if not idm or "$" in idm.group(2) or _norm(idm.group(2)) in seen:
            continue
        seen.add(_norm(idm.group(2)))
        f = _finding(idm.group(2), rel,
                     text.count("\n", 0, m.start()) + 1, "direct")
        if f:
            out.append(f)
    return out


def _parse_paket_dependencies(text: str, rel: str) -> list[dict]:
    """Paket paket.dependencies: `nuget <id> [constraint]` (and
    `clitool <id>`, a NuGet-packaged CLI tool) lines, at top level
    or indented inside a `group` block, are direct dependencies.
    `source`/`group`/`framework:` lines, file dependencies
    (`github`/`gist`/`git`/`http`) and `//`/`#` comments never
    flag — only the first token after the keyword is the id, so a
    trailing comment or version constraint naming a library cannot
    self-flag."""
    out, seen = [], set()
    for i, raw in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*(?:nuget|clitool)\s+([A-Za-z0-9_.\-+]+)",
                     raw, flags=re.I)
        if not m or _norm(m.group(1)) in seen:
            continue
        seen.add(_norm(m.group(1)))
        f = _finding(m.group(1), rel, i, "direct")
        if f:
            out.append(f)
    return out


def _parse_paket_lock(text: str, rel: str) -> list[dict]:
    """Paket paket.lock: resolved packages are the 4-space-indented
    `Id (version)` entries under a NUGET section (incl. after a
    `specs:` line or a GROUP header). Direct vs transitive is not
    recorded in the lockfile — that split lives in
    paket.dependencies/paket.references — so entries are labeled
    lockfile-resolved. Deeper-indented lines are a package's own
    dependency mentions (the resolved entry itself is the finding),
    and GITHUB/GIST/GIT/HTTP sections list file dependencies, not
    NuGet ids, so neither flags."""
    names_kinds = []
    in_nuget = False
    for raw in text.splitlines():
        if raw and not raw[0].isspace():
            in_nuget = raw.strip().upper() == "NUGET"
            continue
        if not in_nuget:
            continue
        m = re.match(r"    ([A-Za-z0-9_.\-+]+) \(", raw)
        if m:
            names_kinds.append((m.group(1), "lockfile-resolved"))
    return _emit(names_kinds, text, rel)


def _parse_paket_references(text: str, rel: str) -> list[dict]:
    """Paket paket.references (and per-project
    <Project>.paket.references, which overrides the directory file):
    each line's first token is a NuGet package id this project
    directly references (versions live in paket.lock), at top level
    or indented inside a `group <name>` block; trailing modifiers
    (`copy_local:`, `framework:`, `aliases:`, ...) are options, not
    packages. The `group` name itself, `File: <path>` single-file
    references (not NuGet ids, even when the file is named like a
    library) and `//`/`#` comments never flag."""
    out, seen = [], set()
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("//", "#")):
            continue
        if re.match(r"(?:group\s|file\s*:)", line, flags=re.I):
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9_.\-+]*)", line)
        if not m or _norm(m.group(1)) in seen:
            continue
        seen.add(_norm(m.group(1)))
        f = _finding(m.group(1), rel, i, "direct")
        if f:
            out.append(f)
    return out


def _parse_pubspec_yaml(text: str, rel: str) -> list[dict]:
    """Dart/Flutter pubspec.yaml: keys directly under `dependencies:`
    and `dependency_overrides:` are direct, under `dev_dependencies:`
    development (direct wins on duplicates). Indentation-scoped, no
    YAML library: nested source keys (`sdk:`/`path:`/`git:`/`hosted:`
    under a dependency), the package's own `name:`/`description:`,
    comments and other sections (`flutter:`, `environment:`) never
    flag. A `path:` dependency is still a declared dependency (its
    own pubspec is scanned separately if in the tree), so it counts."""
    sections = {"dependencies": "direct",
                "dependency_overrides": "direct",
                "dev_dependencies": "development"}
    best: dict[str, tuple[str, int, str]] = {}
    order: list[str] = []
    section = None
    section_indent = 0
    for i, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        stripped = raw.strip()
        if section is not None and indent <= section_indent:
            section = None
        if indent == 0:
            m = re.match(r"([A-Za-z_][\w-]*):", stripped)
            if m and m.group(1) in sections:
                section = sections[m.group(1)]
                section_indent = indent
            continue
        if section is None or indent != section_indent + 2:
            continue
        m = re.match(r"['\"]?([A-Za-z_][\w-]*)['\"]?\s*:", stripped)
        if not m:
            continue
        name, kind = m.group(1), section
        key = _norm(name)
        if key not in best:
            best[key] = (name, i, kind)
            order.append(key)
        elif kind == "direct" and best[key][2] != "direct":
            best[key] = (name, i, kind)
    out = []
    for key in order:
        name, line, kind = best[key]
        f = _finding(name, rel, line, kind, DART_KNOWN)
        if f:
            out.append(f)
    return out


def _parse_pubspec_lock(text: str, rel: str) -> list[dict]:
    """Dart/Flutter pubspec.lock: resolved packages are the 2-space
    keys under `packages:`, each with a `dependency:` field —
    "direct main" is direct, "direct dev" development, "transitive"
    transitive (a direct label wins if a package somehow repeats).
    Nested `description:` name/url mentions and the trailing `sdks:`
    section never flag; the root package is not listed in its own
    lockfile, so nothing self-flags."""
    entries: list[tuple[str, int, str]] = []  # name, line, dependency value
    in_packages = False
    current: list | None = None
    for i, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        stripped = raw.strip()
        if indent == 0:
            in_packages = stripped == "packages:"
            current = None
            continue
        if not in_packages:
            continue
        if indent == 2:
            m = re.match(r"['\"]?([A-Za-z_][\w-]*)['\"]?\s*:\s*$", stripped)
            current = [m.group(1), i, ""] if m else None
            if current:
                entries.append(current)  # type: ignore[arg-type]
        elif indent == 4 and current is not None:
            m = re.match(r"dependency:\s*['\"]?([\w ]+?)['\"]?\s*$", stripped)
            if m:
                current[2] = m.group(1).strip().lower()
    best: dict[str, tuple[str, int, str]] = {}
    order: list[str] = []
    rank = {"direct": 0, "development": 1, "transitive": 2,
            "lockfile-resolved": 3}
    for name, line, dep in entries:
        if dep == "direct main" or dep.startswith("direct over"):
            kind = "direct"
        elif dep == "direct dev":
            kind = "development"
        elif dep == "transitive":
            kind = "transitive"
        else:
            kind = "lockfile-resolved"
        key = _norm(name)
        if key not in best:
            best[key] = (name, line, kind)
            order.append(key)
        elif rank[kind] < rank[best[key][2]]:
            best[key] = (name, line, kind)
    out = []
    for key in order:
        name, line, kind = best[key]
        f = _finding(name, rel, line, kind, DART_KNOWN)
        if f:
            out.append(f)
    return out


def _swift_identity(location: str) -> str:
    """SwiftPM identity from a repository URL/path: last component,
    `.git` suffix stripped (https and git@ forms alike)."""
    loc = location.strip().rstrip("/")
    if loc.lower().endswith(".git"):
        loc = loc[:-4]
    return re.split(r"[/:]", loc)[-1]


def _blank_swift_comments(text: str) -> str:
    """Blank // and /* */ comments (nested block comments included)
    but keep newlines and string literals, so a commented-out
    .package(...) never flags, `//` inside a URL survives, and line
    numbers stay true."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        if text.startswith('"""', i):  # multiline string literal
            end = text.find('"""', i + 3)
            i = n if end < 0 else end + 3
        elif text[i] == '"':
            i += 1
            while i < n and text[i] != "\n":
                if text[i] == "\\":
                    i += 1
                elif text[i] == '"':
                    i += 1
                    break
                i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif text.startswith("/*", i):
            depth = 0
            while i < n:
                if text.startswith("/*", i):
                    depth += 1
                    out[i] = out[i + 1] = " "
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    out[i] = out[i + 1] = " "
                    i += 2
                    if depth == 0:
                        break
                else:
                    if text[i] != "\n":
                        out[i] = " "
                    i += 1
        else:
            i += 1
    return "".join(out)


def _parse_package_swift(text: str, rel: str) -> list[dict]:
    """SwiftPM Package.swift: `.package(url: ...)` declarations,
    labeled direct, matched on the identity SwiftPM derives from
    the URL (repository basename) — a `name:` label naming a
    library while the URL points elsewhere never flags, and
    neither do the package's own `Package(name:)`, target/product
    names, or commented-out declarations. `.package(path:)` is a
    local package (its own Package.swift is scanned separately if
    in the tree) and is skipped; registry `.package(id:
    "scope.name")` matches on the name part. A URL built from a
    variable/interpolation is not read."""
    text = _blank_swift_comments(text)
    # String-literal spans: a ".package(...)" inside a string is
    # text, not a declaration.
    spans = [(m.start(), m.end()) for m in
             re.finditer(r'"""(?:.|\n)*?"""|"(?:\\.|[^"\\\n])*"', text)]
    out, seen = [], set()
    for m in re.finditer(r"\.package\s*\(", text):
        if any(start <= m.start() < end for start, end in spans):
            continue
        # Balanced-paren argument list, string-aware.
        depth, i, in_str = 0, m.end() - 1, False
        while i < len(text):
            ch = text[i]
            if in_str:
                if ch == "\\":
                    i += 1
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        args = text[m.end():i]
        if re.search(r"\bpath\s*:", args):
            continue
        identity = None
        url = re.search(r'\burl\s*:\s*"([^"]+)"', args)
        if url and "\\(" not in url.group(1):
            identity = _swift_identity(url.group(1))
        else:
            reg = re.search(r'\bid\s*:\s*"([^"]+)"', args)
            if reg:
                identity = reg.group(1).rsplit(".", 1)[-1]
        if not identity or _norm(identity) in seen:
            continue
        seen.add(_norm(identity))
        f = _finding(identity, rel, text.count("\n", 0, m.start()) + 1,
                     "direct", SWIFT_KNOWN)
        if f:
            out.append(f)
    return out


def _parse_package_resolved(text: str, rel: str) -> list[dict]:
    """SwiftPM Package.resolved (v1 `object.pins`, v2/v3 `pins`):
    resolved pins matched on identity (falling back to the
    location/repositoryURL basename). Direct vs transitive is not
    recorded, so findings are labeled lockfile-resolved.
    `localSourceControl` pins are local path packages and are
    skipped; the root package is not pinned in its own lockfile."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    pins = data.get("pins")
    if not isinstance(pins, list):
        pins = (data.get("object") or {}).get("pins")
    if not isinstance(pins, list):
        return []
    names = []
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        if str(pin.get("kind", "")).lower() == "localsourcecontrol":
            continue
        identity = pin.get("identity") or pin.get("package")
        if not identity:
            location = pin.get("location") or pin.get("repositoryURL")
            identity = _swift_identity(str(location)) if location else None
        if identity:
            names.append(str(identity))
    return _emit([(n, "lockfile-resolved") for n in names], text, rel,
                 SWIFT_KNOWN)


def _parse_podfile(text: str, rel: str) -> list[dict]:
    """CocoaPods Podfile: line-anchored `pod 'Name'` declarations
    (any target/abstract_target block), labeled direct, matched on
    the root pod (subspecs `Name/Sub` count as Name). Commented-out
    declarations, target names and `pod` text inside other lines
    never flag; a `:path =>`/`path:` local pod is skipped (its own
    podspec/tree is scanned separately if present), including when
    the option wraps onto a continuation line; `:git =>` pods kept.
    A name built from a variable/interpolation is not read."""
    lines = text.splitlines()
    out, seen = [], set()
    i = 0
    while i < len(lines):
        line = lines[i]
        start = i
        # Join Ruby continuation lines (trailing comma) so options
        # wrapped onto the next line are seen with the declaration.
        while line.rstrip().endswith(",") and i + 1 < len(lines):
            i += 1
            line += "\n" + lines[i]
        i += 1
        m = re.match(r"""\s*pod\s+(['"])([^'"]+)\1""", line)
        if not m or "#{" in m.group(2):
            continue
        if re.search(r"(?::path\s*=>|\bpath\s*:)", line):
            continue
        root = m.group(2).split("/")[0].strip()
        if not root or _norm(root) in seen:
            continue
        seen.add(_norm(root))
        f = _finding(root, rel, start + 1, "direct", POD_KNOWN)
        if f:
            out.append(f)
    return out


def _parse_podfile_lock(text: str, rel: str) -> list[dict]:
    """CocoaPods Podfile.lock: 2-space entries under PODS: are the
    resolved set, 2-space entries under DEPENDENCIES: mark direct
    (a PODS entry not declared there is transitive). Subspecs match
    on the root pod, deduped. Nested 4-space dependency lines,
    SPEC CHECKSUMS / EXTERNAL SOURCES / CHECKOUT OPTIONS sections
    never self-flag. A DEPENDENCIES entry resolved from a local
    path (`(from \\`../Name\\`)`) is a local pod and is excluded
    entirely; `(from \\`https://...\\`)` git pods stay direct."""
    section = None
    resolved: dict[str, int] = {}
    direct: set[str] = set()
    local: set[str] = set()
    display: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        head = re.match(r"^([A-Z][A-Z ]*):\s*$", line)
        if head:
            section = head.group(1).strip()
            continue
        if section not in ("PODS", "DEPENDENCIES"):
            continue
        m = re.match(r"^  - ([^ (\s]+)", line)
        if not m:
            continue
        root = m.group(1).split("/")[0].strip()
        key = _norm(root)
        display.setdefault(key, root)
        if section == "PODS":
            resolved.setdefault(key, lineno)
        else:
            frm = re.search(r"\(from `([^`]+)`\)", line)
            if frm and frm.group(1).startswith((".", "/", "~")):
                local.add(key)
            else:
                direct.add(key)
    out = []
    for key, lineno in resolved.items():
        if key in local:
            continue
        kind = "direct" if key in direct else "transitive"
        f = _finding(display[key], rel, lineno, kind, POD_KNOWN)
        if f:
            out.append(f)
    # PODS is authoritative in a generated lockfile: a name only in
    # DEPENDENCIES (partial/hand-edited lock) is not invented here.
    return out


def _parse_podspec(text: str, rel: str) -> list[dict]:
    """CocoaPods *.podspec: line-anchored `<receiver>.dependency
    'Name'` declarations (root spec, platform-scoped
    `s.ios.dependency`, and subspec receivers `ss.dependency`),
    labeled direct, matched on the root pod (subspecs `Name/Sub`
    count as Name). The pod's own `s.name =`, summary/description
    mentions, commented-out declarations and `dependency` text
    inside other lines never flag: only a line-anchored dependency
    call matches. A name built from interpolation is not read."""
    out, seen = [], set()
    for lineno, raw in enumerate(text.splitlines(), 1):
        if raw.strip().startswith("#"):
            continue
        m = re.match(
            r"""\s*[A-Za-z_]\w*(?:\.(?:ios|osx|macos|tvos|watchos|visionos))?"""
            r"""\.dependency\s*\(?\s*(['"])([^'"]+)\1""", raw)
        if not m or "#{" in m.group(2):
            continue
        root = m.group(2).split("/")[0].strip()
        if not root or _norm(root) in seen:
            continue
        seen.add(_norm(root))
        f = _finding(root, rel, lineno, "direct", POD_KNOWN)
        if f:
            out.append(f)
    return out


def _parse_podspec_json(text: str, rel: str) -> list[dict]:
    """CocoaPods *.podspec.json (trunk form): keys of the top-level
    and subspec `dependencies` objects, labeled direct, matched on
    the root pod. The pod's own `name`, summary/description
    mentions and non-dependency objects never flag."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    names: list[str] = []

    def collect(node):
        if not isinstance(node, dict):
            return
        deps = node.get("dependencies")
        if isinstance(deps, dict):
            names.extend(str(k) for k in deps)
        subs = node.get("subspecs")
        if isinstance(subs, list):
            for sub in subs:
                collect(sub)

    collect(data)
    out, seen = [], set()
    for name in names:
        root = name.split("/")[0].strip()
        if not root or _norm(root) in seen:
            continue
        seen.add(_norm(root))
        f = _finding(root, rel, 1, "direct", POD_KNOWN)
        if f:
            out.append(f)
    return out


def _conda_name(spec: str) -> str | None:
    """Package name from a conda/pip spec: strip quotes, a
    `channel::` prefix and any version/build/extras suffix."""
    spec = spec.strip().strip("'\"")
    if not spec or spec.startswith(("-", ".", "/")) or "://" in spec:
        return None
    if "::" in spec:
        spec = spec.rsplit("::", 1)[1]
    m = re.match(r"([A-Za-z0-9][A-Za-z0-9_.-]*)", spec)
    return m.group(1) if m else None


def _parse_conda_env(text: str, rel: str) -> list[dict]:
    """Conda environment.yml/.yaml: list items under the top-level
    `dependencies:` key are direct, including the nested `- pip:`
    sub-list (pip specs). Flow style `dependencies: [a, b]` counts
    too. The environment's own `name:`, `channels:`, `variables:`,
    `prefix:` and comments never flag; a `channel::name` prefix is
    stripped. Indentation-scoped, no YAML library."""
    out = []
    seen: set[str] = set()

    def emit(spec: str, line: int) -> None:
        name = _conda_name(spec)
        if not name or _norm(name) in seen:
            return
        seen.add(_norm(name))
        f = _finding(name, rel, line, "direct", CONDA_KNOWN)
        if f:
            out.append(f)

    in_deps = False
    pip_indent: int | None = None
    for i, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        stripped = raw.strip()
        if indent == 0:
            in_deps = False
            pip_indent = None
            m = re.match(r"dependencies\s*:\s*(.*)$", stripped)
            if m:
                in_deps = True
                rest = m.group(1).split("#", 1)[0].strip()
                if rest.startswith("[") and rest.endswith("]"):
                    for spec in rest[1:-1].split(","):
                        emit(spec, i)
            continue
        if not in_deps:
            continue
        if pip_indent is not None and indent <= pip_indent:
            pip_indent = None
        m = re.match(r"-\s+(.+)$", stripped)
        if not m:
            continue
        item = m.group(1).split(" #", 1)[0].strip()
        if pip_indent is None and item.rstrip(":").strip("'\"") == "pip" \
                and item.endswith(":"):
            pip_indent = indent
            continue
        emit(item, i)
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
    "pipfile.lock": _parse_pipfile_lock,
    "package-lock.json": _parse_package_lock,
    "cargo.lock": _parse_cargo_lock,
    "go.sum": _parse_go_sum,
    "yarn.lock": _parse_yarn_lock,
    "pnpm-lock.yaml": _parse_pnpm_lock,
    "poetry.lock": _parse_poetry_lock,
    "composer.lock": _parse_composer_lock,
    "gemfile.lock": _parse_gemfile_lock,
    "composer.json": _parse_composer_json,
    "gemfile": _parse_gemfile,
    "directory.packages.props": _parse_directory_packages_props,
    "packages.config": _parse_packages_config,
    "packages.lock.json": _parse_packages_lock_json,
    "project.assets.json": _parse_project_assets_json,
    "directory.build.props": _parse_directory_build,
    "directory.build.targets": _parse_directory_build,
    "paket.dependencies": _parse_paket_dependencies,
    "paket.lock": _parse_paket_lock,
    "paket.references": _parse_paket_references,
    "pubspec.yaml": _parse_pubspec_yaml,
    "pubspec.lock": _parse_pubspec_lock,
    "package.swift": _parse_package_swift,
    "package.resolved": _parse_package_resolved,
    "podfile": _parse_podfile,
    "podfile.lock": _parse_podfile_lock,
    "environment.yml": _parse_conda_env,
    "environment.yaml": _parse_conda_env,
    "uv.lock": _parse_uv_lock,
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


def scan_manifests(root: str | Path) -> list[dict]:
    findings, _files_read = _scan_manifests(root)
    return findings


def _parser_for(filename: str):
    """Manifest parser for a file name, or None (see is_manifest_path)."""
    name = filename.lower()
    parser = _PARSERS.get(name)
    if parser is not None:
        return parser
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements
    # Keyed by MANIFEST_SUFFIXES, the same tuple is_manifest_path
    # uses, so the two cannot drift apart.
    by_suffix = {
        ".versions.toml": _parse_version_catalog,
        ".gemspec": _parse_gemspec,
        ".csproj": _parse_dotnet_project,
        ".fsproj": _parse_dotnet_project,
        ".vbproj": _parse_dotnet_project,
        ".nuspec": _parse_nuspec,
        ".paket.references": _parse_paket_references,
        ".podspec.json": _parse_podspec_json,
        ".podspec": _parse_podspec,
    }
    for suffix in MANIFEST_SUFFIXES:
        if name.endswith(suffix):
            return by_suffix[suffix]
    return None


def _scan_manifests(root: str | Path) -> tuple[list[dict], set[str]]:
    """Manifest findings plus the relative paths of files actually read.

    The scanner uses the file set so its ``files_scanned`` count (and
    the no-score-when-0 rule, issue #10 item 1) covers manifest-only
    trees such as a lone ``pom.xml``.
    """
    root = Path(root)
    findings: list[dict] = []
    files_read: set[str] = set()
    for path in sorted(root.rglob("*")):
        # Relative parts only: a parent folder of the scan root named
        # e.g. build/ must not skip the whole tree (issue #10 item 1).
        relative = path.relative_to(root)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        parser = _parser_for(path.name)
        if not parser or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_read.add(str(relative))
        findings.extend(parser(text, str(relative)))
    return findings, files_read
