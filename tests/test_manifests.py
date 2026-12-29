import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqc_lab.manifests import scan_manifests  # noqa: E402
from pqc_lab.scanner import scan  # noqa: E402

# Labeled fixture: 8 known vulnerable deps across 4 formats + 1 PQC dep.
FIXTURE = {
    "requirements.txt": "requests==2.32.0\nrsa>=4.9\nPyNaCl==1.5.0\nliboqs-python>=0.10\n",
    "package.json": json.dumps({"dependencies": {"express": "^4.0.0", "elliptic": "^6.5.0", "tweetnacl": "^1.0.3"}}),
    "Cargo.toml": '[package]\nname = "x"\n\n[dependencies]\nserde = "1"\ned25519-dalek = "2"\nk256 = { version = "0.13" }\n',
    "go.mod": "module example.com/x\n\ngo 1.22\n\nrequire (\n\tgithub.com/ethereum/go-ethereum v1.13.0\n\tfilippo.io/edwards25519 v1.1.0\n)\n",
}
EXPECTED_VULN = 8  # rsa, PyNaCl, elliptic, tweetnacl, ed25519-dalek, k256, go-ethereum, edwards25519


class TestManifests(unittest.TestCase):
    def test_recall_across_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in FIXTURE.items():
                Path(tmp, name).write_text(content, encoding="utf-8")
            findings = scan_manifests(tmp)
            vuln = [f for f in findings if f["severity"] in ("high", "medium")]
            info = [f for f in findings if f["severity"] == "info"]
            self.assertEqual(len(vuln), EXPECTED_VULN, findings)
            self.assertEqual(len(info), 1)  # liboqs-python
            self.assertEqual({f["file"] for f in findings},
                             {"requirements.txt", "package.json", "Cargo.toml", "go.mod"})

    def test_clean_manifests_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "requirements.txt").write_text("requests\nflask>=3\n", encoding="utf-8")
            Path(tmp, "package.json").write_text('{"dependencies": {"express": "^4"}}', encoding="utf-8")
            Path(tmp, "Cargo.toml").write_text('[dependencies]\nserde = "1"\n', encoding="utf-8")
            Path(tmp, "go.mod").write_text("module x\n\ngo 1.22\n", encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])

    def test_scanner_integrates_manifests_info_no_deduction(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "requirements.txt").write_text("liboqs-python>=0.10\n", encoding="utf-8")
            report = scan(tmp)
            self.assertEqual(report["summary"]["manifest_findings"], 1)
            self.assertEqual(report["summary"]["info"], 1)
            self.assertEqual(report["readiness_score"], 100)


if __name__ == "__main__":
    unittest.main()


class TestPyprojectAndPom(unittest.TestCase):
    """Iteration 9: pyproject.toml (PEP 621 + Poetry) and Maven pom.xml."""

    def test_recall_pyproject_and_pom(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "pyproject.toml").write_text(
                '[project]\nname = "x"\n'
                'dependencies = ["requests>=2", "cryptography>=42", "PyNaCl>=1.5"]\n'
                '[project.optional-dependencies]\npqc = ["liboqs-python>=0.10"]\n'
                '[tool.poetry.dependencies]\npython = "^3.11"\necdsa = "^0.19"\n',
                encoding="utf-8")
            Path(tmp, "pom.xml").write_text(
                "<project><artifactId>my-app</artifactId><dependencies>\n"
                "<dependency><groupId>org.bouncycastle</groupId>"
                "<artifactId>bcprov-jdk18on</artifactId></dependency>\n"
                "<dependency><groupId>org.bitcoinj</groupId>"
                "<artifactId>bitcoinj-core</artifactId></dependency>\n"
                "<dependency><groupId>com.google.guava</groupId>"
                "<artifactId>guava</artifactId></dependency>\n"
                "</dependencies></project>\n", encoding="utf-8")
            findings = scan_manifests(tmp)
            vuln = [f for f in findings if f["severity"] in ("high", "medium")]
            info = [f for f in findings if f["severity"] == "info"]
            self.assertEqual(len(vuln), 5, findings)  # cryptography, PyNaCl, ecdsa, bcprov, bitcoinj
            self.assertEqual(len(info), 1)  # liboqs-python
            self.assertEqual({f["file"] for f in findings}, {"pyproject.toml", "pom.xml"})

    def test_clean_pyproject_and_pom_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "pyproject.toml").write_text(
                '[project]\nname = "rsa-tools"\ndependencies = ["requests", "flask>=3"]\n',
                encoding="utf-8")
            # Project's own artifactId must not self-flag even if named like a lib.
            Path(tmp, "pom.xml").write_text(
                "<project><artifactId>bitcoinj-core</artifactId><dependencies>\n"
                "<dependency><groupId>com.google.guava</groupId>"
                "<artifactId>guava</artifactId></dependency>\n"
                "</dependencies></project>\n", encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestGradleAndPipfile(unittest.TestCase):
    """Iteration 10: Gradle (Groovy + Kotlin DSL) and Pipfile."""

    def test_recall_gradle_and_pipfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "build.gradle").write_text(
                "dependencies {\n"
                "    implementation 'org.bouncycastle:bcprov-jdk18on:1.78'\n"
                "    implementation group: 'org.bitcoinj', name: 'bitcoinj-core', version: '0.16'\n"
                "    implementation 'com.google.guava:guava:32.0'\n"
                "    // implementation 'org.bouncycastle:bcpkix-jdk18on:1.78'\n"
                "}\n", encoding="utf-8")
            Path(tmp, "build.gradle.kts").write_text(
                'dependencies {\n'
                '    implementation("org.bouncycastle:bcpkix-jdk18on:1.78")\n'
                '    testImplementation("org.curve25519:curve25519-java:0.1")\n'
                '}\n', encoding="utf-8")
            Path(tmp, "Pipfile").write_text(
                '[packages]\nrequests = "*"\ncryptography = "*"\npynacl = "*"\n'
                '[dev-packages]\nliboqs-python = "*"\n', encoding="utf-8")
            findings = scan_manifests(tmp)
            vuln = [f for f in findings if f["severity"] in ("high", "medium")]
            info = [f for f in findings if f["severity"] == "info"]
            self.assertEqual(len(vuln), 6, findings)  # bcprov, bitcoinj, bcpkix, curve25519, cryptography, pynacl
            self.assertEqual(len(info), 1)  # liboqs-python
            self.assertEqual({f["file"] for f in findings},
                             {"build.gradle", "build.gradle.kts", "Pipfile"})

    def test_clean_gradle_and_pipfile_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Project named like a library, clean deps, commented-out dep.
            Path(tmp, "build.gradle").write_text(
                "rootProject.name = 'bitcoinj-core'\ndependencies {\n"
                "    implementation 'com.google.guava:guava:32.0'\n"
                "    // implementation 'org.bouncycastle:bcprov-jdk18on:1.78'\n"
                "}\n", encoding="utf-8")
            Path(tmp, "Pipfile").write_text(
                '[packages]\nrequests = "*"\nflask = "*"\n', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestCatalogAndLockfiles(unittest.TestCase):
    """Iteration 11: Gradle version catalogs + Pipfile/package/Cargo lockfiles."""

    def test_recall_catalog_and_lockfiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            gradle = Path(tmp, "gradle")
            gradle.mkdir()
            Path(gradle, "libs.versions.toml").write_text(
                '[versions]\nbc = "1.78"\n[libraries]\n'
                'bcprov = { group = "org.bouncycastle", name = "bcprov-jdk18on", version.ref = "bc" }\n'
                'bitcoinj = { module = "org.bitcoinj:bitcoinj-core", version = "0.16" }\n'
                'guava = "com.google.guava:guava:32.0"\n'
                '[plugins]\nbitcoinj-core = { id = "org.bitcoinj", version = "1" }\n'
                '[bundles]\ncrypto = ["bcprov"]\n', encoding="utf-8")
            Path(tmp, "Pipfile.lock").write_text(json.dumps({
                "default": {"requests": {}, "cryptography": {}, "pynacl": {}},
                "develop": {"liboqs-python": {}}}), encoding="utf-8")
            Path(tmp, "package-lock.json").write_text(json.dumps({
                "lockfileVersion": 3, "packages": {
                    "": {"name": "x", "dependencies": {"express": "^4"}},
                    "node_modules/express": {"version": "4.0.0"},
                    "node_modules/elliptic": {"version": "6.5.0"},
                    "node_modules/express/node_modules/tweetnacl": {"version": "1.0.3"},
                    "node_modules/@noble/post-quantum": {"version": "0.2.0"}}}),
                encoding="utf-8")
            Path(tmp, "Cargo.lock").write_text(
                'version = 3\n[[package]]\nname = "my-app"\nversion = "0.1.0"\n'
                'dependencies = ["ed25519-dalek", "serde"]\n'
                '[[package]]\nname = "ed25519-dalek"\nversion = "2.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                '[[package]]\nname = "k256"\nversion = "0.13.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
                encoding="utf-8")
            findings = scan_manifests(tmp)
            vuln = [f for f in findings if f["severity"] in ("high", "medium")]
            info = [f for f in findings if f["severity"] == "info"]
            self.assertEqual(len(vuln), 8, findings)
            self.assertEqual(len(info), 2, findings)  # liboqs-python, @noble/post-quantum
            kinds = {f["snippet"].split(": ")[1].split(" ")[0]: f["dependency_kind"]
                     for f in findings}
            self.assertEqual(kinds["ed25519-dalek"], "direct")
            self.assertEqual(kinds["k256"], "transitive")
            self.assertEqual(kinds["elliptic"], "transitive")
            self.assertEqual(kinds["cryptography"], "lockfile-resolved")
            self.assertEqual(kinds["bcprov-jdk18on"], "catalog")

    def test_clean_catalog_and_lockfiles_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Plugin/bundle aliases named like libraries; workspace root
            # crate named like a library; clean resolved deps.
            Path(tmp, "libs.versions.toml").write_text(
                '[libraries]\nguava = "com.google.guava:guava:32.0"\n'
                '[plugins]\nbitcoinj-core = { id = "org.bitcoinj", version = "1" }\n',
                encoding="utf-8")
            Path(tmp, "Pipfile.lock").write_text(json.dumps(
                {"default": {"requests": {}, "flask": {}}}), encoding="utf-8")
            Path(tmp, "package-lock.json").write_text(json.dumps({
                "lockfileVersion": 3, "packages": {
                    "": {"name": "elliptic", "dependencies": {"express": "^4"}},
                    "node_modules/express": {"version": "4.0.0"}}}),
                encoding="utf-8")
            Path(tmp, "Cargo.lock").write_text(
                '[[package]]\nname = "rsa"\nversion = "0.1.0"\n'
                'dependencies = ["serde"]\n'
                '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
                encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestGoSumYarnPnpm(unittest.TestCase):
    """Iteration 12: go.sum, yarn.lock (v1 + Berry), pnpm-lock.yaml."""

    def test_recall_go_sum_yarn_berry_pnpm9(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "go.sum").write_text(
                "github.com/ethereum/go-ethereum v1.13.0 h1:abc=\n"
                "github.com/ethereum/go-ethereum v1.13.0/go.mod h1:def=\n"
                "golang.org/x/crypto v0.17.0 h1:abc=\n"
                "filippo.io/edwards25519 v1.1.0 h1:abc=\n"
                "example.com/clean v1.0.0 h1:abc=\n", encoding="utf-8")
            Path(tmp, "yarn.lock").write_text(
                '__metadata:\n  version: 8\n\n'
                '"x@workspace:.":\n  version: 0.0.0-use.local\n'
                '  resolution: "x@workspace:."\n  dependencies:\n'
                '    elliptic: "npm:^6.5.0"\n\n'
                '"elliptic@npm:^6.5.0":\n  version: 6.5.7\n'
                '  resolution: "elliptic@npm:6.5.7"\n\n'
                '"tweetnacl@npm:^1.0.3":\n  version: 1.0.3\n'
                '  resolution: "tweetnacl@npm:1.0.3"\n\n'
                '"@noble/post-quantum@npm:^0.2.0":\n  version: 0.2.0\n'
                '  resolution: "@noble/post-quantum@npm:0.2.0"\n',
                encoding="utf-8")
            Path(tmp, "pnpm-lock.yaml").write_text(
                "lockfileVersion: '9.0'\nimporters:\n  .:\n"
                "    dependencies:\n      ethers:\n"
                "        specifier: ^6.0.0\n        version: 6.0.0\n"
                "packages:\n  ethers@6.0.0:\n"
                "    resolution: {integrity: sha512-x}\n"
                "  elliptic@6.5.7:\n"
                "    resolution: {integrity: sha512-y}\n"
                "  ml-kem@0.1.0:\n"
                "    resolution: {integrity: sha512-z}\n",
                encoding="utf-8")
            findings = scan_manifests(tmp)
            vuln = [f for f in findings if f["severity"] in ("high", "medium")]
            info = [f for f in findings if f["severity"] == "info"]
            self.assertEqual(len(vuln), 7, findings)
            self.assertEqual(len(info), 2, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            self.assertEqual(kinds[("go.sum", "github.com/ethereum/go-ethereum")],
                             "lockfile-resolved")
            self.assertEqual(kinds[("yarn.lock", "elliptic")], "direct")
            self.assertEqual(kinds[("yarn.lock", "tweetnacl")], "transitive")
            self.assertEqual(kinds[("pnpm-lock.yaml", "ethers")], "direct")
            self.assertEqual(kinds[("pnpm-lock.yaml", "elliptic")], "transitive")

    def test_recall_yarn_v1_and_pnpm_v5(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "yarn.lock").write_text(
                '# yarn lockfile v1\n\n'
                'elliptic@^6.5.0, elliptic@^6.5.4:\n'
                '  version "6.5.7"\n  resolved "https://example.invalid/e.tgz"\n\n'
                '"@noble/post-quantum@^0.2.0":\n  version "0.2.0"\n',
                encoding="utf-8")
            Path(tmp, "pnpm-lock.yaml").write_text(
                "lockfileVersion: 5.4\nspecifiers:\n  ethers: ^6.0.0\n"
                "dependencies:\n  ethers: 6.0.0\npackages:\n"
                "  /ethers/6.0.0:\n    resolution: {integrity: sha512-x}\n"
                "  /elliptic/6.5.7:\n    resolution: {integrity: sha512-y}\n"
                "  /@noble/post-quantum/0.2.0:\n"
                "    resolution: {integrity: sha512-z}\n",
                encoding="utf-8")
            findings = scan_manifests(tmp)
            vuln = [f for f in findings if f["severity"] in ("high", "medium")]
            info = [f for f in findings if f["severity"] == "info"]
            self.assertEqual(len(vuln), 3, findings)  # yarn elliptic, pnpm ethers+elliptic
            self.assertEqual(len(info), 2, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            self.assertEqual(kinds[("yarn.lock", "elliptic")], "lockfile-resolved")
            self.assertEqual(kinds[("pnpm-lock.yaml", "ethers")], "direct")
            self.assertEqual(kinds[("pnpm-lock.yaml", "elliptic")], "transitive")

    def test_clean_go_sum_yarn_pnpm_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Module path merely ending in a library name; own workspace
            # package named like a library; clean resolved deps only.
            Path(tmp, "go.sum").write_text(
                "github.com/example/elliptic v1.0.0 h1:abc=\n"
                "example.com/clean v1.0.0/go.mod h1:def=\n", encoding="utf-8")
            Path(tmp, "yarn.lock").write_text(
                '__metadata:\n  version: 8\n\n'
                '"elliptic@workspace:.":\n  version: 0.0.0-use.local\n'
                '  resolution: "elliptic@workspace:."\n'
                '  dependencies:\n    express: "npm:^4.0.0"\n\n'
                '"express@npm:^4.0.0":\n  version: 4.0.0\n'
                '  resolution: "express@npm:4.0.0"\n', encoding="utf-8")
            Path(tmp, "pnpm-lock.yaml").write_text(
                "lockfileVersion: '9.0'\nimporters:\n  .:\n"
                "    dependencies:\n      express:\n"
                "        specifier: ^4.0.0\n        version: 4.0.0\n"
                "packages:\n  express@4.0.0:\n"
                "    resolution: {integrity: sha512-x}\n"
                "  elliptic-curve@1.0.0:\n"
                "    resolution: {integrity: sha512-y}\n",
                encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestPoetryComposerGemfileLocks(unittest.TestCase):
    """Iteration 13: poetry.lock, composer.lock, Gemfile.lock."""

    def test_recall_poetry_composer_gemfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "poetry.lock").write_text(
                '[[package]]\nname = "requests"\nversion = "2.32.0"\n'
                'description = "HTTP"\n[package.dependencies]\nurllib3 = ">=1.21"\n\n'
                '[[package]]\nname = "cryptography"\nversion = "42.0.0"\n'
                'description = "recipes"\n\n'
                '[[package]]\nname = "pynacl"\nversion = "1.5.0"\n'
                'description = "bindings"\n\n'
                '[[package]]\nname = "liboqs-python"\nversion = "0.10.0"\n'
                'description = "PQC"\n', encoding="utf-8")
            Path(tmp, "composer.lock").write_text(json.dumps({
                "packages": [
                    {"name": "guzzlehttp/guzzle"},
                    {"name": "phpseclib/phpseclib"},
                    {"name": "mdanter/ecc"}],
                "packages-dev": [{"name": "simplito/elliptic-php"}]}),
                encoding="utf-8")
            Path(tmp, "Gemfile.lock").write_text(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n"
                "    ed25519 (1.3.2)\n    jwt (2.8.0)\n"
                "    rake (13.0.0)\n    rbnacl (7.1.0)\n\n"
                "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  ed25519\n  jwt\n  rake\n",
                encoding="utf-8")
            findings = scan_manifests(tmp)
            vuln = [f for f in findings if f["severity"] in ("high", "medium")]
            info = [f for f in findings if f["severity"] == "info"]
            self.assertEqual(len(vuln), 8, findings)
            self.assertEqual(len(info), 1, findings)  # liboqs-python
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            self.assertEqual(kinds[("poetry.lock", "cryptography")],
                             "lockfile-resolved")
            self.assertEqual(kinds[("composer.lock", "phpseclib/phpseclib")],
                             "lockfile-resolved")
            self.assertEqual(kinds[("Gemfile.lock", "ed25519")], "direct")
            self.assertEqual(kinds[("Gemfile.lock", "rbnacl")], "transitive")

    def test_clean_poetry_composer_gemfile_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Description/dependency-table mentions are not resolved
            # packages; require keys/descriptions are not package names;
            # PATH specs are the project's own gem, nested 6-space
            # dependency lines and DEPENDENCIES-only names never flag.
            Path(tmp, "poetry.lock").write_text(
                '[[package]]\nname = "requests"\nversion = "2.32.0"\n'
                'description = "not rsa or cryptography"\n'
                '[package.dependencies]\nrsa = ">=4.9"\n', encoding="utf-8")
            Path(tmp, "composer.lock").write_text(json.dumps({
                "packages": [{"name": "acme/elliptic-tools",
                              "description": "wraps phpseclib/phpseclib",
                              "require": {"phpseclib/phpseclib": "^3.0"}}],
                "packages-dev": []}), encoding="utf-8")
            Path(tmp, "Gemfile.lock").write_text(
                "PATH\n  remote: .\n  specs:\n    ed25519 (0.1.0)\n\n"
                "GEM\n  remote: https://rubygems.org/\n  specs:\n"
                "    rake (13.0.0)\n      ecdsa (>= 0.19)\n\n"
                "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  ed25519!\n  rake\n",
                encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestComposerJsonGemfile(unittest.TestCase):
    """Iteration 14: composer.json + Gemfile direct manifests."""

    def test_recall_composer_json_gemfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "composer.json").write_text(json.dumps({
                "name": "acme/app",
                "require": {"php": ">=8.1",
                            "phpseclib/phpseclib": "^3.0",
                            "mdanter/ecc": "^1.0",
                            "guzzlehttp/guzzle": "^7.0"},
                "require-dev": {"simplito/elliptic-php": "^1.0",
                                "phpunit/phpunit": "^10.0"}}),
                encoding="utf-8")
            Path(tmp, "Gemfile").write_text(
                'source "https://rubygems.org"\n'
                'gem "rails", "~> 7.1"\n'
                'gem "ed25519", "~> 1.3"\n'
                'gem("jwt", "~> 2.7")\n'
                "group :production do\n  gem 'rbnacl'\nend\n"
                'gem "eth", git: "https://github.com/q9f/eth.rb.git"\n',
                encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 7, findings)
            self.assertTrue(all(f["dependency_kind"] == "direct"
                                for f in findings), findings)

    def test_clean_composer_json_gemfile_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Own package name, description/suggest/conflict mentions are
            # not installed deps; commented gems and path: local gems
            # never flag.
            Path(tmp, "composer.json").write_text(json.dumps({
                "name": "phpseclib/phpseclib",
                "description": "Uses mdanter/ecc internally",
                "require": {"php": ">=8.1",
                            "guzzlehttp/guzzle": "^7.0"},
                "suggest": {"simplito/elliptic-php": "for EC math"},
                "conflict": {"paragonie/sodium_compat": "<1.0"}}),
                encoding="utf-8")
            Path(tmp, "Gemfile").write_text(
                'source "https://rubygems.org"\n'
                '# gem "rbsecp256k1"\n'
                'gem "rails", "~> 7.1"\n'
                'gem "eth", path: "vendor/eth"\n'
                "# ed25519 mentioned in a comment\n",
                encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestGemspec(unittest.TestCase):
    """Iteration 15: *.gemspec (pairing the Gemfile `gemspec` directive)."""

    def test_recall_gemspec(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "myapp.gemspec").write_text(
                "Gem::Specification.new do |spec|\n"
                '  spec.name = "myapp"\n'
                '  spec.add_dependency "ed25519", "~> 1.3"\n'
                '  spec.add_runtime_dependency("jwt", "~> 2.7")\n'
                '  spec.add_development_dependency "rbsecp256k1"\n'
                '  spec.add_dependency "rake"\n'
                "end\n", encoding="utf-8")
            Path(tmp, "other.gemspec").write_text(
                "Gem::Specification.new do |s|\n"
                "  s.name = 'other'\n"
                "  s.add_dependency 'rbnacl'\n"
                "  s.add_development_dependency :eth\n"
                "  s.add_dependency 'eth'\n"  # also runtime: direct wins
                "end\n", encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 5, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            self.assertEqual(kinds[("myapp.gemspec", "ed25519")], "direct")
            self.assertEqual(kinds[("myapp.gemspec", "jwt")], "direct")
            self.assertEqual(kinds[("myapp.gemspec", "rbsecp256k1")],
                             "development")
            self.assertEqual(kinds[("other.gemspec", "rbnacl")], "direct")
            self.assertEqual(kinds[("other.gemspec", "eth")], "direct")

    def test_clean_gemspec_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Own gem name, summary/description mentions and a
            # commented-out declaration never flag.
            Path(tmp, "ed25519.gemspec").write_text(
                "Gem::Specification.new do |spec|\n"
                '  spec.name = "ed25519"\n'
                '  spec.summary = "jwt and rbnacl helpers"\n'
                '  spec.description = "add_dependency eth example"\n'
                '  # spec.add_dependency "rbsecp256k1"\n'
                '  spec.add_dependency "rake", "~> 13.0"\n'
                '  spec.add_development_dependency "rspec"\n'
                "end\n", encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestCsproj(unittest.TestCase):
    """Iteration 16: NuGet *.csproj PackageReference scanning."""

    def test_recall_csproj(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.csproj").write_text(
                '<Project Sdk="Microsoft.NET.Sdk">\n'
                '  <ItemGroup>\n'
                '    <PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />\n'
                '    <PackageReference Version="7.0.0" Include="NBitcoin" />\n'
                "    <PackageReference Update='NSec.Cryptography' Version='24.4.0' />\n"
                '    <PackageReference Include="Sodium.Core" PrivateAssets="all">\n'
                '      <Version>1.3.0</Version>\n'
                '    </PackageReference>\n'
                '    <PackageReference Include="Microsoft.IdentityModel.Tokens" Version="8.0.0" />\n'
                '    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 5, findings)
            self.assertTrue(all(f["dependency_kind"] == "direct"
                                for f in findings))
            self.assertEqual({f["severity"] for f in findings},
                             {"high", "medium"})

    def test_clean_csproj_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Own assembly/package id, commented-out reference,
            # ProjectReference path, plain Reference and an explicit
            # Remove never flag.
            Path(tmp, "NBitcoin.csproj").write_text(
                '<Project Sdk="Microsoft.NET.Sdk">\n'
                '  <PropertyGroup>\n'
                '    <AssemblyName>NBitcoin</AssemblyName>\n'
                '    <PackageId>BouncyCastle.Cryptography</PackageId>\n'
                '    <Description>NSec.Cryptography helpers</Description>\n'
                '  </PropertyGroup>\n'
                '  <!-- <PackageReference Include="Sodium.Core" Version="1.0" /> -->\n'
                '  <ItemGroup>\n'
                '    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />\n'
                '    <PackageReference Remove="Microsoft.IdentityModel.Tokens" />\n'
                '    <ProjectReference Include="../NBitcoin/NBitcoin.csproj" />\n'
                '    <Reference Include="BouncyCastle.Cryptography" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestDotnetRemaining(unittest.TestCase):
    """Iteration 17: Directory.Packages.props, packages.config,
    *.fsproj/*.vbproj (backlog #19)."""

    def test_recall_dotnet_remaining(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "Directory.Packages.props").write_text(
                '<Project>\n'
                '  <PropertyGroup>\n'
                '    <ManagePackageVersionsCentrally>true'
                '</ManagePackageVersionsCentrally>\n'
                '  </PropertyGroup>\n'
                '  <ItemGroup>\n'
                '    <PackageVersion Include="BouncyCastle.Cryptography" Version="2.4.0" />\n'
                "    <PackageVersion Update='NBitcoin' Version='7.0.0' />\n"
                '    <PackageVersion Include="Newtonsoft.Json" Version="13.0.3" />\n'
                '    <GlobalPackageReference Include="Microsoft.IdentityModel.Tokens" Version="8.0.0" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            Path(tmp, "packages.config").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n<packages>\n'
                '  <package id="Portable.BouncyCastle" version="1.9.0" targetFramework="net48" />\n'
                '  <package id="NBitcoin.Secp256k1" version="3.0.0" targetFramework="net48" developmentDependency="true" />\n'
                '  <package id="Newtonsoft.Json" version="13.0.3" targetFramework="net48" />\n'
                '</packages>\n', encoding="utf-8")
            Path(tmp, "app.fsproj").write_text(
                '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
                '    <PackageReference Include="NSec.Cryptography" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            Path(tmp, "app.vbproj").write_text(
                '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
                '    <PackageReference Include="Sodium.Core" Version="1.3.0" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 7, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            # Central version = catalog, not proof of reference;
            # GlobalPackageReference applies everywhere = direct.
            self.assertEqual(
                kinds[("Directory.Packages.props",
                       "BouncyCastle.Cryptography")], "catalog")
            self.assertEqual(
                kinds[("Directory.Packages.props", "NBitcoin")], "catalog")
            self.assertEqual(
                kinds[("Directory.Packages.props",
                       "Microsoft.IdentityModel.Tokens")], "direct")
            self.assertEqual(
                kinds[("packages.config", "Portable.BouncyCastle")],
                "direct")
            self.assertEqual(
                kinds[("packages.config", "NBitcoin.Secp256k1")],
                "development")
            self.assertEqual(
                kinds[("app.fsproj", "NSec.Cryptography")], "direct")
            self.assertEqual(
                kinds[("app.vbproj", "Sodium.Core")], "direct")

    def test_clean_dotnet_remaining_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Commented-out / Remove items, own names in descriptions,
            # ProjectReference paths and a version string naming a
            # library never flag.
            Path(tmp, "Directory.Packages.props").write_text(
                '<Project>\n  <ItemGroup>\n'
                '    <!-- <PackageVersion Include="NBitcoin" Version="7" /> -->\n'
                '    <PackageVersion Include="Newtonsoft.Json" Version="13.0.3" />\n'
                '    <PackageVersion Remove="Sodium.Core" />\n'
                '    <GlobalPackageReference Remove="NSec.Cryptography" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            Path(tmp, "packages.config").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n<packages>\n'
                '  <!-- <package id="NBitcoin" version="7" /> -->\n'
                '  <package id="Newtonsoft.Json" version="BouncyCastle.Cryptography" targetFramework="net48" />\n'
                '</packages>\n', encoding="utf-8")
            Path(tmp, "NBitcoin.fsproj").write_text(
                '<Project Sdk="Microsoft.NET.Sdk">\n'
                '  <PropertyGroup><AssemblyName>NBitcoin</AssemblyName>'
                '<Description>Sodium.Core helpers</Description>'
                '</PropertyGroup>\n  <ItemGroup>\n'
                '    <PackageReference Include="Newtonsoft.Json" />\n'
                '    <PackageReference Remove="NSec.Cryptography" />\n'
                '    <ProjectReference Include="../NBitcoin/NBitcoin.fsproj" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            Path(tmp, "app.vbproj").write_text(
                '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
                '    <!-- <PackageReference Include="Sodium.Core" /> -->\n'
                '    <PackageReference Include="Newtonsoft.Json" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestDotnetLockAndShared(unittest.TestCase):
    """Iteration 18: packages.lock.json, project.assets.json,
    Directory.Build.props/targets (backlog #20)."""

    def test_recall_dotnet_lock_and_shared(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "packages.lock.json").write_text(json.dumps({
                "version": 1, "dependencies": {
                    "net8.0": {
                        "BouncyCastle.Cryptography": {
                            "type": "Direct", "resolved": "2.4.0"},
                        "NBitcoin": {"type": "Transitive",
                                     "resolved": "7.0.0"},
                        "Sodium.Core": {"type": "Transitive",
                                        "resolved": "1.3.0"},
                        "Newtonsoft.Json": {"type": "Direct",
                                            "resolved": "13.0.3"}},
                    "netstandard2.0": {
                        "Sodium.Core": {"type": "Direct",
                                        "resolved": "1.3.0"}}}}),
                encoding="utf-8")
            Path(tmp, "project.assets.json").write_text(json.dumps({
                "version": 3,
                "targets": {"net8.0": {
                    "Microsoft.IdentityModel.Tokens/8.0.0": {
                        "type": "package"},
                    "NSec.Cryptography/24.4.0": {"type": "package"}}},
                "libraries": {
                    "Microsoft.IdentityModel.Tokens/8.0.0": {
                        "type": "package"},
                    "Portable.BouncyCastle/1.9.0": {"type": "package"},
                    "NSec.Cryptography/24.4.0": {"type": "package"}},
                "project": {"frameworks": {"net8.0": {"dependencies": {
                    "NSec.Cryptography": {
                        "target": "Package",
                        "version": "[24.4.0, )"}}}}}}),
                encoding="utf-8")
            Path(tmp, "Directory.Build.props").write_text(
                '<Project>\n  <ItemGroup>\n'
                '    <PackageReference Include="Nethereum.Signer" Version="4.0.0" />\n'
                '    <PackageReference Include="Newtonsoft.Json;NBitcoin.Secp256k1" Version="1.0" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            Path(tmp, "Directory.Build.targets").write_text(
                '<Project>\n  <ItemGroup>\n'
                '    <PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" '
                'Condition="\'$(TargetFramework)\'==\'net8.0\'" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 9, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            self.assertEqual(kinds[("packages.lock.json",
                                    "BouncyCastle.Cryptography")], "direct")
            self.assertEqual(kinds[("packages.lock.json", "NBitcoin")],
                             "transitive")
            # Direct under any target framework wins over transitive.
            self.assertEqual(kinds[("packages.lock.json", "Sodium.Core")],
                             "direct")
            self.assertEqual(kinds[("project.assets.json",
                                    "NSec.Cryptography")], "direct")
            self.assertEqual(kinds[("project.assets.json",
                                    "Microsoft.IdentityModel.Tokens")],
                             "transitive")
            self.assertEqual(kinds[("project.assets.json",
                                    "Portable.BouncyCastle")], "transitive")
            # Auto-imported into every project below = shared-direct;
            # semicolon item lists yield each id.
            self.assertEqual(kinds[("Directory.Build.props",
                                    "Nethereum.Signer")], "shared-direct")
            self.assertEqual(kinds[("Directory.Build.props",
                                    "NBitcoin.Secp256k1")], "shared-direct")
            self.assertEqual(kinds[("Directory.Build.targets",
                                    "BouncyCastle.Cryptography")],
                             "shared-direct")

    def test_clean_dotnet_lock_and_shared_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Mentions inside dependency maps / version strings, the
            # project's own name, project-type entries, and inert
            # MSBuild items (Update/PackageVersion/GlobalPackageReference
            # outside Directory.Packages.props, property expressions,
            # commented-out and Remove items) never flag.
            Path(tmp, "packages.lock.json").write_text(json.dumps({
                "version": 1, "dependencies": {"net8.0": {
                    "Newtonsoft.Json": {
                        "type": "Direct", "resolved": "NBitcoin",
                        "dependencies": {"Sodium.Core": "1.3.0"}}}}}),
                encoding="utf-8")
            Path(tmp, "project.assets.json").write_text(json.dumps({
                "version": 3,
                "targets": {"net8.0": {
                    "NBitcoin/1.0.0": {"type": "project"},
                    "Newtonsoft.Json/13.0.3": {
                        "type": "package",
                        "dependencies": {"NSec.Cryptography": "24.4.0"}}}},
                "libraries": {
                    "NBitcoin/1.0.0": {"type": "project"},
                    "Newtonsoft.Json/13.0.3": {"type": "package"}},
                "project": {
                    "restore": {"projectName": "BouncyCastle.Cryptography"},
                    "frameworks": {"net8.0": {"dependencies": {
                        "Sodium.Core": {"target": "Project",
                                        "version": "[1.0.0, )"},
                        "Newtonsoft.Json": {"target": "Package",
                                            "version": "[13.0.3, )"}}}}}}),
                encoding="utf-8")
            Path(tmp, "Directory.Build.props").write_text(
                '<Project>\n'
                '  <PropertyGroup><Description>NBitcoin helpers'
                '</Description></PropertyGroup>\n'
                '  <!-- <PackageReference Include="Sodium.Core" /> -->\n'
                '  <ItemGroup>\n'
                '    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />\n'
                '    <PackageReference Update="NBitcoin" Version="7.0.0" />\n'
                '    <PackageReference Remove="NSec.Cryptography" />\n'
                '    <PackageReference Include="$(CryptoPackage)" />\n'
                '    <PackageVersion Include="Portable.BouncyCastle" Version="1.9.0" />\n'
                '    <GlobalPackageReference Include="Microsoft.IdentityModel.Tokens" Version="8.0.0" />\n'
                '    <ProjectReference Include="../Nethereum.Signer/Nethereum.Signer.csproj" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            Path(tmp, "Directory.Build.targets").write_text(
                '<Project>\n  <ItemGroup>\n'
                '    <PackageReference Update="BouncyCastle.Cryptography" Version="2.4.0" />\n'
                '    <PackageReference Remove="Sodium.Core" />\n'
                '  </ItemGroup>\n</Project>\n', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestNuspecPaket(unittest.TestCase):
    """Iteration 19: *.nuspec, paket.dependencies, paket.lock
    (backlog #21)."""

    def test_recall_nuspec_paket(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "MyLib.nuspec").write_text(
                '<?xml version="1.0"?>\n<package>\n  <metadata>\n'
                '    <id>MyLib</id>\n    <dependencies>\n'
                '      <dependency id="BouncyCastle.Cryptography" version="2.4.0" />\n'
                '      <group targetFramework="net8.0">\n'
                "        <dependency id='NBitcoin' version='7.0.0' />\n"
                '      </group>\n'
                '      <group targetFramework="netstandard2.0">\n'
                '        <dependency id="Newtonsoft.Json" version="13.0.3" />\n'
                '        <dependency id="Microsoft.IdentityModel.Tokens" version="8.0.0" />\n'
                '      </group>\n    </dependencies>\n'
                '  </metadata>\n</package>\n', encoding="utf-8")
            Path(tmp, "paket.dependencies").write_text(
                'source https://api.nuget.org/v3/index.json\n'
                'nuget Newtonsoft.Json ~> 13.0\n'
                'nuget Sodium.Core ~> 1.3 // crypto\n'
                'clitool Nethereum.Signer\n'
                'group Test\n'
                '    source https://api.nuget.org/v3/index.json\n'
                '    nuget NSec.Cryptography >= 24.0\n',
                encoding="utf-8")
            Path(tmp, "paket.lock").write_text(
                'NUGET\n'
                '  remote: https://api.nuget.org/v3/index.json\n'
                '    Newtonsoft.Json (13.0.3)\n'
                '    Portable.BouncyCastle (1.9.0)\n'
                '    NBitcoin.Secp256k1 (3.0.0)\n'
                '      Newtonsoft.Json (>= 13.0.1)\n'
                'GROUP: Build\n'
                'NUGET\n'
                '  remote: https://api.nuget.org/v3/index.json\n'
                '    Sodium.Core (1.3.0)\n', encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 9, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            # nuspec dependencies (plain + group-scoped) are direct.
            self.assertEqual(kinds[("MyLib.nuspec",
                                    "BouncyCastle.Cryptography")], "direct")
            self.assertEqual(kinds[("MyLib.nuspec", "NBitcoin")], "direct")
            self.assertEqual(
                kinds[("MyLib.nuspec", "Microsoft.IdentityModel.Tokens")],
                "direct")
            # paket.dependencies nuget/clitool lines are direct,
            # including indented group members.
            self.assertEqual(kinds[("paket.dependencies", "Sodium.Core")],
                             "direct")
            self.assertEqual(
                kinds[("paket.dependencies", "Nethereum.Signer")], "direct")
            self.assertEqual(
                kinds[("paket.dependencies", "NSec.Cryptography")], "direct")
            # paket.lock records no direct/transitive split.
            self.assertEqual(kinds[("paket.lock", "Portable.BouncyCastle")],
                             "lockfile-resolved")
            self.assertEqual(kinds[("paket.lock", "NBitcoin.Secp256k1")],
                             "lockfile-resolved")
            self.assertEqual(kinds[("paket.lock", "Sodium.Core")],
                             "lockfile-resolved")

    def test_clean_nuspec_paket_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Own package id/description, commented-out and token ids,
            # version strings, Paket comments/file deps/source/group
            # names, nested lock mentions and non-NUGET lock sections
            # never flag.
            Path(tmp, "NBitcoin.nuspec").write_text(
                '<package>\n  <metadata>\n    <id>NBitcoin</id>\n'
                '    <description>Sodium.Core helpers</description>\n'
                '    <dependencies>\n'
                '      <!-- <dependency id="NSec.Cryptography" version="24" /> -->\n'
                '      <dependency id="Newtonsoft.Json" version="BouncyCastle.Cryptography" />\n'
                '      <dependency id="$cryptoPackage$" version="1.0" />\n'
                '    </dependencies>\n  </metadata>\n</package>\n',
                encoding="utf-8")
            Path(tmp, "paket.dependencies").write_text(
                'source https://example.com/NBitcoin/feed\n'
                '// nuget Sodium.Core\n'
                '# nuget NSec.Cryptography\n'
                'nuget Newtonsoft.Json // not BouncyCastle.Cryptography\n'
                'github forki/FsUnit FsUnit.fs\n'
                'http https://example.com/Nethereum.Signer.fs\n'
                'group Portable.BouncyCastle\n'
                '    nuget FSharp.Core\n', encoding="utf-8")
            Path(tmp, "paket.lock").write_text(
                'NUGET\n'
                '  remote: https://example.com/NBitcoin/feed\n'
                '    Newtonsoft.Json (13.0.3)\n'
                '      Sodium.Core (>= 1.3.0)\n'
                'GITHUB\n'
                '  remote: forki/FsUnit\n'
                '    NSec.Cryptography (abc123)\n', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestPaketReferences(unittest.TestCase):
    """Iteration 20: paket.references + *.paket.references
    (backlog #22)."""

    def test_recall_paket_references(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "paket.references").write_text(
                'BouncyCastle.Cryptography\n'
                'Newtonsoft.Json\n'
                'NBitcoin copy_local: false\n'
                'bouncycastle.cryptography\n'
                'group Test\n'
                '    Sodium.Core\n'
                '    Microsoft.IdentityModel.Tokens aliases: tokens\n'
                'File: Utils.fs\n', encoding="utf-8")
            Path(tmp, "MyApp.paket.references").write_text(
                'NSec.Cryptography\n'
                'Portable.BouncyCastle framework: >= netstandard2.0\n',
                encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 6, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            for key in [("paket.references", "BouncyCastle.Cryptography"),
                        ("paket.references", "NBitcoin"),
                        ("paket.references", "Sodium.Core"),
                        ("paket.references",
                         "Microsoft.IdentityModel.Tokens"),
                        ("MyApp.paket.references", "NSec.Cryptography"),
                        ("MyApp.paket.references",
                         "Portable.BouncyCastle")]:
                self.assertEqual(kinds[key], "direct", key)

    def test_clean_paket_references_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Group names, File: single-file references named like
            # libraries, comments and modifier values never flag;
            # only each line's first token is a package id.
            Path(tmp, "paket.references").write_text(
                '// NBitcoin\n'
                '# Sodium.Core\n'
                'Newtonsoft.Json aliases: NSec.Cryptography\n'
                'FSharp.Core copy_local: false // not Nethereum.Signer\n'
                'group BouncyCastle.Cryptography\n'
                '    NUnit\n'
                'File: Portable.BouncyCastle.fs\n'
                'file: Microsoft.IdentityModel.Tokens.fsx\n',
                encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestPubspec(unittest.TestCase):
    """Iteration 21: Dart/Flutter pubspec.yaml + pubspec.lock
    (backlog #23)."""

    def test_recall_pubspec(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "pubspec.yaml").write_text(
                'name: myapp\n'
                'dependencies:\n'
                '  flutter:\n'
                '    sdk: flutter\n'
                '  pointycastle: ^3.9.1\n'
                '  encrypt: ^5.0.3\n'
                '  pinenacl:\n'
                '    git:\n'
                '      url: https://example.com/pinenacl.git\n'
                'dev_dependencies:\n'
                '  fast_rsa: ^3.8.0\n'
                '  pointycastle: ^3.9.1\n'
                'dependency_overrides:\n'
                '  sodium: ^4.0.0\n', encoding="utf-8")
            Path(tmp, "pubspec.lock").write_text(
                'packages:\n'
                '  basic_utils:\n'
                '    dependency: "direct main"\n'
                '    description:\n'
                '      name: basic_utils\n'
                '      url: "https://pub.dev"\n'
                '    source: hosted\n'
                '    version: "5.7.0"\n'
                '  cryptography:\n'
                '    dependency: transitive\n'
                '    description:\n'
                '      name: cryptography\n'
                '      url: "https://pub.dev"\n'
                '    source: hosted\n'
                '    version: "2.7.0"\n'
                '  pointycastle:\n'
                '    dependency: "direct dev"\n'
                '    description:\n'
                '      name: pointycastle\n'
                '      url: "https://pub.dev"\n'
                '    source: hosted\n'
                '    version: "3.9.1"\n'
                'sdks:\n'
                '  dart: ">=3.0.0 <4.0.0"\n', encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 8, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            # pubspec.yaml: dependencies/overrides direct (direct wins
            # over the dev duplicate), dev_dependencies development.
            self.assertEqual(kinds[("pubspec.yaml", "pointycastle")],
                             "direct")
            self.assertEqual(kinds[("pubspec.yaml", "encrypt")], "direct")
            self.assertEqual(kinds[("pubspec.yaml", "pinenacl")], "direct")
            self.assertEqual(kinds[("pubspec.yaml", "fast_rsa")],
                             "development")
            self.assertEqual(kinds[("pubspec.yaml", "sodium")], "direct")
            # pubspec.lock: dependency field decides the label.
            self.assertEqual(kinds[("pubspec.lock", "basic_utils")],
                             "direct")
            self.assertEqual(kinds[("pubspec.lock", "cryptography")],
                             "transitive")
            self.assertEqual(kinds[("pubspec.lock", "pointycastle")],
                             "development")

    def test_clean_pubspec_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Own package name/description, commented-out deps, nested
            # source keys and paths, other sections, nested lockfile
            # description names and the sdks section never flag.
            Path(tmp, "pubspec.yaml").write_text(
                'name: pointycastle\n'
                'description: encrypt helpers with sodium\n'
                'environment:\n'
                '  sdk: ^3.0.0\n'
                'dependencies:\n'
                '  flutter:\n'
                '    sdk: flutter\n'
                '  http: ^1.2.0\n'
                '  # pinenacl: ^0.6.0\n'
                '  mylib:\n'
                '    path: ../pointycastle\n'
                'dev_dependencies:\n'
                '  test: ^1.24.0\n'
                'flutter:\n'
                '  uses-material-design: true\n', encoding="utf-8")
            Path(tmp, "pubspec.lock").write_text(
                'packages:\n'
                '  http:\n'
                '    dependency: "direct main"\n'
                '    description:\n'
                '      name: pointycastle\n'
                '      url: "https://pub.dev"\n'
                '    source: hosted\n'
                '    version: "1.2.0"\n'
                'sdks:\n'
                '  dart: ">=3.0.0 <4.0.0"\n', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])

    def test_dart_names_scoped_to_pubspec(self):
        # Generic Dart names (encrypt, sodium) must not flag in other
        # ecosystems' manifests.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "package.json").write_text(
                '{"dependencies": {"encrypt": "^1.0.0", '
                '"sodium": "^1.0.0"}}', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestSwiftPM(unittest.TestCase):
    """Iteration 22: SwiftPM Package.swift + Package.resolved
    (backlog #24)."""

    def test_recall_swiftpm(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "Package.swift").write_text(
                '// swift-tools-version:5.9\n'
                'import PackageDescription\n'
                'let package = Package(name: "MyApp", dependencies: [\n'
                '  .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),\n'
                '  .package(url: "https://github.com/krzyzanowskim/CryptoSwift.git", .upToNextMajor(from: "1.8.0")),\n'
                '  .package(name: "swift-sodium", url: "git@github.com:jedisct1/swift-sodium.git", branch: "master"),\n'
                '  .package(url: "https://github.com/21-DOT-DEV/swift-secp256k1", from: "0.20.0"),\n'
                '  .package(url: "https://github.com/TakeScoop/SwiftyRSA.git", from: "1.7.0"),\n'
                '  .package(id: "web3swift-team.web3swift", from: "3.0.0"),\n'
                '])\n', encoding="utf-8")
            Path(tmp, "Package.resolved").write_text(json.dumps({
                "pins": [
                    {"identity": "swift-crypto",
                     "kind": "remoteSourceControl",
                     "location": "https://github.com/apple/swift-crypto.git",
                     "state": {"version": "3.0.0"}},
                    {"identity": "cryptoswift",
                     "kind": "remoteSourceControl",
                     "location": "https://github.com/krzyzanowskim/CryptoSwift.git",
                     "state": {"version": "1.8.0"}},
                    {"identity": "swift-sodium",
                     "kind": "remoteSourceControl",
                     "location": "https://github.com/jedisct1/swift-sodium.git",
                     "state": {"branch": "master"}},
                    {"identity": "swift-secp256k1",
                     "kind": "remoteSourceControl",
                     "location": "https://github.com/21-DOT-DEV/swift-secp256k1",
                     "state": {"version": "0.20.0"}},
                ], "version": 2}), encoding="utf-8")
            v1 = Path(tmp, "v1")
            v1.mkdir()
            (v1 / "Package.resolved").write_text(json.dumps({
                "object": {"pins": [
                    {"package": "CryptoSwift",
                     "repositoryURL": "https://github.com/krzyzanowskim/CryptoSwift.git",
                     "state": {"version": "1.8.0"}},
                ]}, "version": 1}), encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 11, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            for name in ("swift-crypto", "CryptoSwift", "swift-sodium",
                         "swift-secp256k1", "SwiftyRSA", "web3swift"):
                self.assertEqual(kinds[("Package.swift", name)], "direct")
            for name in ("swift-crypto", "cryptoswift", "swift-sodium",
                         "swift-secp256k1"):
                self.assertEqual(kinds[("Package.resolved", name)],
                                 "lockfile-resolved")
            self.assertEqual(kinds[("v1/Package.resolved", "CryptoSwift")],
                             "lockfile-resolved")

    def test_clean_swiftpm_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Own package name, commented-out declarations (line and
            # block), a local path package, a name: label whose URL
            # points elsewhere, target/product names and a
            # .package(...) inside a string literal never flag.
            Path(tmp, "Package.swift").write_text(
                '// swift-tools-version:5.9\n'
                'import PackageDescription\n'
                '// .package(url: "https://github.com/jedisct1/swift-sodium.git", from: "0.9.0")\n'
                '/* .package(url: "https://github.com/krzyzanowskim/CryptoSwift.git", from: "1.8.0") */\n'
                'let note = ".package(url: \\"https://github.com/apple/swift-crypto.git\\")"\n'
                'let package = Package(name: "swift-crypto", dependencies: [\n'
                '  .package(path: "../swift-secp256k1"),\n'
                '  .package(name: "SwiftyRSA", url: "https://example.com/not-rsa.git", from: "1.0.0"),\n'
                '  .package(url: "https://github.com/Alamofire/Alamofire.git", from: "5.0.0"),\n'
                '], targets: [\n'
                '  .target(name: "CryptoSwift", dependencies: [\n'
                '    .product(name: "Crypto", package: "swift-crypto"),\n'
                '  ]),\n'
                '])\n', encoding="utf-8")
            Path(tmp, "Package.resolved").write_text(json.dumps({
                "pins": [
                    {"identity": "swift-crypto",
                     "kind": "localSourceControl",
                     "location": "../swift-crypto",
                     "state": {}},
                    {"identity": "alamofire",
                     "kind": "remoteSourceControl",
                     "location": "https://github.com/Alamofire/Alamofire.git",
                     "state": {"version": "5.0.0"}},
                ], "version": 2}), encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])

    def test_swift_names_scoped_to_swiftpm(self):
        # SwiftPM identities are repo names; they must not flag in
        # other ecosystems' manifests.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "package.json").write_text(
                '{"dependencies": {"swift-crypto": "^1.0.0", '
                '"cryptoswift": "^1.0.0"}}', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestCocoaPods(unittest.TestCase):
    """Iteration 23: CocoaPods Podfile + Podfile.lock (backlog #25)."""

    def test_recall_cocoapods(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "Podfile").write_text(
                "platform :ios, '13.0'\n"
                "target 'MyApp' do\n"
                "  pod 'CryptoSwift', '~> 1.8'\n"
                "  pod 'SwiftyRSA/ObjC'\n"
                '  pod "OpenSSL-Universal"\n'
                "  pod 'Sodium'\n"
                "  pod 'web3swift', :git => "
                "'https://github.com/web3swift-team/web3swift.git'\n"
                "end\n", encoding="utf-8")
            Path(tmp, "Podfile.lock").write_text(
                "PODS:\n"
                "  - CryptoSwift (1.8.1)\n"
                "  - JOSESwift (3.0.0)\n"
                "  - secp256k1.swift (0.1.3)\n"
                "  - SwiftyRSA/Core (2.0.0)\n"
                "  - SwiftyRSA/ObjC (2.0.0):\n"
                "    - SwiftyRSA/Core (= 2.0.0)\n"
                "DEPENDENCIES:\n"
                "  - CryptoSwift (~> 1.8)\n"
                "  - SwiftyRSA/ObjC\n"
                "SPEC CHECKSUMS:\n"
                "  CryptoSwift: abc123\n"
                "COCOAPODS: 1.15.2\n", encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 9, findings)
            kinds = {(f["file"], f["snippet"].split(": ")[1].split(" ")[0]):
                     f["dependency_kind"] for f in findings}
            for name in ("CryptoSwift", "SwiftyRSA", "OpenSSL-Universal",
                         "Sodium", "web3swift"):
                self.assertEqual(kinds[("Podfile", name)], "direct")
            self.assertEqual(kinds[("Podfile.lock", "CryptoSwift")],
                             "direct")
            self.assertEqual(kinds[("Podfile.lock", "SwiftyRSA")], "direct")
            self.assertEqual(kinds[("Podfile.lock", "JOSESwift")],
                             "transitive")
            self.assertEqual(kinds[("Podfile.lock", "secp256k1.swift")],
                             "transitive")

    def test_clean_cocoapods_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Commented-out pod, own target named like a pod, a local
            # :path pod (incl. wrapped option), pod text inside a
            # puts line, and a clean pod never flag.
            Path(tmp, "Podfile").write_text(
                "platform :ios, '13.0'\n"
                "# pod 'CryptoSwift'\n"
                "target 'CryptoSwift' do\n"
                "  pod 'Alamofire', '~> 5.0'\n"
                "  pod 'SwiftyRSA', :path => '../SwiftyRSA'\n"
                "  pod 'Sodium',\n"
                "      path: '../Sodium'\n"
                "  puts \"pod 'JOSESwift'\"\n"
                "end\n", encoding="utf-8")
            # Checksum-only, nested-dependency-only, local-path
            # DEPENDENCIES and EXTERNAL SOURCES mentions never flag.
            Path(tmp, "Podfile.lock").write_text(
                "PODS:\n"
                "  - Alamofire (5.6.4)\n"
                "  - LocalThing (1.0.0):\n"
                "    - CryptoSwift (= 1.8.1)\n"
                "  - SwiftyRSA (2.0.0)\n"
                "DEPENDENCIES:\n"
                "  - Alamofire (~> 5.0)\n"
                "  - SwiftyRSA (from `../SwiftyRSA`)\n"
                "EXTERNAL SOURCES:\n"
                "  SwiftyRSA:\n"
                "    :path: \"../SwiftyRSA\"\n"
                "SPEC CHECKSUMS:\n"
                "  JOSESwift: def456\n"
                "COCOAPODS: 1.15.2\n", encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])

    def test_pod_names_scoped_to_cocoapods(self):
        # Generic pod names (Sodium, CryptoSwift) must not flag in
        # other ecosystems' manifests.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "package.json").write_text(
                '{"dependencies": {"sodium": "^1.0.0", '
                '"cryptoswift": "^1.0.0", '
                '"openssl-universal": "^1.0.0"}}', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestPodspec(unittest.TestCase):
    """Iteration 24: CocoaPods *.podspec + *.podspec.json (#26)."""

    def test_recall_podspec(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "MyLib.podspec").write_text(
                "Pod::Spec.new do |s|\n"
                "  s.name = 'MyLib'\n"
                "  s.dependency 'CryptoSwift', '~> 1.8'\n"
                '  s.dependency "SwiftyRSA/Core"\n'
                "  s.ios.dependency 'OpenSSL-Universal'\n"
                "  s.subspec 'Core' do |ss|\n"
                "    ss.dependency 'Sodium'\n"
                "    ss.osx.dependency('JOSESwift')\n"
                "  end\n"
                "  spec.dependency 'web3swift'\n"
                "end\n", encoding="utf-8")
            Path(tmp, "Other.podspec.json").write_text(
                '{"name": "Other", "dependencies": '
                '{"secp256k1.swift": ["~> 0.1"]}, "subspecs": '
                '[{"name": "Core", "dependencies": '
                '{"web3.swift": []}}]}', encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 8, findings)
            self.assertTrue(all(f["dependency_kind"] == "direct"
                                for f in findings))

    def test_clean_podspec_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Own name like a pod, summary/description mentions,
            # commented-out dep, dependency text in a puts line,
            # interpolated name and a clean dep never flag.
            Path(tmp, "CryptoSwift.podspec").write_text(
                "Pod::Spec.new do |s|\n"
                "  s.name = 'CryptoSwift'\n"
                "  s.summary = 'Wraps SwiftyRSA and Sodium'\n"
                "  s.description = \"Uses JOSESwift internally\"\n"
                "  # s.dependency 'SwiftyRSA'\n"
                "  s.dependency 'Alamofire', '~> 5.0'\n"
                "  s.dependency \"#{name}\"\n"
                "  puts \"s.dependency 'JOSESwift'\"\n"
                "end\n", encoding="utf-8")
            Path(tmp, "Clean.podspec.json").write_text(
                '{"name": "Sodium", "summary": "CryptoSwift inside", '
                '"dependencies": {"Alamofire": ["~> 5.0"]}, '
                '"subspecs": [{"name": "Core", "dependencies": '
                '{"Kingfisher": []}}]}', encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestCondaEnv(unittest.TestCase):
    """Iteration 25: Conda environment.yml/.yaml (backlog #27)."""

    def test_recall_conda_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "environment.yml").write_text(
                "name: myenv\n"
                "channels:\n"
                "  - conda-forge\n"
                "dependencies:\n"
                "  - python=3.12\n"
                "  - cryptography>=42\n"
                "  - conda-forge::openssl=3.2.0=h123_0\n"
                "  - pynacl\n"
                "  - libsodium  # native\n"
                "  - 'pyopenssl'\n"
                "  - pip:\n"
                "    - ecdsa==0.19.0\n"
                "    - paramiko>=3.4\n",
                encoding="utf-8")
            Path(tmp, "sub").mkdir()
            Path(tmp, "sub", "environment.yaml").write_text(
                "name: other\n"
                "dependencies: [python, botan, mbedtls>=3.6]\n",
                encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 9, findings)
            self.assertTrue(all(f["dependency_kind"] == "direct"
                                for f in findings))

    def test_clean_conda_env_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Own env name like a package, channel/variables/prefix
            # mentions, commented-out dep and clean deps never flag.
            Path(tmp, "environment.yml").write_text(
                "name: cryptography\n"
                "channels:\n"
                "  - openssl\n"
                "variables:\n"
                "  CRYPTO_LIB: pynacl\n"
                "dependencies:\n"
                "  - python=3.12\n"
                "  # - cryptography\n"
                "  - numpy\n"
                "  - pip:\n"
                "    - requests\n"
                "    - -r requirements.txt\n"
                "prefix: /opt/conda/envs/openssl\n",
                encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])

    def test_conda_names_scoped_to_conda(self):
        # Generic native names must not flag in other ecosystems.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "package.json").write_text(
                '{"dependencies": {"openssl": "^1.0.0", '
                '"libsodium": "^1.0.0", "botan": "^1.0.0"}}',
                encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])


class TestUvLock(unittest.TestCase):
    """Iteration 26: uv.lock (backlog #28)."""

    def test_recall_uv_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "uv.lock").write_text(
                'version = 1\nrequires-python = ">=3.12"\n\n'
                '[manifest]\nmembers = ["myapp"]\n\n'
                '[[package]]\nname = "myapp"\nversion = "0.1.0"\n'
                'source = { editable = "." }\n'
                'dependencies = [{ name = "cryptography" }, '
                '{ name = "liboqs-python" }]\n\n'
                '[package.optional-dependencies]\n'
                'ssh = [{ name = "paramiko" }]\n\n'
                '[package.dev-dependencies]\n'
                'dev = [{ name = "pynacl" }]\n\n'
                '[package.metadata]\n'
                'requires-dist = [{ name = "cryptography", '
                'specifier = ">=42" }]\n\n'
                '[[package]]\nname = "cryptography"\n'
                'version = "42.0.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n'
                'dependencies = [{ name = "ecdsa" }]\n\n'
                # forked duplicate entry dedupes to one finding
                '[[package]]\nname = "cryptography"\n'
                'version = "41.0.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n\n'
                '[[package]]\nname = "ecdsa"\nversion = "0.19.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n'
                'dependencies = [{ name = "coincurve" }]\n\n'
                '[[package]]\nname = "coincurve"\nversion = "20.0.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n\n'
                '[[package]]\nname = "rsa"\nversion = "4.9"\n'
                'source = { registry = "https://pypi.org/simple" }\n\n'
                '[[package]]\nname = "paramiko"\nversion = "3.4.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n\n'
                '[[package]]\nname = "pynacl"\nversion = "1.5.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n\n'
                '[[package]]\nname = "liboqs-python"\n'
                'version = "0.10.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 7, findings)
            kinds = {f["snippet"].split(": ", 1)[1].split(" (")[0]:
                     f["dependency_kind"] for f in findings}
            self.assertEqual(kinds, {
                "cryptography": "direct", "liboqs-python": "direct",
                "paramiko": "direct", "pynacl": "direct",
                "ecdsa": "transitive", "coincurve": "transitive",
                "rsa": "transitive"})

    def test_clean_uv_lock_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Own root named like a package, manifest member and
            # metadata/nested-dependency mentions without a resolved
            # [[package]] entry never flag.
            Path(tmp, "uv.lock").write_text(
                'version = 1\n\n[manifest]\n'
                'members = ["cryptography", "ecdsa"]\n\n'
                '[[package]]\nname = "cryptography"\n'
                'version = "0.1.0"\n'
                'source = { virtual = "." }\n'
                'dependencies = [{ name = "requests" }]\n\n'
                '[package.metadata]\n'
                'requires-dist = [{ name = "rsa", '
                'specifier = ">=4" }]\n\n'
                '[[package]]\nname = "requests"\nversion = "2.32.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n'
                'dependencies = [{ name = "pynacl" }]\n',
                encoding="utf-8")
            self.assertEqual(scan_manifests(tmp), [])

    def test_uv_lock_without_root_is_lockfile_resolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "uv.lock").write_text(
                'version = 1\n\n[[package]]\nname = "ecdsa"\n'
                'version = "0.19.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8")
            findings = scan_manifests(tmp)
            self.assertEqual(len(findings), 1, findings)
            self.assertEqual(findings[0]["dependency_kind"],
                             "lockfile-resolved")


class TestManifestParentSkipDir(unittest.TestCase):
    """Issue #10 item 1: a parent folder named build/ must not skip
    every manifest in the tree; build/ inside the tree still does."""

    def test_fixture_below_parent_build_matches_elsewhere(self):
        with tempfile.TemporaryDirectory() as tmp:
            results = {}
            for label, root in (("plain", Path(tmp) / "plain" / "app"),
                                ("build", Path(tmp) / "build" / "app")):
                root.mkdir(parents=True)
                Path(root, "requirements.txt").write_text(
                    "rsa>=4.9\n", encoding="utf-8")
                inner = root / "build"
                inner.mkdir()
                Path(inner, "requirements.txt").write_text(
                    "PyNaCl==1.5.0\n", encoding="utf-8")
                results[label] = scan_manifests(root)
            self.assertEqual(len(results["plain"]), 1, results)
            self.assertEqual(results["build"], results["plain"])
