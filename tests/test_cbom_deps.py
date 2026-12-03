"""Dependency-derived crypto inventory (docs/specs/cbom.md §7 Phase 4, item 6):
the SCA engine's Syft SBOM joined with rules/libraries.json gives
inventory-only `library` assets — never findings, never gated, and a broken
SBOM is a failure rather than "no libraries"."""
from __future__ import annotations

import json
import shutil

import pytest

from conftest import CBOM_FIXTURES
from zagware_cbom import deps_detector as deps

SAMPLE = CBOM_FIXTURES / "sbom" / "syft-sample.json"  # real Syft output (requirements.txt, package-lock, go.mod)


class TestMatching:
    @pytest.mark.parametrize(("purl", "expected"), [
        ("pkg:pypi/cryptography@42.0.5", ("pypi", "cryptography")),
        ("pkg:npm/%40noble/curves@1.4.0", ("npm", "@noble/curves")),
        ("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar", ("maven", "org.bouncycastle:bcprov-jdk18on")),
        ("pkg:golang/github.com/golang-jwt/jwt/v5@v5.2.1", ("golang", "github.com/golang-jwt/jwt/v5")),
        ("pkg:nuget/BouncyCastle.Cryptography@2.4.0", ("nuget", "BouncyCastle.Cryptography")),
        ("pkg:cargo/boring@4.9.1", ("cargo", "boring")),
        ("pkg:cargo/boring-sys@4.9.1", ("cargo", "boring-sys")),
        ("pkg:cargo/mbedtls@0.12.3", ("cargo", "mbedtls")),
        ("pkg:cargo/mbedtls-sys-auto@2.28.7", ("cargo", "mbedtls-sys-auto")),
        ("pkg:cargo/curve25519-dalek@4.1.3", ("cargo", "curve25519-dalek")),
        ("pkg:cargo/ed25519-dalek@2.1.1", ("cargo", "ed25519-dalek")),
        ("pkg:cargo/blake2@0.10.6", ("cargo", "blake2")),
        ("pkg:cargo/blake3@1.5.4", ("cargo", "blake3")),
        ("pkg:cargo/tiny-keccak@2.0.2", ("cargo", "tiny-keccak")),
        ("pkg:npm/jsencrypt@3.3.2", ("npm", "jsencrypt")),
        ("pkg:npm/tweetnacl@1.0.3", ("npm", "tweetnacl")),
        ("pkg:npm/%40aws-crypto/sha256-js@5.2.0", ("npm", "@aws-crypto/sha256-js")),
        ("pkg:npm/%40aws-crypto/sha256-browser@5.2.0", ("npm", "@aws-crypto/sha256-browser")),
        ("pkg:npm/%40aws-crypto/client-node@4.0.0", ("npm", "@aws-crypto/client-node")),
        ("pkg:npm/%40aws-crypto/raw-rsa-keyring-node@4.0.0", ("npm", "@aws-crypto/raw-rsa-keyring-node")),
        ("pkg:composer/robrichards/xmlseclibs@3.1.1", ("composer", "robrichards/xmlseclibs")),
    ])
    def test_known_packages_match(self, purl, expected):
        hit = deps.match_package(purl)
        assert hit is not None and hit[:2] == expected

    @pytest.mark.parametrize(("purl", "provides"), [
        ("pkg:cargo/sha3@0.10.8", {"SHA-3", "Keccak"}),
        ("pkg:cargo/tiny-keccak@2.0.2", {"SHA-3", "Keccak"}),
        ("pkg:npm/%40aws-crypto/sha256-js@5.2.0", {"SHA-2", "HMAC"}),
        ("pkg:npm/%40aws-crypto/raw-aes-keyring-browser@4.0.0", {"AES"}),
        ("pkg:npm/jsencrypt@3.3.2", {"RSA"}),
        ("pkg:cargo/boring@4.9.1", {"RSA", "ECDSA", "EdDSA", "X25519", "AES", "ChaCha20-Poly1305", "SHA-2", "TLS",
                                    "Hybrid-KEM"}),
    ])
    def test_provides(self, purl, provides):
        assert set(deps.match_package(purl)[2]["provides"]) == provides

    def test_every_provided_family_classifies(self, default_scanner):
        doc = json.loads(deps._RULES_PATH.read_text())
        families = {f for packages in doc["packages"].values() for e in packages.values() for f in e["provides"]}
        assert sorted(f for f in families if f not in default_scanner._CBOM_ALGO_CLASS) == []

    @pytest.mark.parametrize("purl", [
        "pkg:pypi/requests@2.31.0",              # not a crypto library
        "pkg:npm/cryptography@1.0.0",            # a pypi name in another ecosystem
        "pkg:npm/%40aws-crypto/util@5.2.0",      # AWS SDK helpers in the @aws-crypto scope: no crypto
        "pkg:npm/%40aws-crypto/crc32@5.2.0",
        "pkg:npm/%40aws-crypto/supports-web-crypto@5.2.0",
        "pkg:deb/debian/openssl@3.0",            # OS packages are not mapped
        "not-a-purl",
    ])
    def test_everything_else_does_not(self, purl):
        assert deps.match_package(purl) is None


class TestScanSbom:
    def test_real_syft_output(self):
        got = [(d["name"], d["ecosystem"], d["file_path"]) for d in deps.scan_sbom(str(SAMPLE))]
        assert got == [
            ("golang-jwt", "golang", "/go.mod"),
            ("golang.org/x/crypto", "golang", "/go.mod"),
            ("@noble/curves", "npm", "/web/package-lock.json"),
            ("crypto-js", "npm", "/web/package-lock.json"),
            ("cryptography (pyca)", "pypi", "/requirements.txt"),
            ("PyCrypto", "pypi", "/requirements.txt"),
        ]

    def test_one_detection_per_manifest(self, tmp_path):
        sbom = tmp_path / "s.json"
        sbom.write_text(json.dumps({"artifacts": [{
            "name": "bcrypt", "version": "4.1", "purl": "pkg:pypi/bcrypt@4.1",
            "locations": [{"path": "/a/requirements.txt"}, {"path": "/b/requirements.txt"},
                          {"path": "/a/requirements.txt"}]}]}))
        assert [d["file_path"] for d in deps.scan_sbom(str(sbom))] == ["/a/requirements.txt", "/b/requirements.txt"]

    @pytest.mark.parametrize("locations", [None, [], [{"path": 3}], "x"])
    def test_package_without_a_location_is_kept(self, tmp_path, locations):
        art = {"name": "ring", "version": "0.17.8", "purl": "pkg:cargo/ring@0.17.8"}
        if locations is not None:
            art["locations"] = locations
        sbom = tmp_path / "s.json"
        sbom.write_text(json.dumps({"artifacts": [art]}))
        assert [(d["name"], d["version"], d["file_path"]) for d in deps.scan_sbom(str(sbom))] == [
            ("ring", "0.17.8", "")]

    def test_malformed_artifacts_are_skipped(self, tmp_path):
        sbom = tmp_path / "s.json"
        sbom.write_text(json.dumps({"artifacts": [None, 1, "x", {}, {"purl": 7}, {"purl": "pkg:"},
                                                  {"purl": "pkg:cargo/"}, {"purl": "pkg:cargo/ring@"},
                                                  {"purl": "pkg:cargo/ring", "version": 3, "locations": [None]}]}))
        assert [(d["name"], d["version"], d["file_path"]) for d in deps.scan_sbom(str(sbom))] == [("ring", "", "")]

    @pytest.mark.parametrize("content", ["{not json", json.dumps({"bomFormat": "CycloneDX"}), "[]"])
    def test_unreadable_sbom_raises(self, tmp_path, content):
        sbom = tmp_path / "s.json"
        sbom.write_text(content)
        with pytest.raises(ValueError):
            deps.scan_sbom(str(sbom))

    def test_the_projects_own_packages_are_not_dependencies(self, tmp_path):
        """Shapes from Syft 1.x on jjwt (Maven modules) and panva/jose (npm root
        and workspace entries): a crypto library's own repository must not list
        itself as a dependency."""
        sbom = tmp_path / "s.json"
        sbom.write_text(json.dumps({"artifacts": [
            {"purl": "pkg:maven/io.jsonwebtoken/jjwt-api@0.14.0-SNAPSHOT", "locations": [{"path": "/api/pom.xml"}],
             "metadata": {"virtualPath": "", "pomProject": {"groupId": "io.jsonwebtoken", "artifactId": "jjwt-api"}}},
            {"purl": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.84", "locations": [{"path": "/impl/pom.xml"}],
             "metadata": {"virtualPath": "", "pomProperties": {"groupId": "org.bouncycastle"}}},
            {"purl": "pkg:npm/jose@6.2.19", "locations": [{"path": "/package-lock.json"}],
             "metadata": {"resolved": "", "integrity": "", "dependencies": None}},
            {"purl": "pkg:npm/jsonwebtoken@9.0.2", "locations": [{"path": "/package-lock.json"}],
             "metadata": {"resolved": "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-9.0.2.tgz",
                          "integrity": "sha512-x"}},
        ]}))
        assert [(d["name"], d["file_path"]) for d in deps.scan_sbom(str(sbom))] == [
            ("Bouncy Castle", "/impl/pom.xml"), ("jsonwebtoken", "/package-lock.json")]

    @pytest.mark.parametrize("purl", ["pkg:npm/jws@4.0.0", "pkg:golang/filippo.io/hpke@v0.4.0",
                                      "pkg:golang/filippo.io/nistec@v0.0.3",
                                      "pkg:golang/filippo.io/edwards25519@v1.1.0"])
    def test_libraries_found_missing_in_real_repositories(self, purl):
        assert deps.match_package(purl) is not None


class TestThroughTheScanner:
    def _mod(self, fake_theia):
        mod = fake_theia.install("empty.json")
        mod._CBOM_DETECTORS = [("deps", mod._run_deps_detector)]
        return mod

    def test_no_sbom_means_no_library_inventory(self, tmp_path, fake_theia):
        mod = self._mod(fake_theia)
        (tmp_path / "repo").mkdir()
        assert mod.run_cbom_scan(str(tmp_path / "repo"), str(tmp_path), "pr") == []

    def test_libraries_are_inventory_only(self, tmp_path, fake_theia):
        mod = self._mod(fake_theia)
        (tmp_path / "repo").mkdir()
        shutil.copy(SAMPLE, tmp_path / "sbom_pr.json")
        head = mod.run_cbom_scan(str(tmp_path / "repo"), str(tmp_path), "pr")
        assert {f["asset_type"] for f in head} == {"library"}
        assert all(f["severity"] is None and not f["file_path"].startswith("/") for f in head)
        pycrypto = next(f for f in head if f["asset_name"] == "PyCrypto")
        assert pycrypto["library"]["version"] == "2.6.1" and "Unmaintained" in pycrypto["library"]["note"]
        assert mod.new_cbom_findings([], head) == []
        comment = mod.render_cbom_section([], head, [])
        assert "6 cryptography libraries among this PR's dependencies" in comment
        assert "inventory-only asset" not in comment

    def test_broken_sbom_is_a_scan_failure(self, tmp_path, fake_theia):
        mod = self._mod(fake_theia)
        (tmp_path / "repo").mkdir()
        (tmp_path / "sbom_pr.json").write_text("{")
        with pytest.raises(mod.ScanFailure, match="could not read the SBOM"):
            mod.run_cbom_scan(str(tmp_path / "repo"), str(tmp_path), "pr")

    def test_unsafe_paths_are_dropped(self, default_scanner):
        d = {"name": "bcrypt", "ecosystem": "pypi", "file_path": "/../../etc/passwd", "rule_id": "ZCB-DEP-0001"}
        assert default_scanner._cbom_library_from_detection(d) is None


def test_document_with_libraries_validates(tmp_path, default_scanner):
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    schema_dir = CBOM_FIXTURES / "schema"
    resources = []
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        schema = json.loads((schema_dir / name).read_text(encoding="utf-8"))
        resources.append((schema["$id"], referencing.Resource.from_contents(
            schema, default_specification=referencing.jsonschema.DRAFT7)))
    root = json.loads((schema_dir / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.validators.validator_for(root)(
        root, registry=referencing.Registry().with_resources(resources))
    findings = [f for f in map(default_scanner._cbom_library_from_detection, deps.scan_sbom(str(SAMPLE))) if f]
    doc = default_scanner.build_cbom_document(findings, {"repo": "r", "branch": "b"})
    errors = list(validator.iter_errors(doc))
    assert not errors, [e.message for e in errors[:5]]
    lib = next(c for c in doc["components"] if c["name"] == "PyCrypto")
    assert lib["type"] == "library" and lib["purl"] == "pkg:pypi/pycrypto@2.6.1"
    assert {"name": "zagware:cbom:crypto-library", "value": "true"} in lib["properties"]
