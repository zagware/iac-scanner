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
    ])
    def test_known_packages_match(self, purl, expected):
        hit = deps.match_package(purl)
        assert hit is not None and hit[:2] == expected

    @pytest.mark.parametrize("purl", [
        "pkg:pypi/requests@2.31.0",              # not a crypto library
        "pkg:npm/cryptography@1.0.0",            # a pypi name in another ecosystem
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

    @pytest.mark.parametrize("content", ["{not json", json.dumps({"bomFormat": "CycloneDX"}), "[]"])
    def test_unreadable_sbom_raises(self, tmp_path, content):
        sbom = tmp_path / "s.json"
        sbom.write_text(content)
        with pytest.raises(ValueError):
            deps.scan_sbom(str(sbom))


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
