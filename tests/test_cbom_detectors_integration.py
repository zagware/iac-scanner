"""Wiring of the Zagware-owned detectors (docs/specs/cbom.md §7 Phases 2–3):
the Python, Go, JVM and JS/TS detectors feed run_cbom_scan through one
validating adapter, fail loudly rather than empty, diff per (asset, file), and
land in a valid CycloneDX 1.6 document. Each detector's own rule coverage is
tested in test_cbom_{python,jvm,js}_detector.py and tools/cryptoscan-go.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import scanner
from conftest import CBOM_FIXTURES, FAKE_GO_STATS_SH


def _detection(**over):
    d = {"asset_type": "algorithm", "primitive": "hash", "family": "MD5", "parameter": "",
         "mode": "", "oid": "", "file_path": "pkg/a.go", "line": 7, "rule_id": "ZCB-GO-0001",
         "evidence": "crypto/md5.New", "detector": "zagware:go"}
    d.update(over)
    return d


def _install_go(tmp_path: Path, fake_theia, body: str, stats_sh: str = FAKE_GO_STATS_SH, **env):
    """Fake theia reporting nothing plus a fake Go detector running *body*
    (after *stats_sh*, which writes its -stats file)."""
    go = tmp_path / "go-bin" / "zagware-cryptoscan-go"
    go.parent.mkdir(parents=True, exist_ok=True)
    go.write_text("#!/bin/sh\n"
                  f'printf "%s\\n" "$@" > "{go.parent}/argv"\n'
                  f'pwd -P > "{go.parent}/cwd"\n'
                  f"{stats_sh}\n"
                  f"{body}\n", encoding="utf-8")
    go.chmod(0o755)
    mod = fake_theia.install("empty.json", _ZAGWARE_CRYPTOSCAN_GO_BIN=str(go), **env)
    return mod, go.parent


# ── The adapter is an allow-list, not a pass-through ─────────────────────────

class TestFromDetection:
    def test_valid_detection_is_classified(self):
        f = scanner._cbom_from_detection(_detection())
        assert f["severity"] == "HIGH" and f["classical_status"] == "broken"
        assert f["file_path"] == "pkg/a.go" and f["line"] == 7 and f["detector"] == "zagware:go"

    @pytest.mark.parametrize("over", [
        {"file_path": "/etc/passwd"}, {"file_path": "../outside.go"}, {"file_path": ""},
        {"asset_type": "certificate"}, {"asset_type": "secret"}, {"family": ""}, {"family": None},
    ])
    def test_unsafe_or_incomplete_detections_are_dropped(self, over):
        assert scanner._cbom_from_detection(_detection(**over)) is None

    def test_non_dict_is_dropped(self):
        assert scanner._cbom_from_detection(["MD5"]) is None

    def test_enums_and_lengths_are_clamped(self):
        f = scanner._cbom_from_detection(_detection(
            primitive="rm -rf", mode="ECB", evidence="x" * 500, line=True, family="AES", parameter="128"))
        assert f["primitive"] == "other"
        assert f["mode"] == "ecb" and f["classical_status"] == "broken"  # ECB breaks any cipher
        assert len(f["evidence"]) == 120
        assert f["line"] is None

    def test_material_type_only_on_key_material(self):
        key = scanner._cbom_from_detection(_detection(
            asset_type="related-crypto-material", family="RSA", parameter="1024",
            material_type="private-key", primitive="pke", detector="zagware:keys"))
        algo = scanner._cbom_from_detection(_detection(material_type="private-key"))
        assert key["material_type"] == "private-key" and "material_type" not in algo
        pub = scanner._cbom_from_detection(_detection(
            asset_type="related-crypto-material", family="RSA", parameter="1024",
            material_type="public-key", primitive="pke"))
        assert key["similarity_id"] != pub["similarity_id"]

    def test_mode_is_part_of_the_identity(self):
        gcm = scanner._cbom_from_detection(_detection(family="AES", parameter="256", mode="gcm"))
        ecb = scanner._cbom_from_detection(_detection(family="AES", parameter="256", mode="ecb"))
        assert gcm["similarity_id"] != ecb["similarity_id"]
        assert (gcm["asset_name"], ecb["asset_name"]) == ("AES-256-GCM", "AES-256-ECB")


class TestPhase2Classification:
    @pytest.mark.parametrize("family,parameter,expected", [
        ("JWT-none", "", ("broken", "not-applicable", "HIGH")),
        ("DSA", "2048", ("deprecated", "vulnerable", "MEDIUM")),
        ("DSA", "1024", ("broken", "vulnerable", "HIGH")),
        ("RIPEMD-160", "", ("deprecated", "not-applicable", "MEDIUM")),
        ("CAST5", "", ("deprecated", "not-applicable", "MEDIUM")),
        ("BLAKE2", "256", ("acceptable", "weakened", "INFO")),
        ("BLAKE2", "512", ("acceptable", "resistant", None)),
        ("PBKDF2", "MD5", ("deprecated", "not-applicable", "MEDIUM")),
        ("PBKDF2", "SHA-256", ("acceptable", "resistant", None)),
        ("CSPRNG", "", ("acceptable", "resistant", None)),
        ("XSalsa20-Poly1305", "256", ("acceptable", "resistant", None)),
        ("Argon2", "", ("acceptable", "resistant", None)),
    ])
    def test_new_families(self, family, parameter, expected):
        c, q = scanner._classify(family, parameter)
        assert (c, q, scanner._cbom_severity(c, q)) == expected


# ── The Go detector subprocess fails loudly ──────────────────────────────────

class TestGoDetectorRunner:
    def test_detections_become_findings_with_excludes_passed_as_skips(self, tmp_path, fake_theia):
        out = json.dumps([_detection(), _detection(file_path="/abs/x.go"), "junk"])
        mod, logs = _install_go(tmp_path, fake_theia, f"printf '%s' '{out}'",
                                ZAGWARE_EXCLUDE_PATHS="vendor,third_party/legacy")
        repo = tmp_path / "repo"
        repo.mkdir()
        findings = mod._run_go_detector(str(repo), str(tmp_path), "pr")
        assert [f["asset_name"] for f in findings] == ["MD5"]  # unsafe path and junk dropped
        argv = (logs / "argv").read_text().splitlines()
        assert argv[:4] == ["-root", ".", "-stats", str(tmp_path / "cryptoscan_go_pr.stats.json")]
        skips = [argv[i + 1] for i, a in enumerate(argv) if a == "-skip"]
        assert skips == ["vendor", "third_party/legacy", ".git"]
        assert (logs / "cwd").read_text().strip() == str(repo.resolve())
        assert mod._CBOM_TOOL_VERSIONS["zagware-cryptoscan-go"] == mod.__version__

    def test_declined_files_are_recorded_with_paths_validated(self, tmp_path, fake_theia):
        stats = json.dumps({"files_seen": 3, "not_inspected": [
            {"path": "gen/big.go", "reason": "too-large"},
            {"path": "bad.go", "reason": "parse-error"},
            {"path": "/etc/x.go", "reason": "too-large"},     # unsafe path
            {"path": "odd.go", "reason": "felt-like-it"}]})   # unknown reason
        writer = ('prev=""; for a in "$@"; do [ "$prev" = "-stats" ] && '
                  f"printf '%s' '{stats}' > \"$a\"; prev=\"$a\"; done")
        mod, _ = _install_go(tmp_path, fake_theia, "printf '[]'", stats_sh=writer)
        (tmp_path / "repo").mkdir()
        mod._CBOM_NOT_INSPECTED.clear()
        mod._run_go_detector(str(tmp_path / "repo"), str(tmp_path), "pr")
        assert [(e["file_path"], e["reason"]) for e in mod.cbom_not_inspected("pr")] == [
            ("gen/big.go", "too-large"), ("bad.go", "parse-error")]

    def test_missing_stats_file_raises(self, tmp_path, fake_theia):
        mod, _ = _install_go(tmp_path, fake_theia, "printf '[]'", stats_sh=":")
        (tmp_path / "repo").mkdir()
        with pytest.raises(mod.ScanFailure, match="stats"):
            mod._run_go_detector(str(tmp_path / "repo"), str(tmp_path), "pr")

    @pytest.mark.parametrize("body", [
        "exit 3",                       # crashed
        "printf 'not json'",            # garbage
        "printf '{\"a\": 1}'",          # JSON, but not an array
        ":",                            # nothing at all
    ])
    def test_broken_runs_raise_scan_failure(self, tmp_path, fake_theia, body):
        mod, _ = _install_go(tmp_path, fake_theia, body)
        (tmp_path / "repo").mkdir()
        with pytest.raises(mod.ScanFailure, match="NOT 'no findings'"):
            mod._run_go_detector(str(tmp_path / "repo"), str(tmp_path), "pr")

    def test_missing_binary_raises(self, tmp_path, fake_theia):
        mod = fake_theia.install("empty.json", _ZAGWARE_CRYPTOSCAN_GO_BIN=str(tmp_path / "nope"))
        (tmp_path / "repo").mkdir()
        with pytest.raises(mod.ScanFailure, match="unavailable"):
            mod._run_go_detector(str(tmp_path / "repo"), str(tmp_path), "pr")

    def test_timeout_raises(self, tmp_path, fake_theia):
        mod, _ = _install_go(tmp_path, fake_theia, "sleep 5", ZAGWARE_CBOM_TIMEOUT="1")
        (tmp_path / "repo").mkdir()
        with pytest.raises(mod.ScanFailure, match="timed out"):
            mod._run_go_detector(str(tmp_path / "repo"), str(tmp_path), "pr")


class TestPackageDetectorRunners:
    @pytest.mark.parametrize("name", scanner._CBOM_PACKAGE_DETECTORS)
    def test_missing_package_is_a_scan_failure(self, tmp_path, fake_theia, monkeypatch, name):
        mod = fake_theia.install("empty.json")
        # None in sys.modules makes the import fail even after another test
        # imported the real module.
        monkeypatch.setitem(sys.modules, "zagware_cbom", None)
        monkeypatch.setitem(sys.modules, f"zagware_cbom.{name}_detector", None)
        with pytest.raises(mod.ScanFailure, match="not importable"):
            mod._run_package_detector(name, str(tmp_path), str(tmp_path), "pr")

    def test_missing_deps_module_is_a_scan_failure_when_an_sbom_exists(self, tmp_path, fake_theia, monkeypatch):
        mod = fake_theia.install("empty.json")
        (tmp_path / "sbom_pr.json").write_text('{"artifacts": []}')
        monkeypatch.setitem(sys.modules, "zagware_cbom", None)
        monkeypatch.setitem(sys.modules, "zagware_cbom.deps_detector", None)
        with pytest.raises(mod.ScanFailure, match="not importable"):
            mod._run_deps_detector(str(tmp_path), str(tmp_path), "pr")


# ── End to end through run_cbom_scan: every detector, base vs head ───────────

def _py_tree(root: Path, source: str) -> str:
    root.mkdir(parents=True)
    (root / "svc.py").write_text(source, encoding="utf-8")
    return str(root)


class TestDiffAcrossDetectors:
    BASE = "import hashlib\n\ndef etag(b):\n    return hashlib.md5(b).hexdigest()\n"

    def _scan(self, mod, tmp_path, name, source):
        return mod.run_cbom_scan(_py_tree(tmp_path / name, source), str(tmp_path), name)

    def test_only_newly_added_assets_are_new(self, tmp_path, fake_theia):
        go_out = json.dumps([_detection(file_path="main.go")])
        mod, _ = _install_go(tmp_path, fake_theia, f"printf '%s' '{go_out}'")
        base = self._scan(mod, tmp_path, "base", self.BASE)
        # A second md5 call in the same file, moved down a few lines, is the
        # same asset: one finding per (asset, file), no line in the id.
        head_same = self._scan(mod, tmp_path, "head1",
                               "import hashlib\n\n\n\ndef etag(b):\n    hashlib.md5(b)\n"
                               "    return hashlib.md5(b).hexdigest()\n")
        assert mod.new_cbom_findings(base, head_same) == []
        head_new = self._scan(mod, tmp_path, "head2", self.BASE + "\ndef legacy(b):\n    return hashlib.sha1(b)\n")
        novel = mod.new_cbom_findings(base, head_new)
        assert [(f["asset_name"], f["detector"]) for f in novel] == [("SHA-1", "zagware:python")]
        detectors = {f["detector"] for f in head_new}
        assert {"zagware:python", "zagware:go"} <= detectors

    def test_python_fixture_through_the_scanner(self, tmp_path, fake_theia):
        mod, _ = _install_go(tmp_path, fake_theia, "printf '[]'")
        tree = tmp_path / "python-app"
        shutil.copytree(CBOM_FIXTURES / "python-app", tree)
        findings = mod.run_cbom_scan(str(tree), str(tmp_path), "pr")
        by_name = {f["asset_name"]: f for f in findings}
        assert by_name["MD5"]["severity"] == "HIGH"
        assert by_name["SHA-1"]["severity"] == "HIGH"
        assert by_name["RSA-1024"]["severity"] == "HIGH"
        assert by_name["RSA-2048"]["severity"] == "LOW"
        assert by_name["TLS 1.0"]["asset_type"] == "protocol"
        assert all(f["detector"] == "zagware:python" for f in findings)

    def _fixture_findings(self, mod, tmp_path, name):
        tree = tmp_path / name
        shutil.copytree(CBOM_FIXTURES / name, tree)
        return mod.run_cbom_scan(str(tree), str(tmp_path), "pr")

    def test_jvm_fixture_through_the_scanner(self, tmp_path, fake_theia):
        """Spec Phase 3 acceptance: AES/ECB/PKCS5Padding is broken, while
        RSA/ECB/OAEPWith… is RSA (quantum-vulnerable), never ECB."""
        mod, _ = _install_go(tmp_path, fake_theia, "printf '[]'")
        findings = self._fixture_findings(mod, tmp_path, "jvm-app")
        java = "src/main/java/com/example/LegacyCrypto.java"
        by_key = {(f["file_path"], f["asset_name"]): f for f in findings}
        ecb = by_key[(java, "AES-ECB")]
        assert (ecb["classical_status"], ecb["severity"], ecb["line"]) == ("broken", "HIGH", 18)
        rsa = by_key[(java, "RSA")]
        assert (rsa["mode"], rsa["quantum_status"], rsa["severity"], rsa["line"]) == ("", "vulnerable", "LOW", 23)
        assert by_key[(java, "RSA-1024")]["severity"] == "HIGH"
        assert by_key[(java, "TLS 1.0")]["asset_type"] == "protocol"
        kt = "src/main/kotlin/com/example/Modern.kt"
        assert by_key[(kt, "ML-KEM-768")]["severity"] is None
        assert all(f["detector"] == "zagware:jvm" for f in findings)

    def test_java_security_reports_what_the_jdk_still_permits(self, tmp_path, fake_theia):
        mod, _ = _install_go(tmp_path, fake_theia, "printf '[]'")
        tree = tmp_path / "repo"
        tree.mkdir()
        shutil.copy(CBOM_FIXTURES / "certs-and-config" / "java.security", tree)
        findings = mod.run_cbom_scan(str(tree), str(tmp_path), "pr")
        assert sorted((f["asset_name"], f["severity"]) for f in findings) == [
            ("DTLS 1.0", "HIGH"), ("TLS 1.0", "HIGH"), ("TLS 1.1", "HIGH")]

    def test_js_fixture_through_the_scanner(self, tmp_path, fake_theia):
        mod, _ = _install_go(tmp_path, fake_theia, "printf '[]'")
        findings = self._fixture_findings(mod, tmp_path, "js-app")
        by_key = {(f["file_path"], f["asset_name"]): f for f in findings}
        assert by_key[("src/server.js", "MD5")]["severity"] == "HIGH"
        assert by_key[("src/server.js", "AES-128-ECB")]["classical_status"] == "broken"
        assert by_key[("src/server.js", "RSA-1024")]["severity"] == "HIGH"
        assert by_key[("src/server.js", "JWT-none")]["severity"] == "HIGH"
        assert by_key[("src/web.mjs", "RSA-2048")]["severity"] == "LOW"
        assert not any(f["file_path"].startswith("dist/") or f["file_path"].endswith(".d.ts") for f in findings)
        assert all(f["detector"] == "zagware:js" for f in findings)


def _real_go_bin() -> str | None:
    for candidate in (os.environ.get("ZAGWARE_TEST_CRYPTOSCAN_GO_BIN"), "/usr/local/bin/zagware-cryptoscan-go"):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


@pytest.mark.integration
@pytest.mark.skipif(_real_go_bin() is None,
                    reason="no real zagware-cryptoscan-go (set ZAGWARE_TEST_CRYPTOSCAN_GO_BIN)")
def test_real_go_detector_output_survives_the_adapter(tmp_path, fake_theia):
    """The real binary's output, through the real adapter: nothing it emits
    for the go-app fixture and a key file is dropped by validation."""
    mod = fake_theia.install("empty.json", _ZAGWARE_CRYPTOSCAN_GO_BIN=_real_go_bin())
    tree = tmp_path / "repo"
    shutil.copytree(CBOM_FIXTURES / "go-app", tree)
    shutil.copy(CBOM_FIXTURES / "certs-and-config" / "TEST-ONLY-rsa-private.key", tree)
    raw = json.loads(subprocess.run(
        [_real_go_bin(), "-root", "."], cwd=tree, capture_output=True, check=True).stdout)
    findings = mod._run_go_detector(str(tree), str(tmp_path), "pr")
    assert len(findings) == len(raw) > 0
    names = {(f["detector"], f["asset_name"]) for f in findings}
    assert ("zagware:go", "MD5") in names and ("zagware:go", "TLS 1.0") in names
    assert ("zagware:keys", "RSA-2048") in names
    assert any(f["algorithm_family"] == "ML-KEM" and f["severity"] is None for f in findings)


def test_document_with_phase2_assets_validates(tmp_path):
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
    findings = [scanner._cbom_from_detection(d) for d in (
        _detection(family="AES", parameter="128", mode="gcm", primitive="ae"),
        _detection(family="AES", parameter="128", mode="siv", primitive="ae", file_path="b.go"),
        _detection(asset_type="related-crypto-material", family="EdDSA", parameter="Ed25519",
                   primitive="signature", material_type="public-key", file_path="id_ed25519.pub"),
        _detection(asset_type="protocol", family="TLS", parameter="1.0", primitive="other"),
        _detection(family="JWT-none", primitive="signature", file_path="auth.py"),
    )]
    doc = scanner.build_cbom_document(findings, {"repo": "r", "branch": "b"})
    errors = list(validator.iter_errors(doc))
    assert not errors, [e.message for e in errors[:5]]
    modes = {c["name"]: c["cryptoProperties"]["algorithmProperties"].get("mode")
             for c in doc["components"] if c["cryptoProperties"]["assetType"] == "algorithm"}
    assert modes["AES-128-GCM"] == "gcm" and modes["AES-128-SIV"] == "other"
