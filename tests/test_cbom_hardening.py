"""3.9.1 hardening of the CBOM engine against hostile trees: per-file time
budgets, files the detectors could not inspect, safe file names, strict
policy-file reading, and the classification additions (Keccak, weak curves).
"""
from __future__ import annotations

import json
import os
import sys
import time
import types
from pathlib import Path

import pytest

import scanner
from zagware_cbom import common


def _detection(path="a.py", line=1, **over):
    d = {"asset_type": "algorithm", "primitive": "hash", "family": "MD5", "parameter": "",
         "mode": "", "oid": "", "file_path": path, "line": line, "rule_id": "ZCB-PY-0001",
         "evidence": "hashlib.md5", "detector": "zagware:python"}
    d.update(over)
    return d


# ── common.run_file: budgets and bounded detections ──────────────────────────

class TestRunFile:
    def test_a_file_over_its_budget_is_skipped_and_recorded(self):
        counts: dict = {}

        def slow():
            time.sleep(5)
            return [_detection()]

        start = time.monotonic()
        with common.budget(0.2, 0):
            assert common.run_file(counts, "slow.py", slow) == []
            assert common.run_file(counts, "ok.py", lambda: [_detection("ok.py")]) == [_detection("ok.py")]
        assert time.monotonic() - start < 3
        assert counts["files_over_budget"] == 1
        assert counts["not_inspected"] == [("slow.py", common.TIME_BUDGET)]

    def test_a_detector_catching_exception_cannot_swallow_the_budget(self):
        counts: dict = {}

        def stubborn():
            try:
                while True:
                    pass
            except Exception:  # noqa: BLE001 -- what a careless detector might do
                return [_detection()]

        with common.budget(0.2, 0):
            assert common.run_file(counts, "loop.py", stubborn) == []
        assert counts["not_inspected"] == [("loop.py", common.TIME_BUDGET)]

    def test_past_the_total_deadline_the_detector_fails(self):
        with common.budget(0, 0.1):
            time.sleep(0.2)
            with pytest.raises(common.DeadlineExceeded):
                common.run_file({}, "late.py", lambda: [])

    def test_no_budget_means_no_alarm(self):
        assert common.run_file({}, "a.py", lambda: [_detection()]) == [_detection()]

    def test_many_detections_in_one_file_merge_like_the_scanner(self):
        found = [_detection(line=n, context="non-security") for n in range(400, 0, -1)]
        found.append(_detection(line=900))  # one security-relevant use
        found += [_detection(line=n, family="SHA-1") for n in range(500, 520)]
        out = common.run_file({}, "a.py", lambda: found)
        by_family = {d["family"]: d for d in out}
        assert len(out) == 2
        assert by_family["MD5"]["line"] == 1 and "context" not in by_family["MD5"]
        assert by_family["SHA-1"]["line"] == 500

    def test_a_few_detections_are_left_alone(self):
        found = [_detection(line=n) for n in range(1, 4)]
        assert common.run_file({}, "a.py", lambda: found) == found


# ── common.walk: what is not inspected, and file names ───────────────────────

class TestWalk:
    def test_oversized_files_are_recorded(self, tmp_path):
        (tmp_path / "big.py").write_bytes(b"#" * (common.MAX_FILE_BYTES + 1))
        (tmp_path / "small.py").write_text("import hashlib\n")
        (tmp_path / "link.py").symlink_to(tmp_path / "small.py")
        counts: dict = {}
        got = [rel for rel, _ in common.walk(str(tmp_path), lambda r: False, lambda n: True, counts)]
        assert got == ["small.py"]
        assert counts["files_skipped"] == 2
        # The symlink is only counted: symlinked files are common and benign.
        assert counts["not_inspected"] == [("big.py", common.TOO_LARGE)]

    def test_display_path_replaces_undecodable_bytes(self):
        raw = os.fsdecode(b"src/\xffcrypto.py")
        shown = common.display_path(raw)
        assert shown == "src/\ufffdcrypto.py"
        shown.encode("utf-8")  # valid Unicode now
        assert common.display_path("src/ok.py") == "src/ok.py"

    @pytest.mark.skipif(sys.platform == "darwin", reason="APFS rejects file names that are not UTF-8")
    def test_a_non_utf8_file_name_is_scanned_not_crashed(self, tmp_path, fake_theia):
        name = os.fsdecode(b"\xff.py")
        repo, out = tmp_path / "repo", tmp_path / "out"
        repo.mkdir()
        out.mkdir()
        try:
            (repo / name).write_text("import hashlib\nhashlib.md5()\n")
        except OSError:
            pytest.skip("file system rejects the name")
        mod = fake_theia.install("empty.json")
        findings = mod.run_cbom_scan(str(repo), str(out), "pr", owned_clone=False)
        assert [f["file_path"] for f in findings] == ["\ufffd.py"]
        json.dumps(findings, ensure_ascii=False).encode("utf-8")


# ── Scanner wiring ────────────────────────────────────────────────────────────

def _fake_detector(monkeypatch, name: str, analyse):
    """Register zagware_cbom.<name>_detector, walking .py files through run_file."""
    module = types.ModuleType(f"zagware_cbom.{name}_detector")
    module.RULES_VERSION = "test"

    def scan(root, is_excluded, stats=None):
        counts: dict = {}
        found: list = []
        for rel, _data in common.walk(root, is_excluded, lambda n: n.endswith(".py"), counts):
            found.extend(common.run_file(counts, rel, lambda rel=rel: analyse(rel)))
        if stats is not None:
            stats.update(counts)
        return found

    module.scan = scan
    monkeypatch.setitem(sys.modules, module.__name__, module)


class TestPackageDetectorBudget:
    def test_slow_file_is_listed_and_the_rest_still_scanned(self, tmp_path, fake_theia, monkeypatch):
        mod = fake_theia.install("empty.json", ZAGWARE_CBOM_FILE_TIMEOUT="1")
        (tmp_path / "slow.py").write_text("x\n")
        (tmp_path / "fine.py").write_text("x\n")

        def analyse(rel):
            if rel == "slow.py":
                time.sleep(10)
            return [_detection(rel)]

        _fake_detector(monkeypatch, "fake", analyse)
        mod._CBOM_NOT_INSPECTED.clear()
        start = time.monotonic()
        findings = mod._run_package_detector("fake", str(tmp_path), str(tmp_path), "pr")
        assert time.monotonic() - start < 5
        assert [f["file_path"] for f in findings] == ["fine.py"]
        assert mod.cbom_not_inspected("pr") == [
            {"file_path": "slow.py", "reason": "time-budget", "detector": "zagware:fake"}]

    def test_a_detector_past_the_total_timeout_is_a_scan_failure(self, tmp_path, fake_theia, monkeypatch):
        mod = fake_theia.install("empty.json", ZAGWARE_CBOM_FILE_TIMEOUT="0", ZAGWARE_CBOM_TIMEOUT="1")
        for i in range(3):
            (tmp_path / f"f{i}.py").write_text("x\n")

        def analyse(rel):
            time.sleep(0.6)
            return []

        _fake_detector(monkeypatch, "fake", analyse)
        with pytest.raises(mod.ScanFailure, match="ZAGWARE_CBOM_TIMEOUT"):
            mod._run_package_detector("fake", str(tmp_path), str(tmp_path), "pr")

    def test_run_cbom_scan_lists_each_declined_file_once_and_honours_exclusions(
            self, tmp_path, fake_theia):
        mod = fake_theia.install("empty.json", ZAGWARE_EXCLUDE_PATHS="vendor")
        repo, out = tmp_path / "repo", tmp_path / "out"
        (repo / "vendor").mkdir(parents=True)
        out.mkdir()
        big = b"import hashlib\n" + b"#" * common.MAX_FILE_BYTES
        (repo / "bundle.py").write_bytes(big)
        (repo / "vendor" / "big.py").write_bytes(big)
        mod.run_cbom_scan(str(repo), str(out), "pr", owned_clone=False)
        assert mod.cbom_not_inspected("pr") == [
            {"file_path": "bundle.py", "reason": "too-large", "detector": "zagware:python"}]


class TestNotInspectedInTheComment:
    def test_only_files_new_in_the_pr_are_listed_with_reasons(self, fake_theia):
        mod = fake_theia.install("empty.json", ZAGWARE_CBOM_FILE_TIMEOUT="7")
        base = [{"file_path": "dist/app.js", "reason": "too-large", "detector": "zagware:js"}]
        head = base + [
            {"file_path": "gen/A.java", "reason": "time-budget", "detector": "zagware:jvm"},
            {"file_path": "legacy.py", "reason": "parse-error", "detector": "zagware:python"}]
        new = mod.cbom_new_not_inspected(base, head)
        text = mod.render_cbom_section([], [], [], not_inspected=new)
        assert "2 files in this PR were not inspected" in text
        assert "`gen/A.java` — over the 7 s per-file time budget" in text
        assert "`legacy.py` — could not be parsed" in text
        assert "dist/app.js" not in text

    def test_the_list_is_capped_and_paths_are_sanitised(self, fake_theia):
        mod = fake_theia.install("empty.json")
        new = [{"file_path": f"f{i:02}`|<b>.js", "reason": "too-large", "detector": "zagware:js"}
               for i in range(13)]
        text = mod.render_cbom_section([], [], [], not_inspected=new)
        assert text.count("over the 1 MiB file size limit") == 10
        assert "…and 3 more — see `cbom-not-inspected.json`" in text
        assert "<b>" not in text and "`|" not in text

    def test_nothing_new_means_no_note(self, fake_theia):
        mod = fake_theia.install("empty.json")
        assert "not inspected" not in mod.render_cbom_section([], [], [], not_inspected=[])

    def test_artifact_and_summary_carry_the_lists(self, tmp_path, fake_theia):
        mod = fake_theia.install("empty.json")
        lists = {"base": [], "head": [{"file_path": "a.js", "reason": "too-large", "detector": "zagware:js"}]}
        lists["new"] = lists["head"]
        mod._write_artifacts(
            str(tmp_path), "comment", {"queries": []}, {"queries": []}, [], None, None, [], None, None, [],
            {}, {"repo": "acme/widgets"}, base_cbom=[], head_cbom=[], novel_cbom=[], cbom_not_inspected=lists)
        assert json.loads((tmp_path / "cbom-not-inspected.json").read_text()) == lists

    def test_cbom_off_writes_no_cbom_artifacts(self, tmp_path, reload_scanner):
        mod = reload_scanner(ZAGWARE_CBOM_ENABLED=None)
        mod._write_artifacts(
            str(tmp_path), "comment", {"queries": []}, {"queries": []}, [], None, None, [], None, None, [],
            {"iac_base": 1.0}, {"repo": "acme/widgets"})
        assert not [p.name for p in tmp_path.iterdir() if p.name.startswith("cbom")]
        summary = json.loads((tmp_path / "summary.json").read_text())
        assert not [k for k in summary if "cbom" in k] and summary["timings_seconds"] == {"iac_base": 1.0}


# ── Paths and ids ─────────────────────────────────────────────────────────────

class TestPaths:
    @pytest.mark.parametrize("name", ["src/util\\..\\hash.js", "C:x.js", "a\\b.py"])
    def test_backslashes_and_colons_are_file_name_characters(self, name):
        assert scanner._cbom_rel_path(name) == name

    @pytest.mark.parametrize("bad", ["/etc/x", "../x", "a/../../x", "", "./"])
    def test_unsafe_paths_still_drop(self, bad):
        assert scanner._cbom_rel_path(bad) is None

    def test_ids_hash_paths_with_lone_surrogates(self):
        assert len(scanner._cbom_sim_id("algorithm", "MD5", "", "src/\udcff.py")) == 64


class TestLibrariesWithoutLocation:
    def test_kept_with_an_empty_path_and_no_occurrence(self):
        lib = scanner._cbom_library_from_detection({
            "name": "cryptography", "ecosystem": "pypi", "version": "42.0", "file_path": "",
            "purl": "pkg:pypi/cryptography@42.0", "detector": "zagware:deps", "rule_id": "ZCB-DEP-0001"})
        assert lib and lib["file_path"] == ""
        doc = scanner.build_cbom_document([lib], {"repo": "r"})
        comp = next(c for c in doc["components"] if c["type"] == "library")
        assert comp["name"] == "cryptography" and "evidence" not in comp

    def test_unsafe_location_still_drops(self):
        assert scanner._cbom_library_from_detection({
            "name": "cryptography", "ecosystem": "pypi", "file_path": "../x/requirements.txt"}) is None


# ── Policy file ───────────────────────────────────────────────────────────────

class TestPolicyFile:
    def _write(self, tmp_path: Path, data: bytes) -> Path:
        (tmp_path / ".zagware").mkdir()
        (tmp_path / ".zagware" / "cbom-policy.yaml").write_bytes(data)
        return tmp_path

    def test_a_utf8_bom_is_accepted(self, tmp_path):
        repo = self._write(tmp_path, "\ufeffoverrides:\n  MD5: INFO\n".encode())
        assert scanner.load_cbom_policy(str(repo)) == {"MD5": "INFO"}

    def test_a_family_overridden_twice_is_an_error(self):
        with pytest.raises(scanner.ScanFailure, match="overridden twice"):
            scanner._parse_cbom_policy("overrides:\n  MD5: LOW\n  md5: HIGH\n")

    def test_a_file_that_is_not_utf8_is_an_error(self, tmp_path):
        repo = self._write(tmp_path, b"overrides:\n  MD5: \xff\n")
        with pytest.raises(scanner.ScanFailure, match="could not be read"):
            scanner.load_cbom_policy(str(repo))

    def test_a_symlinked_file_is_an_error(self, tmp_path):
        outside = tmp_path / "elsewhere.yaml"
        outside.write_text("overrides:\n  MD5: none\n")
        repo = tmp_path / "repo"
        (repo / ".zagware").mkdir(parents=True)
        (repo / ".zagware" / "cbom-policy.yaml").symlink_to(outside)
        with pytest.raises(scanner.ScanFailure, match="could not be read"):
            scanner.load_cbom_policy(str(repo))

    def test_no_file_is_no_policy(self, tmp_path):
        assert scanner.load_cbom_policy(str(tmp_path)) == {}


class TestLocalModeSettings:
    def test_an_invalid_policy_is_the_cbom_engine_error(self, fake_theia, tmp_path, capsys, monkeypatch):
        mod = fake_theia.install(
            "empty.json", ZAGWARE_CBOM_POLICY="bogus", ZAGWARE_LOCAL_SCAN="1", ZAGWARE_IAC_ENABLED="false",
            ZAGWARE_SCA_ENABLED="false", ZAGWARE_SECRETS_ENABLED="false", ZAGWARE_TELEMETRY="false")
        monkeypatch.setenv("ZAGWARE_LOCAL_PATH", str(tmp_path))
        monkeypatch.delenv("ZAGWARE_LOCAL_OUTPUT", raising=False)
        assert mod.run_local() == 0
        result = json.loads(capsys.readouterr().out)
        assert result["engines"]["cbom"].startswith("error: Invalid ZAGWARE_CBOM_POLICY='bogus'")
        assert not fake_theia.ran

    def test_not_inspected_files_are_in_the_local_result(self, fake_theia, tmp_path, capsys, monkeypatch):
        mod = fake_theia.install(
            "empty.json", ZAGWARE_LOCAL_SCAN="1", ZAGWARE_IAC_ENABLED="false",
            ZAGWARE_SCA_ENABLED="false", ZAGWARE_SECRETS_ENABLED="false", ZAGWARE_TELEMETRY="false")
        (tmp_path / "huge.py").write_bytes(b"#" * (common.MAX_FILE_BYTES + 1))
        monkeypatch.setenv("ZAGWARE_LOCAL_PATH", str(tmp_path))
        monkeypatch.delenv("ZAGWARE_LOCAL_OUTPUT", raising=False)
        assert mod.run_local() == 0
        result = json.loads(capsys.readouterr().out)
        assert result["not_inspected"]["cbom"] == [
            {"file_path": "huge.py", "reason": "too-large", "detector": "zagware:python"}]


# ── Classification additions ─────────────────────────────────────────────────

class TestClassificationAdditions:
    @pytest.mark.parametrize("parameter,expected", [
        ("256", ("acceptable", "weakened")), ("512", ("acceptable", "resistant")), ("", ("acceptable", "unknown"))])
    def test_keccak_is_rated_like_sha3(self, parameter, expected):
        assert scanner._classify("Keccak", parameter) == expected == scanner._classify("SHA-3", parameter)

    def test_keccak_has_its_own_name(self):
        assert scanner._cbom_display("Keccak", "256") == "Keccak-256"
        assert scanner._cbom_display("SHA-3", "256") == "SHA3-256"

    @pytest.mark.parametrize("curve", ["P-192", "sect163k1", "SECT163R2", "prime192v1", "brainpoolP160r1"])
    def test_curves_under_224_bits_are_broken(self, curve):
        assert scanner._classify("ECDSA", curve) == ("broken", "vulnerable")
        assert scanner._classify("ECDH", curve) == ("broken", "vulnerable")

    @pytest.mark.parametrize("curve", ["P-256", "sect233k1", "secp256k1", "brainpoolP256r1"])
    def test_larger_curves_are_acceptable(self, curve):
        assert scanner._classify("ECDSA", curve) == ("acceptable", "vulnerable")
