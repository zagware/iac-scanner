"""CBOM Phase 4 policy (docs/specs/cbom.md §5, §7 Phase 4 items 7–8): the
pqc-strict and cnsa2 profiles, per-repo .zagware/cbom-policy.yaml overrides,
and the context heuristic's non-security MD5/SHA-1 downgrade — how each
changes severity, the merge, the gate and the comment."""
from __future__ import annotations

import os

import pytest


def _det(**over):
    d = {"asset_type": "algorithm", "primitive": "hash", "family": "MD5", "parameter": "",
         "mode": "", "oid": "", "file_path": "app/etag.py", "line": 3, "rule_id": "ZCB-PY-0001",
         "evidence": "hashlib.md5", "detector": "zagware:python"}
    d.update(over)
    return d


def _scan(mod, tmp_path, detections, policy=None):
    """run_cbom_scan over a fake detector reporting *detections*."""
    mod._CBOM_DETECTORS = [("fake", lambda path, tmp, label: [
        f for f in map(mod._cbom_from_detection, detections) if f])]
    tree = tmp_path / "repo"
    tree.mkdir(exist_ok=True)
    return mod.run_cbom_scan(str(tree), str(tmp_path), "pr", owned_clone=False, policy=policy)


@pytest.fixture
def cbom(reload_scanner):
    def _load(**env):
        return reload_scanner(**{"ZAGWARE_CBOM_ENABLED": "true", "ZAGWARE_CBOM_POLICY": None,
                                 "ZAGWARE_CBOM_FAIL_ON": None, "ZAGWARE_MIN_SEVERITY": None, **env})
    return _load


class TestProfiles:
    @pytest.mark.parametrize(("policy", "expected"), [
        (None,         {"broken": "HIGH", "deprecated": "MEDIUM", "vulnerable": "LOW", "weakened": "INFO", "resistant": None}),
        ("pqc-strict", {"broken": "HIGH", "deprecated": "MEDIUM", "vulnerable": "MEDIUM", "weakened": "LOW", "resistant": None}),
        ("cnsa2",      {"broken": "HIGH", "deprecated": "MEDIUM", "vulnerable": "HIGH", "weakened": "MEDIUM", "resistant": None}),
    ])
    def test_severity_by_profile(self, cbom, policy, expected):
        mod = cbom(ZAGWARE_CBOM_POLICY=policy)
        cases = {"broken": ("MD5", ""), "deprecated": ("RIPEMD-160", ""), "vulnerable": ("RSA", "3072"),
                 "weakened": ("AES", "128"), "resistant": ("AES", "256")}
        got = {k: mod._cbom_severity(*mod._classify(f, p)) for k, (f, p) in cases.items()}
        assert got == expected

    def test_unknown_stays_info_under_every_profile(self, cbom):
        for policy in ("default", "pqc-strict", "cnsa2"):
            assert cbom(ZAGWARE_CBOM_POLICY=policy)._cbom_severity("unknown", "unknown") == "INFO"

    def test_profile_is_stated_in_the_comment(self, cbom):
        mod = cbom(ZAGWARE_CBOM_POLICY="cnsa2")
        assert "Policy: `cnsa2`" in mod.render_cbom_section([], [], [])
        assert "Policy:" not in cbom().render_cbom_section([], [], [])


class TestPolicyFile:
    def test_parses_overrides(self, default_scanner):
        text = ("# repo policy\noverrides:\n  md5: info   # ETags only\n  'SHA-1': \"none\"\n"
                "  RSA: High\n\n")
        assert default_scanner._parse_cbom_policy(text) == {"MD5": "INFO", "SHA-1": None, "RSA": "HIGH"}

    @pytest.mark.parametrize(("text", "fragment"), [
        ("overrides:\n  MD6: INFO\n", "unknown algorithm family"),
        ("overrides:\n  MD5: CRITICAL\n", "severity must be one of"),
        ("profile: cnsa2\n", "only `overrides:`"),
        ("  MD5: INFO\n", "outside `overrides:`"),
        ("overrides:\n  MD5\n", "expected `key: value`"),
    ])
    def test_mistakes_are_configuration_errors(self, default_scanner, text, fragment):
        with pytest.raises(default_scanner.ScanFailure, match=fragment):
            default_scanner._parse_cbom_policy(text)

    def test_absent_file_is_no_policy(self, default_scanner, tmp_path):
        assert default_scanner.load_cbom_policy(str(tmp_path)) == {}

    @pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
    def test_symlinked_file_is_a_configuration_error(self, default_scanner, tmp_path):
        outside = tmp_path / "outside.yaml"
        outside.write_text("overrides:\n  MD5: none\n")
        repo = tmp_path / "repo"
        (repo / ".zagware").mkdir(parents=True)
        os.symlink(outside, repo / ".zagware" / "cbom-policy.yaml")
        # Never followed, and never silently ignored: the repo asked for a policy.
        with pytest.raises(default_scanner.ScanFailure, match="could not be read"):
            default_scanner.load_cbom_policy(str(repo))


class TestOverridesInAScan:
    def test_override_sets_severity_and_is_marked(self, cbom, tmp_path):
        mod = cbom()
        f, = _scan(mod, tmp_path, [_det()], policy={"MD5": "LOW"})
        assert (f["severity"], f["policy_override"], f["classical_status"]) == ("LOW", "LOW", "broken")

    def test_none_makes_an_asset_inventory_only(self, cbom, tmp_path):
        mod = cbom()
        head = _scan(mod, tmp_path, [_det()], policy={"MD5": None})
        assert head[0]["severity"] is None and head[0]["policy_override"] == "none"
        assert mod.new_cbom_findings([], head) == []
        comment = mod.render_cbom_section([], head, [], policy={"MD5": None})
        assert "`MD5` → none" in comment
        assert "inventory-only" not in comment  # an overridden MD5 is not "acceptable and resistant"

    def test_override_applies_to_base_and_head_alike(self, cbom, tmp_path):
        mod = cbom()
        base = _scan(mod, tmp_path, [_det()], policy={"MD5": "INFO"})
        head = _scan(mod, tmp_path, [_det()], policy={"MD5": "INFO"})
        assert mod.new_cbom_findings(base, head) == []


class TestContextHeuristic:
    def test_only_md5_and_sha1_digests_carry_context(self, default_scanner):
        ok = default_scanner._cbom_from_detection(_det(context="non-security"))
        hmac = default_scanner._cbom_from_detection(_det(context="non-security", primitive="mac",
                                                         family="HMAC", parameter="MD5"))
        sha256 = default_scanner._cbom_from_detection(_det(context="non-security", family="SHA-2",
                                                           parameter="256"))
        bogus = default_scanner._cbom_from_detection(_det(context="trusted"))
        assert ok["context"] == "non-security"
        assert all("context" not in f for f in (hmac, sha256, bogus))

    def test_context_is_not_part_of_the_identity(self, default_scanner):
        a = default_scanner._cbom_from_detection(_det(context="non-security"))
        b = default_scanner._cbom_from_detection(_det())
        assert a["similarity_id"] == b["similarity_id"]

    def test_non_security_use_is_info_and_never_gates(self, cbom, tmp_path):
        mod = cbom(ZAGWARE_CBOM_FAIL_ON="broken")
        f, = _scan(mod, tmp_path, [_det(context="non-security")])
        assert (f["severity"], f["classical_status"]) == ("INFO", "broken")
        assert mod._cbom_gate([f]) == []
        status = mod.render_cbom_section([], [f], [f])
        assert "likely non-security use (heuristic)" in status

    def test_one_security_use_in_the_file_keeps_it_high(self, cbom, tmp_path):
        mod = cbom(ZAGWARE_CBOM_FAIL_ON="broken")
        for order in ([_det(context="non-security", line=3), _det(line=9)],
                      [_det(line=9), _det(context="non-security", line=3)]):
            f, = _scan(mod, tmp_path, order)
            assert (f["severity"], f["line"], "context" in f) == ("HIGH", 3, False)
            assert mod._cbom_gate([f]) == [f]

    def test_repo_override_wins_over_the_heuristic(self, cbom, tmp_path):
        mod = cbom()
        f, = _scan(mod, tmp_path, [_det(context="non-security")], policy={"MD5": "HIGH"})
        assert f["severity"] == "HIGH"
