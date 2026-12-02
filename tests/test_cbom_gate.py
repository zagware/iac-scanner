"""CBOM gating (docs/specs/cbom.md §5, D1): ZAGWARE_CBOM_FAIL_ON is the only
CBOM gate, defaults to `none`, and a typo in it must stop the run rather than
silently leave the gate open. new_cbom_findings decides what counts as "new".
"""
from __future__ import annotations

import pytest


def _findings(mod):
    common = {"line": 1, "detector": "test", "rule_id": "T", "evidence": "test"}
    broken = mod._cbom_finding(asset_type="protocol", primitive="other", family="TLS", parameter="1.0",
                               file_path="openssl.cnf", **common)
    vulnerable = mod._cbom_finding(asset_type="certificate", primitive="signature", family="RSA",
                                   parameter="2048", file_path="tls.pem", **common)
    weakened = mod._cbom_finding(asset_type="algorithm", primitive="block-cipher", family="AES",
                                 parameter="128", file_path="crypto.cfg", **common)
    assert (broken["severity"], vulnerable["severity"], weakened["severity"]) == ("HIGH", "LOW", "INFO")
    return {"broken": broken, "vulnerable": vulnerable, "weakened": weakened}


@pytest.mark.parametrize(
    ("fail_on", "blocking"),
    [
        (None, set()),
        ("none", set()),
        ("broken", {"broken"}),
        ("BROKEN", {"broken"}),
        ("vulnerable", {"broken", "vulnerable"}),
        (" Vulnerable ", {"broken", "vulnerable"}),
    ],
)
def test_gate_matrix(reload_scanner, fail_on, blocking):
    mod = reload_scanner(ZAGWARE_CBOM_ENABLED="true", ZAGWARE_CBOM_FAIL_ON=fail_on)
    findings = _findings(mod)
    for kind, finding in findings.items():
        assert bool(mod._cbom_gate([finding])) == (kind in blocking), kind
    gated = mod._cbom_gate(list(findings.values()))
    assert {k for k, f in findings.items() if f in gated} == blocking
    assert mod._cbom_gate([]) == []


def test_broken_but_quantum_resistant_still_gates_on_broken(reload_scanner):
    mod = reload_scanner(ZAGWARE_CBOM_FAIL_ON="broken")
    ecb = mod._cbom_finding(asset_type="algorithm", primitive="block-cipher", family="AES", parameter="256",
                            mode="ecb", file_path="a.cfg", line=None, detector="t", rule_id="T", evidence="e")
    assert ecb["quantum_status"] == "resistant"
    assert mod._cbom_gate([ecb]) == [ecb]


@pytest.mark.parametrize(
    ("env", "fragment", "choices"),
    [
        ({"ZAGWARE_CBOM_FAIL_ON": "sometimes"}, "Invalid ZAGWARE_CBOM_FAIL_ON='sometimes'", "none, broken, vulnerable"),
        ({"ZAGWARE_CBOM_FAIL_ON": "high"}, "Invalid ZAGWARE_CBOM_FAIL_ON='high'", "none, broken, vulnerable"),
        ({"ZAGWARE_CBOM_POLICY": "strict"}, "Invalid ZAGWARE_CBOM_POLICY='strict'", "default, pqc-strict, cnsa2"),
        ({"ZAGWARE_CBOM_POLICY": "cnsa"}, "Invalid ZAGWARE_CBOM_POLICY='cnsa'", "default, pqc-strict, cnsa2"),
    ],
)
def test_config_error_for_invalid_values(reload_scanner, env, fragment, choices):
    mod = reload_scanner(**{"ZAGWARE_CBOM_FAIL_ON": None, "ZAGWARE_CBOM_POLICY": None, **env})
    error = mod._cbom_config_error()
    assert error and fragment in error
    # The message lists the valid choices so the fix is obvious.
    assert error.endswith(choices)


@pytest.mark.parametrize("env", [
    {},
    {"ZAGWARE_CBOM_FAIL_ON": "vulnerable", "ZAGWARE_CBOM_POLICY": "DEFAULT"},
    {"ZAGWARE_CBOM_FAIL_ON": "", "ZAGWARE_CBOM_POLICY": ""},
    {"ZAGWARE_CBOM_POLICY": "pqc-strict"},
    {"ZAGWARE_CBOM_POLICY": "CNSA2"},
])
def test_config_error_none_for_valid_values(reload_scanner, env):
    mod = reload_scanner(**{"ZAGWARE_CBOM_FAIL_ON": None, "ZAGWARE_CBOM_POLICY": None, **env})
    assert mod._cbom_config_error() is None


def test_default_gate_is_none(default_scanner):
    assert default_scanner._CBOM_FAIL_ON == "none"
    assert default_scanner._cbom_gate(list(_findings(default_scanner).values())) == []


class TestNewCbomFindings:
    def test_min_severity_medium_drops_low_and_info(self, reload_scanner):
        mod = reload_scanner(ZAGWARE_MIN_SEVERITY="MEDIUM")
        f = _findings(mod)
        assert mod.new_cbom_findings([], list(f.values())) == [f["broken"]]

    def test_no_min_severity_keeps_info(self, default_scanner):
        f = _findings(default_scanner)
        assert default_scanner.new_cbom_findings(None, list(f.values())) == list(f.values())

    def test_inventory_only_assets_are_never_findings(self, default_scanner):
        resistant = default_scanner._cbom_finding(
            asset_type="algorithm", primitive="kem", family="ML-KEM", parameter="768",
            file_path="openssl.cnf", line=None, detector="t", rule_id="T", evidence="e")
        assert resistant["severity"] is None
        assert default_scanner.new_cbom_findings([], [resistant]) == []

    def test_base_present_and_suppressed_ids_are_excluded(self, default_scanner):
        f = _findings(default_scanner)
        head = list(f.values())
        novel = default_scanner.new_cbom_findings([f["broken"]], head, {f["weakened"]["similarity_id"]})
        assert novel == [f["vulnerable"]]

    def test_base_match_is_by_id_not_by_line(self, default_scanner):
        f = _findings(default_scanner)
        moved = {**f["broken"], "line": 99}
        assert default_scanner.new_cbom_findings([f["broken"]], [moved]) == []

    def test_disabled_or_missing_head(self, default_scanner):
        assert default_scanner.new_cbom_findings(None, None) == []
