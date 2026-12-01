"""CBOM PR-comment section (docs/specs/cbom.md §6.3, QUAL-08 outcomes, SEC-06).

Certificate subjects and file paths in the section come from the PR's own
tree, so every cell must go through _cell: a hostile CN must not be able to
forge table rows, close the <details> block or plant an <img> beacon.
"""
from __future__ import annotations

import pytest

from conftest import load_json_fixture

HEADING = "## 🔐 Zagware CBOM — Cryptography Inventory"
CLEAN = "✅ **No new risky cryptography introduced by this PR.**"


@pytest.fixture
def cbom_on(reload_scanner):
    return reload_scanner(ZAGWARE_CBOM_ENABLED="true", ZAGWARE_MIN_SEVERITY=None)


def _head(mod):
    return mod._normalise_theia(load_json_fixture("cbom/theia-output/certs-and-config.json"))


def _finding_rows(text):
    lines = text.splitlines()
    start = lines.index("| Severity | Asset | Type | File | Line | Status |") + 2
    rows = []
    for line in lines[start:]:
        if not line.startswith("| "):
            break
        rows.append(line)
    return rows


def test_disabled_renders_nothing(default_scanner):
    head = _head(default_scanner)
    assert default_scanner.render_cbom_section(None, head, head) == ""


def test_clean_scan(cbom_on):
    resistant = cbom_on._cbom_finding(
        asset_type="algorithm", primitive="kem", family="ML-KEM", parameter="768",
        file_path="openssl.cnf", line=3, detector="theia:opensslconf", rule_id="ZCB-TLS-0002",
        evidence="openssl.cnf Groups")
    text = cbom_on.render_cbom_section([], [resistant], [])
    assert HEADING in text
    assert CLEAN in text
    assert "| Quantum-resistant | 0 | 1 | **1** |" in text
    assert "> ℹ️ 1 inventory-only asset(s)" in text
    assert "| Severity |" not in text


def test_clean_scan_with_nothing_at_all(cbom_on):
    text = cbom_on.render_cbom_section([], [], [])
    assert HEADING in text and CLEAN in text
    assert "inventory-only" not in text


def test_findings_table(cbom_on):
    head = _head(cbom_on)
    novel = cbom_on.new_cbom_findings([], head)
    text = cbom_on.render_cbom_section([], head, novel)
    assert CLEAN not in text
    assert "> ⚠️ **4 new risky crypto asset(s) introduced by this PR**" in text
    assert "<details>" in text and "</details>" in text
    rows = _finding_rows(text)
    assert len(rows) == 4
    # HIGH sorts first; the certificate's subject rides along with the asset.
    assert [r.split("|")[1].split()[-1] for r in rows] == ["HIGH", "HIGH", "LOW", "LOW"]
    assert any("`RSA-1024 (fixture-rsa1024-legacy.zagware.test)`" in r
               and "`legacy-rsa1024-sha1-cert.crt`" in r and "broken · quantum vulnerable" in r
               for r in rows)
    assert any("`TLS 1.0`" in r and "| broken |" in r for r in rows)
    assert "| Broken (classical) | 0 | 2 | **2** |" in text
    assert "| Quantum-vulnerable | 0 | 3 | **3** |" in text
    assert "ZAGWARE_CBOM_FAIL_ON" in text


def test_base_and_suppressed_assets_are_not_new(cbom_on):
    head = _head(cbom_on)
    tls = next(f for f in head if f["asset_type"] == "protocol")
    legacy = next(f for f in head if f["parameter"] == "1024")
    novel = cbom_on.new_cbom_findings([tls], head, {legacy["similarity_id"]})
    text = cbom_on.render_cbom_section([tls], head, novel, suppressed={legacy["similarity_id"]})
    assert "| Broken (classical) | 1 | 2 | **0** |" in text
    assert len(_finding_rows(text)) == 2


def test_non_collapsible_variant(cbom_on):
    head = _head(cbom_on)
    text = cbom_on.render_cbom_section([], head, cbom_on.new_cbom_findings([], head), collapsible=False)
    assert "<details>" not in text and "<summary>" not in text and "</details>" not in text
    assert "### 🔐 CBOM — 4 finding(s)" in text
    assert len(_finding_rows(text)) == 4


def test_hostile_path_and_subject_are_sanitised(cbom_on):
    evil = "x|`</details><img src=https://evil.test/b.gif>\n| 🔴 HIGH | `forged` |\r\n✅ ok"
    [finding] = cbom_on._normalise_theia({"components": [
        {"bom-ref": "s", "type": "cryptographic-asset", "name": "SHA1-RSA",
         "cryptoProperties": {"assetType": "algorithm"}},
        {"bom-ref": "a", "type": "cryptographic-asset", "name": "RSA",
         "cryptoProperties": {"assetType": "algorithm", "oid": "1.2.840.113549.1.1.1"}},
        {"bom-ref": "k", "type": "cryptographic-asset", "name": "RSA-1024",
         "cryptoProperties": {"assetType": "related-crypto-material",
                              "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": "a",
                                                                  "size": 1024}}},
        {"bom-ref": "c", "type": "cryptographic-asset", "name": evil,
         "evidence": {"occurrences": [{"location": f"certs/{evil}.pem", "line": 2}]},
         "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
             "subjectName": evil, "signatureAlgorithmRef": "s", "subjectPublicKeyRef": "k"}}},
    ]})
    for collapsible in (True, False):
        text = cbom_on.render_cbom_section([], [finding], [finding], collapsible=collapsible)
        rows = _finding_rows(text)
        assert len(rows) == 1
        row = rows[0]
        assert "<img" not in text and "</details><img" not in text
        assert "&lt;img" in row
        assert text.count("</details>") == (1 if collapsible else 0)
        assert "\\|" in row
        # Exactly the 7 real column separators remain unescaped.
        assert row.replace("\\|", "").count("|") == 7
        # Each cell's code span is intact: backticks from the input are gone.
        assert row.count("`") == 4
        assert "| 🔴 HIGH | `forged`" not in text.replace(row, "")
