"""CBOM fingerprints (docs/specs/cbom.md §4): similarity_id is what base/head
diffing and /zagware suppress key on. It must survive a line shift and the
base/head clones living in different tmp dirs, and must still tell apart two
assets that only differ by file or by which certificate it is.
"""
from __future__ import annotations

import base64

import pytest

import scanner
from conftest import (CBOM_FIXTURES, FAKE_GO_STATS_SH, certificate_components, copy_theia_tree,
                      load_json_fixture, openssl_component, real_theia_bin, theia_doc)

SPKI_A = base64.b64encode(b"\x30\x82spki-A" + bytes(range(40))).decode()
SPKI_B = base64.b64encode(b"\x30\x82spki-B" + bytes(range(40))).decode()


def _ids(findings):
    return {f["similarity_id"] for f in findings}


def test_line_shift_keeps_the_id():
    before = scanner._normalise_theia(theia_doc([openssl_component("conf/openssl.cnf", lines=[3],
                                                                   MinProtocol="TLSv1")]))
    after = scanner._normalise_theia(theia_doc([openssl_component("conf/openssl.cnf", lines=[40],
                                                                  MinProtocol="TLSv1")]))
    assert [f["line"] for f in before] == [3]
    assert [f["line"] for f in after] == [40]
    assert _ids(before) == _ids(after)


def test_different_file_gives_a_different_id():
    a = scanner._normalise_theia(theia_doc([openssl_component("a/openssl.cnf", MinProtocol="TLSv1")]))
    b = scanner._normalise_theia(theia_doc([openssl_component("b/openssl.cnf", MinProtocol="TLSv1")]))
    assert len(a) == len(b) == 1
    assert _ids(a).isdisjoint(_ids(b))


def test_two_certificates_in_one_file_get_distinct_ids():
    """A CA bundle holds many certificates of the same algorithm and size in
    one file; without the public-key hash in the fingerprint they would
    collapse into one finding and suppressing one would suppress all."""
    doc = theia_doc(certificate_components("one", "bundle.pem", spki=SPKI_A, subject="one.test")
                    + certificate_components("two", "bundle.pem", spki=SPKI_B, subject="two.test"))
    findings = scanner._normalise_theia(doc)
    assert [f["asset_name"] for f in findings] == ["RSA-2048", "RSA-2048"]
    assert len(_ids(findings)) == 2


def test_same_certificate_renewed_gets_a_new_id():
    """Same key, new expiry = a different certificate."""
    old = scanner._normalise_theia(theia_doc(certificate_components(
        "c", "tls.pem", spki=SPKI_A, not_after="2027-01-01T00:00:00Z")))
    new = scanner._normalise_theia(theia_doc(certificate_components(
        "c", "tls.pem", spki=SPKI_A, not_after="2028-01-01T00:00:00Z")))
    assert _ids(old).isdisjoint(_ids(new))


def test_theia_bom_refs_do_not_leak_into_ids():
    """Theia mints random UUID bom-refs per run; the same tree scanned twice
    must produce the same ids."""
    doc = load_json_fixture("cbom/theia-output/certs-and-config.json")
    first = scanner._normalise_theia(doc)
    for c in doc["components"]:
        c["bom-ref"] = "renamed-" + c["bom-ref"]
    for c in doc["components"]:
        props = (c.get("cryptoProperties") or {}).get("certificateProperties") or {}
        for key in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
            if key in props:
                props[key] = "renamed-" + props[key]
        rcm = (c.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties") or {}
        if "algorithmRef" in rcm:
            rcm["algorithmRef"] = "renamed-" + rcm["algorithmRef"]
    assert _ids(scanner._normalise_theia(doc)) == _ids(first)


def _scan_two_copies(tmp_path, mod):
    base = tmp_path / "base-clone" / "repo"
    head = tmp_path / "elsewhere" / "head-clone"
    for dest in (base, head):
        copy_theia_tree(dest)
    (tmp_path / "t-base").mkdir()
    (tmp_path / "t-head").mkdir()
    return (mod.run_cbom_scan(str(base), str(tmp_path / "t-base"), "base"),
            mod.run_cbom_scan(str(head), str(tmp_path / "t-head"), "head"))


def test_base_and_head_in_different_tmp_dirs_share_ids(tmp_path, fake_theia):
    mod = fake_theia.install("certs-and-config.json")
    base, head = _scan_two_copies(tmp_path, mod)
    assert len(base) == 4
    assert _ids(base) == _ids(head)
    assert all(not f["file_path"].startswith("/") for f in head)


@pytest.mark.integration
@pytest.mark.skipif(real_theia_bin() is None,
                    reason="no real cbomkit-theia (set ZAGWARE_TEST_THEIA_BIN)")
def test_real_theia_base_and_head_share_ids(tmp_path, reload_scanner):
    go = tmp_path / "zagware-cryptoscan-go"  # theia under test; Go detector reports nothing
    go.write_text(f"#!/bin/sh\n{FAKE_GO_STATS_SH}\nprintf '[]'\n", encoding="utf-8")
    go.chmod(0o755)
    mod = reload_scanner(ZAGWARE_CBOM_ENABLED="true", _ZAGWARE_THEIA_BIN=real_theia_bin(),
                         _ZAGWARE_CRYPTOSCAN_GO_BIN=str(go),
                         ZAGWARE_EXCLUDE_PATHS=None, ZAGWARE_MIN_SEVERITY=None)
    base, head = _scan_two_copies(tmp_path, mod)
    assert base, "real theia found nothing in the certs-and-config fixture"
    assert _ids(base) == _ids(head)
    assert {f["file_path"] for f in base} <= {p.name for p in (CBOM_FIXTURES / "certs-and-config").iterdir()}
