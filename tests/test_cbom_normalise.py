"""CBOM normaliser (docs/specs/cbom.md §4, §6.1; spike §1.4-§1.6): theia's
CycloneDX is read through an allow-list into findings. The captured real
v1.1.2 outputs pin what Phase 1 reports; the synthetic documents pin the
defensive paths (malformed components, unsafe paths, key bytes).
"""
from __future__ import annotations

import base64
import json
import logging

import pytest

import scanner
from conftest import certificate_components, load_json_fixture, openssl_component, theia_doc


def _fixture(name):
    return load_json_fixture(f"cbom/theia-output/{name}")


def _summary(findings):
    return {(f["asset_type"], f["asset_name"], f["file_path"], f["classical_status"],
             f["quantum_status"], f["severity"]) for f in findings}


def _key_values(obj):
    """Every relatedCryptoMaterialProperties.value string in a theia document."""
    if isinstance(obj, dict):
        rcm = obj.get("relatedCryptoMaterialProperties")
        if isinstance(rcm, dict) and isinstance(rcm.get("value"), str):
            yield rcm["value"]
        for v in obj.values():
            yield from _key_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _key_values(v)


CAPTURED = {
    ("certificate", "RSA-1024", "legacy-rsa1024-sha1-cert.crt", "broken", "vulnerable", "HIGH"),
    ("certificate", "ECDSA-P-256", "p256-cert.pem", "acceptable", "vulnerable", "LOW"),
    ("certificate", "RSA-2048", "rsa2048-cert.pem", "acceptable", "vulnerable", "LOW"),
    ("protocol", "TLS 1.0", "openssl.cnf", "broken", "not-applicable", "HIGH"),
}


class TestCapturedOutput:
    def test_recommended_plugins_capture_gives_exactly_four_findings(self):
        findings = scanner._normalise_theia(_fixture("certs-and-config.json"))
        assert len(findings) == 4
        assert _summary(findings) == CAPTURED

    def test_certificate_details_are_carried(self):
        findings = {f["file_path"]: f for f in scanner._normalise_theia(_fixture("certs-and-config.json"))}
        legacy = findings["legacy-rsa1024-sha1-cert.crt"]
        assert legacy["cert"]["sig_alg"] == "SHA1-RSA"
        assert legacy["cert"]["subject_cn"] == "fixture-rsa1024-legacy.zagware.test"
        assert legacy["cert"]["not_after"] == "2126-11-07T11:59:37Z"
        assert len(legacy["cert"]["public_key_sha256"]) == 64
        assert legacy["algorithm_family"] == "RSA" and legacy["parameter"] == "1024"
        assert legacy["rule_id"] == "ZCB-CERT-0001"
        assert findings["p256-cert.pem"]["parameter"] == "P-256"  # curve read from the SPKI
        assert findings["openssl.cnf"]["rule_id"] == "ZCB-TLS-0001"

    def test_with_secrets_capture_adds_the_key_material(self):
        findings = scanner._normalise_theia(_fixture("certs-and-config.with-secrets-plugin.json"))
        assert _summary(findings) == CAPTURED | {
            ("related-crypto-material", "RSA-2048", "TEST-ONLY-rsa-private.key",
             "acceptable", "vulnerable", "LOW"),
        }
        keys = sorted((f["material_type"], f["line"]) for f in findings
                      if f["asset_type"] == "related-crypto-material")
        assert keys == [("private-key", 1), ("public-key", 1)]
        assert len({f["similarity_id"] for f in findings}) == len(findings) == 6

    @pytest.mark.parametrize("name", ["certs-and-config.json", "certs-and-config.with-secrets-plugin.json"])
    def test_no_key_bytes_survive_normalisation(self, name):
        doc = _fixture(name)
        values = list(_key_values(doc))
        assert values, "fixture should carry public-key values"
        dumped = json.dumps(scanner._normalise_theia(doc))
        for v in values:
            assert v not in dumped
            assert v[:40] not in dumped
            assert base64.b64decode(v).hex() not in dumped
        assert '"value"' not in dumped

    def test_null_components_is_an_empty_inventory(self):
        assert scanner._normalise_theia(_fixture("empty.json")) == []

    def test_missing_components_is_an_empty_inventory(self):
        assert scanner._normalise_theia({"bomFormat": "CycloneDX"}) == []

    @pytest.mark.parametrize("components", [{}, "oops", 7])
    def test_non_list_components_is_a_scan_failure(self, components):
        with pytest.raises(scanner.ScanFailure, match="NOT 'no findings'"):
            scanner._normalise_theia(theia_doc(components))


class TestDefensiveParsing:
    def test_unknown_fields_and_component_types_are_ignored(self):
        doc = _fixture("certs-and-config.json")
        doc["x-future"] = {"anything": [1, 2]}
        for c in doc["components"]:
            c["x-new-field"] = {"nested": True}
            (c.get("cryptoProperties") or {})["x-crypto"] = "?"
        doc["components"].append({"type": "library", "name": "openssl", "version": "3"})
        doc["components"].append({"type": "cryptographic-asset", "name": "mystery",
                                   "cryptoProperties": {"assetType": "something-new"}})
        assert _summary(scanner._normalise_theia(doc)) == CAPTURED

    def test_malformed_components_are_skipped_with_a_warning(self, caplog):
        doc = _fixture("certs-and-config.json")
        doc["components"] += [
            "not-an-object SECRET-MARKER",
            {"bom-ref": "bad-cert", "type": "cryptographic-asset", "name": "SECRET-MARKER",
             "evidence": {"occurrences": [{"location": "bad.pem"}]},
             "cryptoProperties": {"assetType": "certificate", "certificateProperties": ["SECRET-MARKER"]}},
            {"bom-ref": "bad-cnf", "type": "file", "name": "openssl.cnf",
             "properties": [{"name": "theia:openssl:MinProtocol", "value": "TLSv1"}],
             "evidence": ["SECRET-MARKER"]},
        ]
        with caplog.at_level(logging.WARNING, logger="zagware"):
            findings = scanner._normalise_theia(doc)
        assert _summary(findings) == CAPTURED
        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 3
        assert all("skipping malformed" in w for w in warnings)
        assert "SECRET-MARKER" not in caplog.text  # tool content is never logged

    def test_unsafe_locations_are_dropped(self):
        comp = openssl_component(
            "/etc/ssl/openssl.cnf", "../outside/openssl.cnf", "conf/../../openssl.cnf",
            "", "./conf/openssl.cnf", "C:\\ssl\\openssl.cnf",
            MinProtocol="TLSv1")
        comp["evidence"]["occurrences"] += [{"location": 7}, "bare-string", {"line": 1}]
        findings = scanner._normalise_theia(theia_doc([comp]))
        # Locations are POSIX paths: a backslash or a leading "C:" is part of a
        # Linux file name, and dropping it would hide that file's crypto.
        assert sorted(f["file_path"] for f in findings) == ["C:\\ssl\\openssl.cnf", "conf/openssl.cnf"]

    def test_bad_line_numbers_become_none(self):
        comp = openssl_component("a/openssl.cnf", "b/openssl.cnf", "c/openssl.cnf",
                                 lines=[-3, True, "7"], MinProtocol="TLSv1")
        findings = scanner._normalise_theia(theia_doc([comp]))
        assert [f["line"] for f in findings] == [None, None, None]

    def test_sha1_signature_makes_an_otherwise_acceptable_certificate_broken(self):
        spki = base64.b64encode(b"rsa-2048-spki").decode()
        doc = theia_doc(certificate_components("c", "legacy.pem", spki=spki, sig="SHA1-RSA"))
        [finding] = scanner._normalise_theia(doc)
        assert finding["asset_name"] == "RSA-2048"
        assert (finding["classical_status"], finding["quantum_status"], finding["severity"]) == (
            "broken", "vulnerable", "HIGH")

    def test_md5_signature_and_sha256_signature(self):
        spki = base64.b64encode(b"k").decode()
        [md5] = scanner._normalise_theia(theia_doc(certificate_components("c", "a.pem", spki=spki, sig="MD5-RSA")))
        [sha256] = scanner._normalise_theia(theia_doc(certificate_components("c", "a.pem", spki=spki)))
        assert md5["classical_status"] == "broken"
        assert sha256["classical_status"] == "acceptable"

    def test_certificate_signature_and_key_are_not_reported_twice(self):
        spki = base64.b64encode(b"k").decode()
        findings = scanner._normalise_theia(theia_doc(certificate_components("c", "a.pem", spki=spki)))
        assert [f["asset_type"] for f in findings] == ["certificate"]


class TestOpensslConf:
    def test_hybrid_group_makes_modern_tls_quantum_resistant(self):
        doc = theia_doc([openssl_component("openssl.cnf", MinProtocol="TLSv1.2", MaxProtocol="TLSv1.3",
                                           Groups="X25519MLKEM768:MLKEM768")])
        by_name = {f["asset_name"]: f for f in scanner._normalise_theia(doc)}
        assert set(by_name) == {"TLS 1.2", "TLS 1.3", "X25519MLKEM768", "ML-KEM-768"}
        for proto in ("TLS 1.2", "TLS 1.3"):
            assert (by_name[proto]["classical_status"], by_name[proto]["quantum_status"]) == (
                "acceptable", "resistant")
            assert by_name[proto]["severity"] is None
        assert by_name["X25519MLKEM768"]["algorithm_family"] == "Hybrid-KEM"
        assert by_name["X25519MLKEM768"]["primitive"] == "kem"
        assert by_name["ML-KEM-768"]["algorithm_family"] == "ML-KEM"
        assert by_name["ML-KEM-768"]["quantum_status"] == "resistant"

    def test_classical_groups_make_modern_tls_quantum_vulnerable(self):
        doc = theia_doc([openssl_component("openssl.cnf", MinProtocol="TLSv1.2", Groups="X25519:P-256")])
        by_name = {f["asset_name"]: f for f in scanner._normalise_theia(doc)}
        assert by_name["TLS 1.2"]["quantum_status"] == "vulnerable"
        assert by_name["TLS 1.2"]["severity"] == "LOW"
        assert by_name["ECDH-P-256"]["quantum_status"] == "vulnerable"
        assert "X25519" in by_name

    def test_no_groups_leaves_modern_tls_unknown(self):
        [tls] = scanner._normalise_theia(theia_doc([openssl_component("openssl.cnf", MinProtocol="TLSv1.2")]))
        assert (tls["quantum_status"], tls["severity"]) == ("unknown", "INFO")

    def test_groups_do_not_rescue_a_broken_protocol(self):
        doc = theia_doc([openssl_component("openssl.cnf", MinProtocol="TLSv1", Groups="X25519MLKEM768")])
        tls = next(f for f in scanner._normalise_theia(doc) if f["asset_type"] == "protocol")
        assert (tls["classical_status"], tls["severity"]) == ("broken", "HIGH")

    def test_default_md_md5_is_a_broken_hash(self):
        [md] = scanner._normalise_theia(theia_doc([openssl_component("conf/openssl.cnf", default_md="md5")]))
        assert (md["asset_type"], md["asset_name"], md["primitive"]) == ("algorithm", "MD5", "hash")
        assert (md["classical_status"], md["severity"], md["rule_id"]) == ("broken", "HIGH", "ZCB-CFG-0001")

    def test_default_md_sha384_is_inventory_only(self):
        [md] = scanner._normalise_theia(theia_doc([openssl_component("openssl.cnf", default_md="sha384")]))
        assert md["asset_name"] == "SHA-384"
        assert md["severity"] is None

    @pytest.mark.parametrize(("value", "name"), [("TLSv1", "TLS 1.0"), ("TLSv1.1", "TLS 1.1"),
                                                 ("SSLv3", "SSL 3"), ("DTLSv1.2", "DTLS 1.2")])
    def test_protocol_spellings(self, value, name):
        [f] = scanner._normalise_theia(theia_doc([openssl_component("openssl.cnf", MinProtocol=value)]))
        assert f["asset_name"] == name

    def test_unparseable_protocol_value_is_ignored(self):
        assert scanner._normalise_theia(theia_doc([openssl_component("openssl.cnf", MinProtocol="None")])) == []
