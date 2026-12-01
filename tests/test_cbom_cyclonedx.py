"""The rebuilt CBOM document (docs/specs/cbom.md §4, §6.1): valid CycloneDX
1.6 (theia's own output claims 1.7 features and random bom-refs, which is why
it is never passed through), deterministic, one component per asset with
every location as an occurrence, and no key bytes.

Validated against the CycloneDX 1.6 schema vendored in
tests/fixtures/cbom/schema/ (see the README there); $refs resolve locally.
"""
from __future__ import annotations

import json

import pytest

import scanner
from conftest import CBOM_FIXTURES, load_json_fixture, openssl_component, theia_doc

jsonschema = pytest.importorskip("jsonschema")
referencing = pytest.importorskip("referencing")

SCHEMA_DIR = CBOM_FIXTURES / "schema"
META = {"repo": "acme/widgets", "branch": "feature/x"}


@pytest.fixture(scope="module")
def validator():
    resources = []
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        schema = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
        resources.append((schema["$id"], referencing.Resource.from_contents(
            schema, default_specification=referencing.jsonschema.DRAFT7)))
    registry = referencing.Registry().with_resources(resources)
    root = json.loads((SCHEMA_DIR / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    cls = jsonschema.validators.validator_for(root)
    cls.check_schema(root)
    return cls(root, registry=registry)


def _all_findings():
    """Every asset type the builder handles: certificates, protocol, key
    material (the with-secrets capture), and algorithms from openssl.cnf."""
    findings = scanner._normalise_theia(load_json_fixture("cbom/theia-output/certs-and-config.with-secrets-plugin.json"))
    findings += scanner._normalise_theia(theia_doc([openssl_component(
        "conf/openssl.cnf", lines=[12], MinProtocol="TLSv1.2", MaxProtocol="DTLSv1.2",
        Groups="X25519MLKEM768:MLKEM768:P-256:ffdhe2048", default_md="md5")]))
    return findings


def _key_values(obj):
    if isinstance(obj, dict):
        rcm = obj.get("relatedCryptoMaterialProperties")
        if isinstance(rcm, dict) and isinstance(rcm.get("value"), str):
            yield rcm["value"]
        for v in obj.values():
            yield from _key_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _key_values(v)


def test_document_validates_against_cyclonedx_16(validator):
    doc = scanner.build_cbom_document(_all_findings(), META)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))
    assert not errors, "\n".join(f"{list(e.absolute_path)}: {e.message}" for e in errors[:10])
    assert doc["specVersion"] == "1.6"
    assert doc["metadata"]["component"] == {"type": "application", "bom-ref": "scan-target",
                                            "name": "acme/widgets", "version": "feature/x"}


def test_empty_document_validates(validator):
    doc = scanner.build_cbom_document([], {})
    assert not list(validator.iter_errors(doc))
    assert doc["components"] == []


def test_component_shapes(validator):
    doc = scanner.build_cbom_document(_all_findings(), META)
    comps = {c["bom-ref"]: c for c in doc["components"]}
    assert len(comps) == len(doc["components"])  # bom-refs unique
    asset_types = {c["cryptoProperties"]["assetType"] for c in comps.values()}
    assert asset_types == {"certificate", "algorithm", "protocol", "related-crypto-material"}
    # Every internal reference points at a component that exists.
    for c in comps.values():
        cp = c["cryptoProperties"]
        for ref in (cp.get("certificateProperties", {}).get("signatureAlgorithmRef"),
                    cp.get("certificateProperties", {}).get("subjectPublicKeyRef"),
                    cp.get("relatedCryptoMaterialProperties", {}).get("algorithmRef")):
            if ref is not None:
                assert ref in comps, ref
    legacy = next(c for c in comps.values() if c["name"] == "fixture-rsa1024-legacy.zagware.test")
    props = {p["name"]: p["value"] for p in legacy["properties"]}
    assert props == {"zagware:classical-status": "broken", "zagware:quantum-status": "vulnerable",
                     "zagware:severity": "HIGH"}
    assert legacy["evidence"]["occurrences"] == [{"location": "legacy-rsa1024-sha1-cert.crt"}]
    assert comps[legacy["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]]["name"] == "SHA1-RSA"
    tls = next(c for c in comps.values()
               if c["cryptoProperties"]["assetType"] == "protocol" and c["name"] == "TLS 1.2")
    assert tls["cryptoProperties"]["protocolProperties"] == {"type": "tls", "version": "1.2"}
    p256 = next(c for c in comps.values() if c["name"] == "ECDH-P-256")
    assert p256["cryptoProperties"]["algorithmProperties"]["curve"] == "P-256"
    mlkem = next(c for c in comps.values() if c["name"] == "ML-KEM-768")
    assert mlkem["cryptoProperties"]["algorithmProperties"] == {"primitive": "kem", "parameterSetIdentifier": "768"}
    assert not any(p["name"] == "zagware:severity" for p in mlkem["properties"])  # inventory only


def test_same_protocol_with_different_quantum_status_stays_two_components():
    """TLS 1.2 pinned to a hybrid ML-KEM group in one file and unpinned in
    another are different assets: one shared component would carry whichever
    status came first."""
    def tls12(path, quantum):
        return scanner._cbom_finding(
            asset_type="protocol", primitive="other", family="TLS", parameter="1.2",
            file_path=path, line=None, detector="theia:opensslconf", rule_id="ZCB-TLS-0001",
            evidence="openssl.cnf MinProtocol", quantum=quantum)
    doc = scanner.build_cbom_document(
        [tls12("a/openssl.cnf", "resistant"), tls12("b/openssl.cnf", "unknown")], META)
    protocols = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "protocol"]
    by_location = {c["evidence"]["occurrences"][0]["location"]:
                   {p["name"]: p["value"] for p in c["properties"]}["zagware:quantum-status"]
                   for c in protocols}
    assert by_location == {"a/openssl.cnf": "resistant", "b/openssl.cnf": "unknown"}


def test_bom_refs_and_serial_are_deterministic():
    findings = _all_findings()
    first = scanner.build_cbom_document(findings, META)
    second = scanner.build_cbom_document(list(reversed(_all_findings())), META)
    assert first["serialNumber"] == second["serialNumber"]
    assert first["serialNumber"].startswith("urn:uuid:")
    assert first["components"] == second["components"]
    other = scanner.build_cbom_document(findings, {"repo": "acme/other", "branch": "feature/x"})
    assert other["serialNumber"] != first["serialNumber"]
    fewer = scanner.build_cbom_document(findings[1:], META)
    assert fewer["serialNumber"] != first["serialNumber"]


def test_same_asset_in_two_files_is_one_component_with_two_occurrences():
    findings = scanner._normalise_theia(theia_doc([openssl_component(
        "a/openssl.cnf", "b/openssl.cnf", lines=[4, 9], MinProtocol="TLSv1", default_md="md5")]))
    assert len(findings) == 4  # TLS 1.0 and MD5, once per file
    doc = scanner.build_cbom_document(findings, META)
    assert [c["name"] for c in doc["components"]].count("TLS 1.0") == 1
    assert [c["name"] for c in doc["components"]].count("MD5") == 1
    for comp in doc["components"]:
        assert comp["evidence"]["occurrences"] == [{"location": "a/openssl.cnf", "line": 4},
                                                   {"location": "b/openssl.cnf", "line": 9}]


def test_no_component_carries_key_bytes():
    source = load_json_fixture("cbom/theia-output/certs-and-config.with-secrets-plugin.json")
    values = list(_key_values(source))
    assert values
    doc = scanner.build_cbom_document(_all_findings(), META)
    for comp in doc["components"]:
        rcm = comp["cryptoProperties"].get("relatedCryptoMaterialProperties")
        if rcm is not None:
            assert "value" not in rcm
    dumped = json.dumps(doc)
    for v in values:
        assert v not in dumped
