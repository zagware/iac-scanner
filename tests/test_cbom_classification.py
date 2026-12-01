"""CBOM classification (docs/specs/cbom.md §5): `_classify` maps a normalised
family + parameter (+ mode) to (classical, quantum) status from the single
versioned `_CBOM_ALGO_CLASS` table, and `_cbom_severity` maps that pair to the
default-policy severity. A wrong row here silently mis-gates every user of
ZAGWARE_CBOM_FAIL_ON, so the table is pinned case by case.
"""
from __future__ import annotations

import json

import pytest

import scanner
from conftest import CBOM_FIXTURES

CLASSICAL = {"broken", "deprecated", "acceptable", "unknown"}
QUANTUM = {"vulnerable", "weakened", "resistant", "not-applicable", "unknown"}


@pytest.mark.parametrize(
    ("family", "parameter", "mode", "expected"),
    [
        # Public-key: Shor breaks all of them; SP 800-131A floor at 2048 bits.
        ("RSA", "1024", "", ("broken", "vulnerable")),
        ("RSA", "2047", "", ("broken", "vulnerable")),
        ("RSA", "2048", "", ("acceptable", "vulnerable")),
        ("RSA", "3072", "", ("acceptable", "vulnerable")),
        ("RSA", "", "", ("acceptable", "vulnerable")),
        ("DH", "1024", "", ("broken", "vulnerable")),
        ("ECDSA", "P-192", "", ("broken", "vulnerable")),
        ("ECDSA", "P-256", "", ("acceptable", "vulnerable")),
        ("EdDSA", "", "", ("acceptable", "vulnerable")),
        ("X25519", "", "", ("acceptable", "vulnerable")),
        # Post-quantum.
        ("ML-KEM", "768", "", ("acceptable", "resistant")),
        ("ML-DSA", "65", "", ("acceptable", "resistant")),
        ("Hybrid-KEM", "X25519MLKEM768", "", ("acceptable", "resistant")),
        # Symmetric and hashes: Grover halves strength.
        ("AES", "128", "", ("acceptable", "weakened")),
        ("AES", "192", "", ("acceptable", "weakened")),
        ("AES", "256", "", ("acceptable", "resistant")),
        ("AES", "", "", ("acceptable", "unknown")),
        ("SHA-2", "256", "", ("acceptable", "weakened")),
        ("SHA-2", "384", "", ("acceptable", "resistant")),
        ("SHA-2", "512", "", ("acceptable", "resistant")),
        ("SHA-3", "256", "", ("acceptable", "weakened")),
        ("SHA-3", "384", "", ("acceptable", "resistant")),
        # Collision-broken digests and retired ciphers.
        ("MD5", "", "", ("broken", "not-applicable")),
        ("SHA-1", "", "", ("broken", "not-applicable")),
        ("3DES", "", "", ("broken", "not-applicable")),
        ("DES", "", "", ("broken", "not-applicable")),
        ("RC4", "", "", ("broken", "not-applicable")),
        ("HMAC", "SHA-1", "", ("deprecated", "not-applicable")),
        ("HMAC", "SHA-256", "", ("acceptable", "resistant")),
        ("Blowfish", "", "", ("deprecated", "not-applicable")),
        # Protocols (RFC 8996, RFC 7568).
        ("TLS", "1.0", "", ("broken", "not-applicable")),
        ("TLS", "1.1", "", ("broken", "not-applicable")),
        ("TLS", "1.2", "", ("acceptable", "unknown")),
        ("TLS", "1.3", "", ("acceptable", "unknown")),
        ("SSL", "3", "", ("broken", "not-applicable")),
        # ECB leaks plaintext structure whatever the cipher; mode is case-insensitive.
        ("AES", "256", "ecb", ("broken", "resistant")),
        ("AES", "128", "ECB", ("broken", "weakened")),
        ("AES", "128", "gcm", ("acceptable", "weakened")),
        # Anything the table does not know.
        ("FrobCipher", "128", "", ("unknown", "unknown")),
        ("", "", "", ("unknown", "unknown")),
    ],
)
def test_classify(family, parameter, mode, expected):
    assert scanner._classify(family, parameter, mode) == expected


def test_classify_parameter_and_mode_are_optional():
    assert scanner._classify("MD5") == ("broken", "not-applicable")
    assert scanner._classify("RSA", "1024") == ("broken", "vulnerable")


def test_tls_version_without_a_row_is_unknown_not_acceptable():
    """No catch-all row for TLS: an unrecognised version must not read as safe."""
    assert scanner._classify("TLS", "9.9") == ("unknown", "unknown")


@pytest.mark.parametrize(
    ("classical", "quantum", "severity"),
    [
        ("broken", "vulnerable", "HIGH"),
        ("broken", "not-applicable", "HIGH"),
        ("broken", "resistant", "HIGH"),
        ("deprecated", "not-applicable", "MEDIUM"),
        ("deprecated", "vulnerable", "MEDIUM"),
        ("acceptable", "vulnerable", "LOW"),
        ("unknown", "vulnerable", "LOW"),
        ("acceptable", "weakened", "INFO"),
        ("acceptable", "unknown", "INFO"),
        ("unknown", "unknown", "INFO"),
        ("unknown", "resistant", "INFO"),
        ("acceptable", "resistant", None),
        ("acceptable", "not-applicable", None),
    ],
)
def test_cbom_severity(classical, quantum, severity):
    assert scanner._cbom_severity(classical, quantum) == severity


def test_table_uses_only_known_statuses():
    for family, rows in scanner._CBOM_ALGO_CLASS.items():
        for cond, classical, quantum in rows:
            assert classical in CLASSICAL, (family, cond)
            assert quantum in QUANTUM, (family, cond)


def test_every_primitive_is_a_cyclonedx_16_primitive():
    """_CBOM_PRIMITIVE values are written verbatim into the rebuilt CBOM's
    algorithmProperties.primitive, so each must be in the 1.6 enum."""
    schema = json.loads((CBOM_FIXTURES / "schema" / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    allowed = set(schema["definitions"]["cryptoProperties"]["properties"]["algorithmProperties"]
                  ["properties"]["primitive"]["enum"])
    assert set(scanner._CBOM_PRIMITIVE.values()) <= allowed
