"""No private-key material in any CBOM output (docs/specs/cbom.md §6.1, spike
§1.5). Theia's `secrets` plugin reports private keys, and every key it sees
comes with a derived public key whose base64 SPKI rides in `value`. The
scanner must emit none of it: not on the local-mode stdout contract, not in
the log, not in any artifact file, not in the platform upload.

The forbidden strings are derived from the fixture key itself with a minimal
DER walker: the private integers d, p, q, dP, dQ, qInv (hex, base64, decimal)
plus every 24-char window of the PEM body past the public modulus/exponent.
The modulus region legitimately matches the public key and is not checked.
"""
from __future__ import annotations

import base64
import json
import logging
import shutil
from pathlib import Path

import pytest

from conftest import CBOM_FIXTURES, real_theia_bin

pytestmark = pytest.mark.integration

KEY_FILE = CBOM_FIXTURES / "certs-and-config" / "TEST-ONLY-rsa-private.key"
WINDOW = 24


def _der_length(der: bytes, i: int) -> tuple[int, int]:
    """(content start, content length) for the length octets at *i*."""
    first = der[i]
    if first < 0x80:
        return i + 1, first
    n = first & 0x7F
    return i + 1 + n, int.from_bytes(der[i + 1:i + 1 + n], "big")


def _rsa_private_key():
    """(PEM body base64 text, [(name, start, end, int)]) for the PKCS#1 key."""
    text = KEY_FILE.read_text(encoding="ascii")
    body_lines = text.split("-----BEGIN RSA PRIVATE KEY-----", 1)[1].split("-----END RSA PRIVATE KEY-----", 1)[0]
    body = "".join(body_lines.split())
    der = base64.b64decode(body)
    assert der[0] == 0x30, "not a DER SEQUENCE"
    i, seq_len = _der_length(der, 1)
    assert i + seq_len == len(der)
    names = ("version", "n", "e", "d", "p", "q", "dP", "dQ", "qInv")
    fields = []
    while i < len(der):
        assert der[i] == 0x02, "expected INTEGER"
        start, length = _der_length(der, i + 1)
        fields.append((names[len(fields)], start, start + length,
                       int.from_bytes(der[start:start + length], "big")))
        i = start + length
    assert [f[0] for f in fields] == list(names)
    return body, fields


def _forbidden() -> dict[str, str]:
    body, fields = _rsa_private_key()
    out: dict[str, str] = {}
    for name, _start, _end, value in fields[3:]:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        hx = raw.hex()
        out[f"{name} hex"] = hx
        out[f"{name} HEX"] = hx.upper()
        out[f"{name} hex head"] = hx[:32]
        out[f"{name} base64"] = base64.b64encode(raw).decode()[:WINDOW]
        out[f"{name} base64url"] = base64.urlsafe_b64encode(raw).decode()[:WINDOW]
        out[f"{name} decimal"] = str(value)[:40]
    # The PEM body past the public part (end of e), aligned to a base64 group
    # so every window encodes private bytes only.
    public_end = fields[2][2]
    first_private_char = -(-public_end // 3) * 4
    assert first_private_char < len(body) - WINDOW
    for i in range(first_private_char, len(body) - WINDOW + 1):
        out[f"pem body window @{i}"] = body[i:i + WINDOW]
    return out


FORBIDDEN = _forbidden()


def _assert_clean(label: str, text: str) -> None:
    hits = [name for name, needle in FORBIDDEN.items() if needle in text]
    assert not hits, f"{label} leaks private key material: {hits[:5]}"
    assert "PRIVATE KEY-----" not in text, label


def _value_paths(obj, path="$", in_properties=False):
    """JSON paths of `value` keys, except CycloneDX name/value `properties`."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "value" and not in_properties:
                yield f"{path}.value"
            yield from _value_paths(v, f"{path}.{k}", k == "properties")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _value_paths(v, f"{path}[{i}]", in_properties)


def test_forbidden_set_is_real():
    """Guard the guard: the walker found 2048-bit material and the fixture's
    PEM body really contains the windows we search for."""
    body, fields = _rsa_private_key()
    assert fields[1][3].bit_length() == 2048
    assert fields[4][3] * fields[5][3] == fields[1][3]  # p * q == n
    assert sum(1 for k in FORBIDDEN if k.startswith("pem body window")) > 900
    assert all(FORBIDDEN[k] in body for k in FORBIDDEN if k.startswith("pem body window"))


def test_the_with_secrets_capture_only_shares_the_modulus():
    """The input the fake theia replays does contain public material from this
    key, but none of the private material: the test below is meaningful."""
    raw = (CBOM_FIXTURES / "theia-output" / "certs-and-config.with-secrets-plugin.json").read_text()
    _assert_clean("theia capture", raw)
    body, _ = _rsa_private_key()
    assert body[12:12 + WINDOW] in raw  # the modulus really is in `value`


def _run_everything(mod, repo: Path, tmp_path: Path, capsys, caplog, monkeypatch) -> list[tuple[str, str]]:
    """Run local mode, then the CI artifact writer, comment renderers and
    platform upload over the same CBOM data. Returns every output as (label, text)."""
    local_out = tmp_path / "local-out"
    ci_out = tmp_path / "ci-out"
    monkeypatch.setenv("ZAGWARE_LOCAL_PATH", str(repo))
    monkeypatch.setenv("ZAGWARE_LOCAL_OUTPUT", str(local_out))

    with caplog.at_level(logging.DEBUG, logger="zagware"):
        assert mod.run_local() == 0
        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert result["engines"]["cbom"] == "ok", result["engines"]
        assert {result["engines"][k] for k in ("iac", "sca", "secrets")} == {"disabled"}

        assets = mod.run_cbom_scan(str(repo), str(tmp_path / "ci-tmp"), "head")
        assert any(f["asset_type"] == "related-crypto-material" and f["material_type"] == "private-key"
                   for f in assets), "the private key should be inventoried (algorithm and size only)"
        novel = mod.new_cbom_findings([], assets)
        comment = (mod.render_cbom_section([], assets, novel)
                   + mod.render_cbom_section([], assets, novel, collapsible=False)
                   + mod.render_suppression_hints([], [], [], novel_cbom=novel))
        mod._write_artifacts(
            str(ci_out), comment, {"queries": []}, {"queries": []}, [], None, None, [], None, None, [],
            {"cbom": 0.1}, {"repo": "acme/widgets", "base_branch": "main", "head_branch": "feature"},
            base_cbom=[], head_cbom=assets, novel_cbom=novel,
        )

        uploads: list[str] = []

        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return b'{"scan_id": "s1"}'

        def _fake_urlopen(req, timeout=None):
            uploads.append(req.data.decode("utf-8"))
            return _Resp()

        monkeypatch.setattr(mod, "_urlopen", _fake_urlopen)
        mod.upload_cbom_to_platform("https://platform.test", "tok", "acme/widgets", "main", "feature",
                                    7, [], assets)
        assert len(uploads) == 2
        tail = capsys.readouterr()

    outputs = [("stdout", captured.out), ("stderr", captured.err + tail.out + tail.err),
               ("log", caplog.text), ("comment", comment)]
    outputs += [(f"upload {i}", body) for i, body in enumerate(uploads)]
    files = sorted(p for d in (local_out, ci_out) for p in d.rglob("*") if p.is_file())
    names = {p.name for p in files}
    assert {"cbom.json", "cbom.cdx.json", "cbom-base.cdx.json", "cbom-head.cdx.json",
            "cbom-new.json", "pr-comment.md"} <= names
    outputs += [(str(p.relative_to(tmp_path)), p.read_text(encoding="utf-8")) for p in files]
    return outputs


def _assert_no_leaks(outputs, capture_values):
    for label, text in outputs:
        _assert_clean(label, text)
        for v in capture_values:
            assert v not in text, f"{label} carries a theia `value` field verbatim"
        if label.endswith(".json") or label in ("stdout",) or label.startswith("upload"):
            doc = json.loads(text)
            bad = list(_value_paths(doc))
            assert not bad, f"{label} has `value` keys: {bad[:5]}"


def _capture_values(path: Path) -> list[str]:
    found: list[str] = []

    def walk(o):
        if isinstance(o, dict):
            rcm = o.get("relatedCryptoMaterialProperties")
            if isinstance(rcm, dict) and isinstance(rcm.get("value"), str):
                found.append(rcm["value"])
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(json.loads(path.read_text(encoding="utf-8")))
    return found


def _local_env():
    return {"ZAGWARE_LOCAL_SCAN": "1", "ZAGWARE_IAC_ENABLED": "false", "ZAGWARE_SCA_ENABLED": "false",
            "ZAGWARE_SECRETS_ENABLED": "false", "ZAGWARE_TELEMETRY": "false"}


def test_no_private_key_material_in_any_output(fake_theia, cbom_tree, tmp_path, capsys, caplog, monkeypatch):
    capture = CBOM_FIXTURES / "theia-output" / "certs-and-config.with-secrets-plugin.json"
    mod = fake_theia.install(capture.name, **_local_env())
    (tmp_path / "ci-tmp").mkdir()
    outputs = _run_everything(mod, cbom_tree, tmp_path, capsys, caplog, monkeypatch)
    _assert_no_leaks(outputs, _capture_values(capture))


@pytest.mark.skipif(real_theia_bin() is None,
                    reason="no real cbomkit-theia (set ZAGWARE_TEST_THEIA_BIN)")
def test_no_private_key_material_with_real_theia_and_secrets_plugin(
        fake_theia, cbom_tree, tmp_path, capsys, caplog, monkeypatch):
    """Same, through the real binary with its `secrets` plugin forced on (the
    worst case: the only plugin that reads private keys). A wrapper rewrites
    `-p certificates,opensslconf` and tees theia's stdout for the value check."""
    raw = tmp_path / "real-theia-stdout.json"
    mod = fake_theia.install(body=(
        'a1=$1; a2=$2; a3=$3; shift 4\n'
        f'"{real_theia_bin()}" "$a1" "$a2" "$a3" certificates,opensslconf,secrets "$@" | tee "{raw}"'),
        **_local_env())
    (tmp_path / "ci-tmp").mkdir()
    outputs = _run_everything(mod, cbom_tree, tmp_path, capsys, caplog, monkeypatch)
    values = _capture_values(raw)
    assert values, "real theia should report public-key values"
    _assert_no_leaks(outputs, values)
    shutil.rmtree(tmp_path / "ci-tmp", ignore_errors=True)
