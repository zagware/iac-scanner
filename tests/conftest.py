"""Shared pytest fixtures for the zagware-scanner test suite.

scanner.py snapshots every ZAGWARE_* environment variable into a module-level
constant at import time (this is itself QUAL-19/QUAL-20 — see
the 2026-07-30 audit). Until that is refactored into a proper config object,
tests that need a non-default config MUST reload the module rather than
relying on os.environ mutation alone, or the constants will not reflect the
new values.

`reload_scanner` gives tests an explicit, deterministic way to do that without
depending on pytest's cross-fixture teardown ordering (monkeypatch's own
teardown races with a naive yield-fixture reload — see the docstring below
for why this fixture snapshots os.environ manually instead).
"""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import scanner  # noqa: E402  (must follow sys.path mutation)


@pytest.fixture
def reload_scanner():
    """Return a function that reloads `scanner` under a given env, and restores
    the real environment + a default-config reload when the test ends.

    Usage:
        def test_x(reload_scanner):
            mod = reload_scanner(ZAGWARE_MIN_SEVERITY="HIGH")
            assert mod._MIN_SEVERITY == "HIGH"

    Deliberately does NOT use monkeypatch: monkeypatch's undo-env-vars
    finalizer runs AFTER a dependent fixture's own yield-teardown (fixture
    teardown is reverse-of-setup, and a fixture that *depends on* monkeypatch
    tears down before monkeypatch itself). A naive `importlib.reload(scanner)`
    in this fixture's own teardown would therefore run while the test's env
    vars are still set, leaving the module reloaded with stale config for
    whichever test runs next. Snapshotting os.environ directly sidesteps the
    ordering question entirely.
    """
    original_env = dict(os.environ)

    def _reload(**env: str | None) -> "scanner":
        for key, value in env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        return importlib.reload(scanner)

    yield _reload

    os.environ.clear()
    os.environ.update(original_env)
    importlib.reload(scanner)


@pytest.fixture
def default_scanner(reload_scanner):
    """The scanner module freshly reloaded under default (unset) ZAGWARE_* env."""
    return reload_scanner(
        ZAGWARE_MIN_SEVERITY=None,
        ZAGWARE_FAIL_ON_NEW=None,
        ZAGWARE_SCA_ENABLED=None,
        ZAGWARE_SECRETS_ENABLED=None,
        ZAGWARE_SECRETS_FAIL_ON_PUBLIC=None,
        ZAGWARE_EXCLUDE_PATHS=None,
        ZAGWARE_TELEMETRY=None,
        ZAGWARE_DEBUG=None,
        ZAGWARE_CBOM_ENABLED=None,
        ZAGWARE_CBOM_FAIL_ON=None,
        ZAGWARE_CBOM_POLICY=None,
        ZAGWARE_CBOM_TIMEOUT=None,
        _ZAGWARE_THEIA_BIN=None,
        _ZAGWARE_CRYPTOSCAN_GO_BIN=None,
    )


CBOM_FIXTURES = FIXTURES_DIR / "cbom"
THEIA_OUTPUT = CBOM_FIXTURES / "theia-output"

# Shell for a fake zagware-cryptoscan-go: writes the -stats file the scanner
# requires (nothing declined). Prepend it to a fake's body.
FAKE_GO_STATS_SH = ('prev=""; for a in "$@"; do [ "$prev" = "-stats" ] && '
                    "printf '{\"files_seen\": 0, \"not_inspected\": []}' > \"$a\"; prev=\"$a\"; done")


def real_theia_bin() -> str | None:
    """A real cbomkit-theia for the optional real-binary tests: ZAGWARE_TEST_THEIA_BIN,
    else the image's /usr/local/bin/cbomkit-theia, else None (those tests skip)."""
    for candidate in (os.environ.get("ZAGWARE_TEST_THEIA_BIN"), "/usr/local/bin/cbomkit-theia"):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


def theia_doc(components) -> dict:
    """A minimal theia-shaped CycloneDX document around *components*."""
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"tools": {"services": [{"name": "cbomkit-theia", "version": "v1.1.2"}]}},
        "components": components,
    }


def openssl_component(*locations, lines=None, ref="cnf", **props) -> dict:
    """Theia's `file` component for an openssl.cnf, with theia:openssl:<key> properties."""
    lines = lines or [None] * len(locations)
    occurrences = [{"location": loc, **({"line": ln} if ln else {})} for loc, ln in zip(locations, lines)]
    return {
        "bom-ref": ref, "type": "file", "name": "openssl.cnf",
        "properties": [{"name": f"theia:openssl:{k}", "value": v} for k, v in props.items()],
        "evidence": {"occurrences": occurrences},
    }


def certificate_components(prefix: str, location: str, *, spki: str, size: int = 2048,
                           sig: str = "SHA256-RSA", subject: str = "cert.zagware.test",
                           not_after: str = "2126-11-07T11:59:37Z") -> list[dict]:
    """Theia's four components for one RSA X.509 certificate: signature
    algorithm, key algorithm, public key (with `value`) and the certificate."""
    occ = {"occurrences": [{"location": location}]}
    return [
        {"bom-ref": f"{prefix}-sig", "type": "cryptographic-asset", "name": sig, "evidence": occ,
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}},
        {"bom-ref": f"{prefix}-alg", "type": "cryptographic-asset", "name": "RSA", "evidence": occ,
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"},
                              "oid": "1.2.840.113549.1.1.1"}},
        {"bom-ref": f"{prefix}-pk", "type": "cryptographic-asset", "name": f"RSA-{size}", "evidence": occ,
         "cryptoProperties": {"assetType": "related-crypto-material",
                              "relatedCryptoMaterialProperties": {
                                  "type": "public-key", "algorithmRef": f"{prefix}-alg",
                                  "value": spki, "size": size, "format": "PEM"},
                              "oid": "1.2.840.113549.1.1.1"}},
        {"bom-ref": f"{prefix}-cert", "type": "cryptographic-asset", "name": subject, "evidence": occ,
         "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
             "subjectName": subject, "issuerName": subject,
             "notValidBefore": "2026-12-01T11:59:37Z", "notValidAfter": not_after,
             "signatureAlgorithmRef": f"{prefix}-sig", "subjectPublicKeyRef": f"{prefix}-pk",
             "certificateFormat": "X.509"}}},
    ]


class FakeTheia:
    """A stand-in cbomkit-theia: a /bin/sh script that records its argv, cwd
    and environment, then runs *body* (by default: cat a captured fixture)."""

    def __init__(self, directory: Path, reload_scanner):
        self.dir = directory
        self._reload = reload_scanner
        self.bin = directory / "cbomkit-theia"

    def install(self, output: str | None = None, *, body: str | None = None, **env: str | None):
        """Write the fake binary and reload scanner with CBOM on and pointing at
        it. *output* names a file under tests/fixtures/cbom/theia-output/, or is
        an absolute path. Extra *env* is passed to reload_scanner."""
        self.dir.mkdir(parents=True, exist_ok=True)
        if body is None:
            src = Path(output) if output and os.path.isabs(output) else THEIA_OUTPUT / (output or "empty.json")
            body = f'cat "{src}"'
        self.bin.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$@" > "{self.dir}/argv"\n'
            f'pwd -P > "{self.dir}/cwd"\n'
            f'env > "{self.dir}/env"\n'
            f"{body}\n",
            encoding="utf-8",
        )
        self.bin.chmod(0o755)
        # These tests exercise theia, so the Go detector (a real binary only
        # in the image) is replaced with one that reports nothing. Pass
        # _ZAGWARE_CRYPTOSCAN_GO_BIN to override.
        go_bin = self.dir / "zagware-cryptoscan-go"
        go_bin.write_text(f"#!/bin/sh\n{FAKE_GO_STATS_SH}\nprintf '[]'\n", encoding="utf-8")
        go_bin.chmod(0o755)
        defaults = {"ZAGWARE_CBOM_FAIL_ON": None, "ZAGWARE_CBOM_POLICY": None,
                    "ZAGWARE_CBOM_TIMEOUT": None, "ZAGWARE_EXCLUDE_PATHS": None,
                    "ZAGWARE_MIN_SEVERITY": None, "_ZAGWARE_CRYPTOSCAN_GO_BIN": str(go_bin)}
        return self._reload(**{**defaults, "ZAGWARE_CBOM_ENABLED": "true",
                               "_ZAGWARE_THEIA_BIN": str(self.bin), **env})

    @property
    def ran(self) -> bool:
        return (self.dir / "argv").exists()

    def argv(self) -> list[str]:
        return (self.dir / "argv").read_text(encoding="utf-8").splitlines()

    def cwd(self) -> str:
        return (self.dir / "cwd").read_text(encoding="utf-8").strip()

    def env(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for line in (self.dir / "env").read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                out[key] = value
        return out


@pytest.fixture
def fake_theia(tmp_path, reload_scanner):
    """A FakeTheia under tmp_path; `fake_theia.install(...)` returns the reloaded scanner."""
    return FakeTheia(tmp_path / "fake-theia", reload_scanner)


def copy_theia_tree(dest: Path) -> Path:
    """Copy tests/fixtures/cbom/certs-and-config for a theia test. Its
    java.security is left out: it is the in-process JVM detector's input
    (test_cbom_jvm_detector.py, test_cbom_detectors_integration.py), and
    these trees are scanned against theia's captured output for the rest."""
    import shutil

    shutil.copytree(CBOM_FIXTURES / "certs-and-config", dest, symlinks=True,
                    ignore=shutil.ignore_patterns("java.security"))
    return dest


@pytest.fixture
def cbom_tree(tmp_path):
    """A private copy of the certs-and-config fixture for theia tests
    (owned-clone mode deletes files from the scanned tree, so never scan the
    fixture in place)."""
    return copy_theia_tree(tmp_path / "repo")


@pytest.fixture
def fake_http(monkeypatch):
    """Install a fake in place of scanner._http and return an installer function.

    Usage:
        def test_x(fake_http):
            calls = fake_http(lambda method, url, data, headers: {"ok": True})
            ...
            assert calls[0]["url"] == "https://api.github.com/..."

    This is the real seam between platform-adapter logic (URL/header
    construction, pagination, response parsing) and the network — scanner.py
    uses stdlib urllib in _http(), so `requests`-transport-mocking libraries
    (responses/httpretty) cannot intercept it; patching _http itself is both
    simpler and matches the module's own boundary.
    """

    def _install(responder):
        calls: list[dict] = []

        def _fake(method, url, data=None, headers=None):
            calls.append({"method": method, "url": url, "data": data, "headers": headers})
            return responder(method, url, data, headers)

        monkeypatch.setattr(scanner, "_http", _fake)
        return calls

    return _install


def load_fixture(name: str) -> str:
    """Read a fixture file's raw text content by filename under tests/fixtures/."""
    return (FIXTURES_DIR / name).read_text(encoding="utf-8")


def load_json_fixture(name: str):
    import json

    return json.loads(load_fixture(name))
