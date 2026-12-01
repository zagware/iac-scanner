"""CBOM scan failures and tree hygiene (docs/specs/cbom.md D2, §6; spike
§1.3, §1.6). Theia exits 0 on internal errors with nothing on stdout, so every
unreadable outcome must be a ScanFailure, never an empty inventory (QUAL-01).
The tree it scans is attacker-supplied in CI: `.cbomkitignore`, escaping
symlinks and THEIA_* env vars must not be able to steer it.
"""
from __future__ import annotations

import json
import logging
import os

import pytest

import scanner
from conftest import THEIA_OUTPUT, openssl_component, theia_doc


def _tmp(tmp_path):
    d = tmp_path / "work"
    d.mkdir(exist_ok=True)
    return str(d)


def _write_doc(tmp_path, doc, name="theia-out.json"):
    p = tmp_path / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    return str(p)


class TestFailuresAreNeverEmpty:
    def test_disabled_returns_none_without_running_anything(self, default_scanner, cbom_tree, tmp_path):
        assert default_scanner._CBOM_ENABLED is False
        assert default_scanner.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head") is None
        assert not list((tmp_path / "work").iterdir())

    def test_missing_binary(self, reload_scanner, cbom_tree, tmp_path):
        mod = reload_scanner(ZAGWARE_CBOM_ENABLED="true", _ZAGWARE_THEIA_BIN=str(tmp_path / "nope"))
        with pytest.raises(mod.ScanFailure, match="unavailable"):
            mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")

    def test_timeout(self, fake_theia, cbom_tree, tmp_path):
        mod = fake_theia.install(body="exec sleep 30", ZAGWARE_CBOM_TIMEOUT="1")
        assert mod._CBOM_TIMEOUT == 1
        with pytest.raises(mod.ScanFailure, match="timed out after 1s"):
            mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")

    def test_nonzero_exit_even_with_valid_json(self, fake_theia, cbom_tree, tmp_path, caplog):
        mod = fake_theia.install(body=(f'cat "{THEIA_OUTPUT / "certs-and-config.json"}"\n'
                                       'echo "-----BEGIN PRIVATE KEY----- STDERR-MARKER" >&2\nexit 3'))
        with caplog.at_level(logging.DEBUG, logger="zagware"):
            with pytest.raises(mod.ScanFailure, match="exited 3") as exc:
                mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")
        # Stderr can echo scanned file contents: never in the error or the log.
        assert "STDERR-MARKER" not in str(exc.value)
        assert "STDERR-MARKER" not in caplog.text

    @pytest.mark.parametrize("body", ["true", "printf '\\n  \\n'"])
    def test_empty_stdout_with_rc0(self, fake_theia, cbom_tree, tmp_path, body):
        mod = fake_theia.install(body=body)
        with pytest.raises(mod.ScanFailure, match="produced no output"):
            mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")

    @pytest.mark.parametrize("body", [
        "echo 'not json {{{'",
        # Spike §1.3: an unwritable $HOME puts an error line on STDOUT ahead of the JSON.
        f'echo "Error: could not create config"; cat "{THEIA_OUTPUT / "certs-and-config.json"}"',
        "printf '\\377\\376garbage'",
    ])
    def test_non_json(self, fake_theia, cbom_tree, tmp_path, body):
        mod = fake_theia.install(body=body)
        with pytest.raises(mod.ScanFailure, match="could not parse"):
            mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")

    @pytest.mark.parametrize("payload", ['{"foo": 1}', "[]", '"CycloneDX"', '{"bomFormat": "SPDX"}'])
    def test_json_that_is_not_cyclonedx(self, fake_theia, cbom_tree, tmp_path, payload):
        mod = fake_theia.install(body=f"echo '{payload}'")
        with pytest.raises(mod.ScanFailure, match="not a CycloneDX document"):
            mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")

    def test_non_list_components(self, fake_theia, cbom_tree, tmp_path):
        mod = fake_theia.install(body='echo \'{"bomFormat": "CycloneDX", "components": {"a": 1}}\'')
        with pytest.raises(mod.ScanFailure, match="non-list"):
            mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")

    def test_null_components_is_a_clean_scan(self, fake_theia, cbom_tree, tmp_path):
        """The positive control: a parsed document with `components: null` is
        a real, empty inventory."""
        mod = fake_theia.install("empty.json")
        assert mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head") == []
        assert mod._CBOM_TOOL_VERSIONS["cbomkit-theia"] == "v1.1.2"

    def test_scan_failure_is_a_runtime_error(self):
        assert issubclass(scanner.ScanFailure, RuntimeError)


class TestInvocation:
    def test_command_line_cwd_and_env(self, fake_theia, cbom_tree, tmp_path, monkeypatch):
        mod = fake_theia.install("certs-and-config.json",
                                 ZAGWARE_EXCLUDE_PATHS="vendor, ./third_party/certs/ ,**/testdata,a{b}")
        monkeypatch.setenv("THEIA_PLUGINS", "secrets")
        monkeypatch.setenv("theia_ignore", "**")
        monkeypatch.setenv("ZAGWARE_KEEP_ME", "1")
        work = _tmp(tmp_path)
        assert len(mod.run_cbom_scan(str(cbom_tree), work, "head")) == 4

        cfg = os.path.join(work, "theia_head.yaml")
        assert fake_theia.argv() == ["dir", ".", "-p", "certificates,opensslconf",
                                     "--config", cfg, "--log-level", "warn"]
        assert fake_theia.cwd() == str(cbom_tree.resolve())

        env = fake_theia.env()
        assert not [k for k in env if k.upper().startswith("THEIA_")]
        assert env["ZAGWARE_KEEP_ME"] == "1"
        assert env["HOME"] == os.path.join(work, "theia_home_head")
        assert os.path.isdir(env["HOME"])

        text = open(cfg, encoding="utf-8").read()
        lines = text.splitlines()
        assert lines[:3] == ["plugins:", "  - certificates", "  - opensslconf"]
        assert "log_level: warn" in lines
        ignore = lines[lines.index("ignore:") + 1:lines.index("log_level: warn")]
        # Literal excludes in theia's anchored `dir/` form, metacharacters
        # escaped; globs passed through; .git always present.
        assert ignore == ['  - "vendor/"', '  - "third_party/certs/"', '  - "a\\\\{b\\\\}/"',
                          '  - ".git/"', '  - "**/testdata"']

    def test_stdout_and_stderr_go_to_files_in_tmp_dir(self, fake_theia, cbom_tree, tmp_path):
        mod = fake_theia.install(body=f'cat "{THEIA_OUTPUT / "empty.json"}"; echo noise >&2')
        work = _tmp(tmp_path)
        mod.run_cbom_scan(str(cbom_tree), work, "base")
        assert json.loads(open(os.path.join(work, "theia_base.cdx.json"), encoding="utf-8").read())
        assert open(os.path.join(work, "theia_base.stderr"), encoding="utf-8").read() == "noise\n"


class TestTreeHygiene:
    def test_cbomkitignore_is_deleted_from_an_owned_clone(self, fake_theia, cbom_tree, tmp_path):
        mod = fake_theia.install("certs-and-config.json")
        (cbom_tree / ".cbomkitignore").write_text("**\n")
        assert len(mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")) == 4
        assert not (cbom_tree / ".cbomkitignore").exists()

    def test_cbomkitignore_symlink_is_deleted_not_followed(self, fake_theia, cbom_tree, tmp_path):
        target = tmp_path / "precious.txt"
        target.write_text("keep")
        mod = fake_theia.install("empty.json")
        (cbom_tree / ".cbomkitignore").symlink_to(target)
        mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")
        assert not (cbom_tree / ".cbomkitignore").is_symlink()
        assert target.read_text() == "keep"

    def test_cbomkitignore_is_kept_with_a_warning_in_local_mode(self, fake_theia, cbom_tree, tmp_path, caplog):
        mod = fake_theia.install("certs-and-config.json")
        (cbom_tree / ".cbomkitignore").write_text("*.pem\n")
        with caplog.at_level(logging.WARNING, logger="zagware"):
            mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "local", owned_clone=False)
        assert (cbom_tree / ".cbomkitignore").read_text() == "*.pem\n"
        assert any(".cbomkitignore" in r.getMessage() and r.levelno == logging.WARNING
                   for r in caplog.records)

    def _escaping_setup(self, tmp_path, cbom_tree):
        outside = tmp_path / "host"
        (outside / "ssl").mkdir(parents=True)
        (outside / "openssl.cnf").write_text("MinProtocol = TLSv1\n")
        (outside / "ssl" / "openssl.cnf").write_text("MinProtocol = TLSv1\n")
        (cbom_tree / "host-openssl.cnf").symlink_to(outside / "openssl.cnf")
        (cbom_tree / "hostssl").symlink_to(outside / "ssl", target_is_directory=True)
        (cbom_tree / "conf").mkdir()
        (cbom_tree / "conf" / "inside-openssl.cnf").symlink_to(cbom_tree / "openssl.cnf")
        doc = theia_doc([openssl_component(
            "openssl.cnf", "host-openssl.cnf", "hostssl/openssl.cnf", "conf/inside-openssl.cnf",
            MinProtocol="TLSv1")])
        return _write_doc(tmp_path, doc)

    def test_escaping_symlinks_are_deleted_and_filtered_in_an_owned_clone(self, fake_theia, cbom_tree, tmp_path):
        out = self._escaping_setup(tmp_path, cbom_tree)
        mod = fake_theia.install(out)
        findings = mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")
        assert sorted(f["file_path"] for f in findings) == ["conf/inside-openssl.cnf", "openssl.cnf"]
        assert not (cbom_tree / "host-openssl.cnf").is_symlink()
        assert not (cbom_tree / "hostssl").is_symlink()
        assert (cbom_tree / "conf" / "inside-openssl.cnf").is_symlink()  # stays inside the root
        assert (tmp_path / "host" / "openssl.cnf").exists()  # the target is never touched

    def test_escaping_symlinks_are_kept_but_filtered_in_local_mode(self, fake_theia, cbom_tree, tmp_path):
        out = self._escaping_setup(tmp_path, cbom_tree)
        mod = fake_theia.install(out)
        findings = mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "local", owned_clone=False)
        assert sorted(f["file_path"] for f in findings) == ["conf/inside-openssl.cnf", "openssl.cnf"]
        assert (cbom_tree / "host-openssl.cnf").is_symlink()
        assert (cbom_tree / "hostssl").is_symlink()

    def test_dangling_symlink_loop_does_not_crash(self, fake_theia, cbom_tree, tmp_path):
        mod = fake_theia.install("empty.json")
        (cbom_tree / "loop-a").symlink_to(cbom_tree / "loop-b")
        (cbom_tree / "loop-b").symlink_to(cbom_tree / "loop-a")
        assert mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "local", owned_clone=False) == []

    def test_exclude_paths_filter_findings(self, fake_theia, cbom_tree, tmp_path):
        doc = theia_doc([openssl_component(
            "openssl.cnf", "vendor/openssl.cnf", "vendor/deep/openssl.cnf", "vendorx/openssl.cnf",
            "src/testdata/openssl.cnf", ".git/openssl.cnf", MinProtocol="TLSv1")])
        mod = fake_theia.install(_write_doc(tmp_path, doc), ZAGWARE_EXCLUDE_PATHS="vendor,**/testdata")
        findings = mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")
        assert sorted(f["file_path"] for f in findings) == ["openssl.cnf", "vendorx/openssl.cnf"]

    def test_duplicate_occurrences_merge_to_the_first_line(self, fake_theia, cbom_tree, tmp_path):
        doc = theia_doc([openssl_component("openssl.cnf", "openssl.cnf", lines=[9, 4], MinProtocol="TLSv1")])
        mod = fake_theia.install(_write_doc(tmp_path, doc))
        [finding] = mod.run_cbom_scan(str(cbom_tree), _tmp(tmp_path), "head")
        assert finding["line"] == 4
