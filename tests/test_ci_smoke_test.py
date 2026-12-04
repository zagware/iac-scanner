"""Tests for SUP-14: `betterleaks` must be included in ci.yml's binary check,
and CI must actually exercise the scanner rather than just proving scanner.py
parses and the four binaries exist.

Before this fix, `.github/workflows/ci.yml` consisted entirely of:
py_compile x2, two greps, a docker build, and an `[ -x "$bin" ]` existence
check that never included betterleaks (added in v2.8.0). Nothing ran
`--version`/`version` on any engine, nothing invoked kics/syft/grype/
betterleaks with real input, and the 232-test pytest suite this review built
was never wired into CI at all -- a tag push could ship a scanner that
imports cleanly and crashes on every real code path.

The docker-dependent "Smoke test" step itself is not re-executed here (these
tests must not require a Docker daemon); instead this file (1) pins the exact
shipped content of every SUP-14-relevant step via YAML extraction, and (2)
executes the venv-setup + pytest step for real, since that step needs no
Docker at all and is directly exercisable.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def _steps() -> list[dict]:
    doc = yaml.safe_load(CI_YML.read_text())
    steps = []
    for job in doc["jobs"].values():
        steps.extend(job["steps"])
    return steps


def _step(name: str) -> dict:
    for step in _steps():
        if step.get("name") == name:
            return step
    raise AssertionError(f"step {name!r} not found in ci.yml")


class TestBinaryExistenceCheckIncludesBetterleaks:
    def test_betterleaks_is_checked(self):
        run = _step("Verify binaries exist")["run"]
        assert "/usr/local/bin/betterleaks" in run

    def test_all_bundled_engines_are_checked(self):
        run = _step("Verify binaries exist")["run"]
        for path in ("/usr/local/bin/kics", "/usr/bin/syft", "/usr/bin/grype",
                      "/usr/local/bin/betterleaks", "/usr/local/bin/cbomkit-theia",
                      "/usr/local/bin/zagware-cryptoscan-go"):
            assert path in run, f"{path} missing from the binary existence check"

    def test_every_cbom_detector_module_is_importable_in_the_image(self):
        """scanner.py imports zagware_cbom detectors lazily, so only a
        CBOM-enabled scan would notice one missing from the image (or from
        PYTHONPATH)."""
        run = _step("Verify scanner entrypoint")["run"]
        modules = sorted(p.stem for p in (REPO_ROOT / "src" / "zagware_cbom").glob("*_detector.py"))
        assert "python_detector" in modules  # the glob is not vacuous
        for module in modules:
            assert f"zagware_cbom.{module}" in run, f"{module} is not import-checked in CI"


class TestGoDetectorTestsRunInCi:
    def test_go_tests_run_with_the_image_toolchain(self):
        """The image build runs `go test` too, but without tests/ in its
        context; this step is the one that sees tests/fixtures/cbom/go-app.
        It must use the Dockerfile's pinned golang tag and digest, not a
        second, unpinned toolchain."""
        run = _step("Go detector tests (zagware-cryptoscan-go)")["run"]
        assert "sed -n 's/^ARG GO_VERSION=//p' Dockerfile" in run
        assert "sed -n 's/^ARG GO_DIGEST=//p' Dockerfile" in run
        assert '"golang:${GO_VERSION}@${GO_DIGEST}"' in run
        assert "-w /repo/tools/cryptoscan-go" in run
        assert "go vet ./... && go test ./..." in run


class TestSmokeTestExercisesRealEngines:
    """YAML-level pins on the smoke-test step's shipped content -- Docker
    itself is not invoked here (see module docstring)."""

    def test_step_exists(self):
        assert _step("Smoke test — run each engine against a real, known-bad fixture")

    def test_every_engine_version_is_checked(self):
        run = _step("Smoke test — run each engine against a real, known-bad fixture")["run"]
        for cmd in ("kics version", "syft version", "grype version", "betterleaks version",
                    "cbomkit-theia --help", "zagware-cryptoscan-go -version"):
            assert cmd in run

    def test_kics_query_tree_emptiness_is_guarded(self):
        """SUP-14 explicitly named an empty KICS query tree as a silent
        failure mode existence-only checks miss."""
        run = _step("Smoke test — run each engine against a real, known-bad fixture")["run"]
        assert "query tree looks empty" in run

    def test_kics_invocation_matches_run_scan_flags(self):
        """The smoke test must exercise the exact flags src/scanner.py's
        run_scan() uses, not a hand-rolled alternative invocation."""
        scanner_src = (REPO_ROOT / "src" / "scanner.py").read_text()
        run = _step("Smoke test — run each engine against a real, known-bad fixture")["run"]
        for flag in ("--queries-path", "--report-formats", "--exclude-paths",
                     "--disable-full-descriptions", "--no-progress", "--ci"):
            assert flag in scanner_src
            assert flag in run

    def test_each_engine_result_is_asserted_non_empty(self):
        run = _step("Smoke test — run each engine against a real, known-bad fixture")["run"]
        assert "KICS found 0 findings" in run
        assert "Syft found 0 packages" in run
        assert "Grype found 0 vulnerabilities" in run
        assert "betterleaks found 0 secrets" in run
        assert "cbomkit-theia found 0 components" in run
        assert "zagware-cryptoscan-go found 0 detections" in run

    def test_go_detector_invocation_matches_scanner(self):
        """_run_go_detector() runs `-root .` with cwd set to the tree; the
        smoke test must do the same, and assert on the md5.New() rule."""
        scanner_src = (REPO_ROOT / "src" / "scanner.py").read_text()
        run = _step("Smoke test — run each engine against a real, known-bad fixture")["run"]
        assert 'cmd = [_CRYPTOSCAN_GO_BIN, "-root", ".", "-stats", str(stats_path)]' in scanner_src
        assert "(cd /tmp/gocbom && zagware-cryptoscan-go -root .)" in run
        assert "md5.New()" in run
        assert 'd[\\"rule_id\\"] == \\"ZCB-GO-0001\\"' in run

    def test_theia_invocation_matches_the_cbom_contract(self):
        """Same rule as KICS: exercise the exact flags scanner.py passes."""
        run = _step("Smoke test — run each engine against a real, known-bad fixture")["run"]
        assert "cbomkit-theia dir . -p certificates,opensslconf \\" in run
        assert "problematicca" not in run
        assert "--config /tmp/out/theia_smoke.yaml --log-level warn" in run

    def test_theia_fixture_is_the_repo_certificate(self):
        """The step runs with no repo mount, so the certificate is inlined;
        it must stay byte-identical to the checked-in fixture."""
        run = _step("Smoke test — run each engine against a real, known-bad fixture")["run"]
        cert = (REPO_ROOT / "tests/fixtures/cbom/certs-and-config/"
                "legacy-rsa1024-sha1-cert.crt").read_text()
        assert cert.replace("\n", "\\n") in run

    def test_fixtures_are_written_before_they_are_scanned(self):
        run = _step("Smoke test — run each engine against a real, known-bad fixture")["run"]
        write_idx = run.index("> main.tf")
        scan_idx = run.index("kics scan")
        assert write_idx < scan_idx


class TestUnitTestSuiteIsWiredIntoCi:
    """The highest-value part of SUP-14: the 232-test pytest suite built
    across this review must actually run in CI, not just exist on disk."""

    def test_pytest_step_exists_before_the_docker_build(self):
        names = [s.get("name") for s in _steps()]
        assert "Run unit test suite" in names
        assert names.index("Run unit test suite") < names.index("Set up Docker Buildx")

    def test_venv_setup_step_installs_test_requirements(self):
        run = _step("Set up test venv")["run"]
        assert "requirements-test.txt" in run

    def test_pytest_step_actually_runs_the_full_suite(self):
        run = _step("Run unit test suite")["run"]
        assert "pytest tests/" in run

    @pytest.mark.integration
    def test_venv_and_pytest_steps_actually_work(self, tmp_path):
        """Executes the two real, shipped commands -- not a paraphrase --
        against a throwaway venv in an isolated copy of the whole repo tree
        (never the real REPO_ROOT, whose own .venv this test process may be
        running under right now). The full tree is needed because many other
        test modules read README.md/workflow YAML relative to their own
        REPO_ROOT, same as this file does."""
        import shutil

        repo_copy = tmp_path / "repo"
        shutil.copytree(
            REPO_ROOT, repo_copy,
            # Exclude this file itself -- without it, the nested pytest run
            # would rediscover and re-invoke this very test, which computes
            # its own REPO_ROOT relative to __file__ and would recurse into
            # an unbounded chain of copies.
            ignore=shutil.ignore_patterns(
                ".git", ".venv", ".pytest_cache", "__pycache__", "test_ci_smoke_test.py",
            ),
        )

        venv_step = _step("Set up test venv")["run"]
        pytest_step = _step("Run unit test suite")["run"]
        script = venv_step + "\n" + pytest_step + "\n"
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
            # The nested run is a venv build, a pip install, and the ENTIRE
            # suite. That suite is now ~575 tests and ~2 minutes on its own, so
            # the original 120s budget started failing on suite growth rather
            # than on any real defect. Generous on purpose: this guards that the
            # shipped CI commands work, and a slow runner is not a failure.
            cwd=repo_copy, capture_output=True, text=True, timeout=600,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert " passed" in proc.stdout
        assert "failed" not in proc.stdout


class TestDockerignoreCoversNewCiArtifacts:
    """The CI job now creates .venv on the runner before the docker build
    step in the same job; it must not bloat the build context."""

    def test_venv_is_dockerignored(self):
        text = (REPO_ROOT / ".dockerignore").read_text()
        assert ".venv" in text.splitlines()

    def test_tests_dir_is_dockerignored(self):
        text = (REPO_ROOT / ".dockerignore").read_text()
        assert "tests" in text.splitlines()
