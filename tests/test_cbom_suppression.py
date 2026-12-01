"""CBOM findings in the suppression workflow (docs/specs/cbom.md §6.4): the
same /zagware suppress <id-prefix> flow and .zagware/suppressions.yaml file as
IaC/SCA/Secrets, with CBOM ids resolvable, listed in the hints, honoured by
new_cbom_findings (including expiry) and labelled `cbom` in the audit trail.
"""
from __future__ import annotations

import pytest

import scanner
from conftest import load_json_fixture


@pytest.fixture
def head():
    return scanner._normalise_theia(load_json_fixture("cbom/theia-output/certs-and-config.json"))


def _by_path(findings, path):
    return next(f for f in findings if f["file_path"] == path)


def _repo(tmp_path, text):
    repo = tmp_path / "repo"
    (repo / ".zagware").mkdir(parents=True)
    (repo / ".zagware" / "suppressions.yaml").write_text(text)
    return str(repo)


class TestResolve:
    def test_six_char_prefix_resolves_a_cbom_id(self, head):
        target = _by_path(head, "openssl.cnf")
        sid = target["similarity_id"]
        assert scanner.resolve_suppression_id(sid[:6], [], [], [], head) == ("resolved", sid, 1)
        assert scanner.resolve_suppression_id(sid[:16], [], [], None, head) == ("resolved", sid, 1)
        assert scanner.resolve_suppression_id(sid, [], [], novel_cbom=head) == ("resolved", sid, 1)

    def test_short_prefix_does_not_match(self, head):
        sid = head[0]["similarity_id"]
        assert scanner.resolve_suppression_id(sid[:5], [], [], [], head) == ("not_found", None, 0)

    def test_cbom_ids_are_not_found_without_novel_cbom(self, head):
        sid = head[0]["similarity_id"]
        assert scanner.resolve_suppression_id(sid[:8], [], [], []) == ("not_found", None, 0)

    def test_prefix_ambiguous_across_categories(self, head):
        sid = head[0]["similarity_id"]
        secret = {"similarity_id": sid[:6] + "0" * 58, "rule_id": "generic-api-key"}
        sca = {"similarity_id": sid[:6] + "1" * 58}
        iac = [{"files": [{"similarity_id": sid[:6] + "2" * 58}]}]
        assert scanner.resolve_suppression_id(sid[:6], [], [], [secret], head) == ("ambiguous", None, 2)
        assert scanner.resolve_suppression_id(sid[:6], iac, [sca], [secret], head) == ("ambiguous", None, 4)
        # A longer prefix disambiguates.
        assert scanner.resolve_suppression_id(sid[:12], iac, [sca], [secret], head) == ("resolved", sid, 1)


class TestSuppressionsFile:
    def test_file_entry_removes_a_cbom_finding(self, tmp_path, head):
        target = _by_path(head, "legacy-rsa1024-sha1-cert.crt")
        repo = _repo(tmp_path, f'- id: {target["similarity_id"]}\n  reason: "rotating in Q1"\n')
        suppressed = scanner.load_suppressions(repo)
        assert suppressed == {target["similarity_id"]}
        novel = scanner.new_cbom_findings([], head, suppressed)
        assert target not in novel
        assert len(novel) == len(head) - 1

    def test_future_expiry_stays_suppressed(self, tmp_path, head):
        target = _by_path(head, "openssl.cnf")
        repo = _repo(tmp_path, (f'- id: {target["similarity_id"]}\n'
                                '  reason: "legacy clients"\n  expires: "2099-12-31"\n'))
        assert target not in scanner.new_cbom_findings([], head, scanner.load_suppressions(repo))

    def test_past_expiry_brings_the_finding_back(self, tmp_path, head):
        target = _by_path(head, "openssl.cnf")
        repo = _repo(tmp_path, (f'- id: {target["similarity_id"]}\n'
                                '  reason: "legacy clients"\n  expires: "2020-01-01"\n'))
        assert scanner.load_suppressions(repo) == set()
        assert target in scanner.new_cbom_findings([], head, scanner.load_suppressions(repo))

    def test_unparseable_expiry_stays_suppressed(self, tmp_path, head):
        target = _by_path(head, "openssl.cnf")
        repo = _repo(tmp_path, (f'- id: {target["similarity_id"]}\n'
                                '  reason: "x"\n  expires: "next tuesday"\n'))
        assert target not in scanner.new_cbom_findings([], head, scanner.load_suppressions(repo))


class TestHintsAndAuditTrail:
    def test_hints_list_cbom_ids(self, head):
        text = scanner.render_suppression_hints([], [], [], novel_cbom=head)
        for f in head:
            assert f"`{f['similarity_id'][:16]}`" in text
        legacy = _by_path(head, "legacy-rsa1024-sha1-cert.crt")
        assert (f"- `{legacy['similarity_id'][:16]}` — RSA-1024 (certificate) "
                "(`legacy-rsa1024-sha1-cert.crt`)") in text

    def test_hints_empty_without_any_findings(self):
        assert scanner.render_suppression_hints([], [], [], novel_cbom=[]) == ""

    def test_hints_non_collapsible(self, head):
        text = scanner.render_suppression_hints([], [], None, collapsible=False, novel_cbom=head)
        assert "<details>" not in text
        assert "### 📋 Suppress findings" in text

    def test_audit_records_label_cbom(self, tmp_path, head):
        legacy = _by_path(head, "legacy-rsa1024-sha1-cert.crt")
        tls = _by_path(head, "openssl.cnf")
        repo = _repo(tmp_path, (f'- id: {legacy["similarity_id"]}\n  reason: "rotating"\n'
                                '  suppressed_by: "someone"\n'))
        records = scanner.collect_suppression_records(
            repo, {"queries": []}, None, None,
            {legacy["similarity_id"], tls["similarity_id"]},
            [(tls["similarity_id"], "legacy clients", "maintainer", "2026-12-01T00:00:00Z")],
            head_cbom=head,
        )
        by_id = {r["similarity_id"]: r for r in records}
        assert by_id[legacy["similarity_id"]]["category"] == "cbom"
        assert by_id[legacy["similarity_id"]]["finding_name"] == "RSA-1024"
        assert by_id[legacy["similarity_id"]]["file_path"] == "legacy-rsa1024-sha1-cert.crt"
        assert by_id[legacy["similarity_id"]]["added_via"] == "file_unverified"
        assert by_id[legacy["similarity_id"]]["claimed_by"] == "someone"
        assert by_id[tls["similarity_id"]]["category"] == "cbom"
        assert by_id[tls["similarity_id"]]["finding_name"] == "TLS 1.0"
        assert by_id[tls["similarity_id"]]["added_via"] == "pr_comment"
        assert by_id[tls["similarity_id"]]["added_by"] == "maintainer"
