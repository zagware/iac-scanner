"""Diff logic of tools/cbom_realworld.py (no network, no scan)."""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "cbom_realworld", Path(__file__).resolve().parent.parent / "tools" / "cbom_realworld.py")
rw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rw)


def _f(path, name, severity="LOW", atype="algorithm"):
    return {"file_path": path, "asset_type": atype, "asset_name": name, "severity": severity}


LABELS = {
    "assets": {
        "a.py|algorithm|MD5": {"label": "tp-nonsecurity", "note": "cache key"},
        "a.py|algorithm|AES-GCM": {"label": "tp"},
        "b.py|algorithm|RSA": {"label": "fp", "note": "not crypto"},
        "c.py|algorithm|SHA-256": {"label": "tp"},
        "d.py|algorithm|DES": {"label": "?", "note": ""},
    },
    "must_find": ["a.py|algorithm|AES-GCM", "e.py|algorithm|ECDSA"],
}


def test_evaluate_counts_and_regressions():
    findings = [_f("a.py", "MD5", "HIGH"), _f("a.py", "AES-GCM", None), _f("a.py", "AES-GCM"),
                _f("b.py", "RSA"), _f("d.py", "DES"), _f("x.py", "SHA-1")]
    r = rw.evaluate(findings, LABELS)
    assert (r["assets"], r["findings"]) == (5, 5)
    assert (r["tp"], r["tp-nonsecurity"], r["fp"], r["labelled"]) == (1, 1, 1, 3)
    # "?" (stubbed, not reviewed) counts as unlabelled
    assert r["unlabelled"] == ["d.py|algorithm|DES", "x.py|algorithm|SHA-1"]
    assert r["fps"] == ["b.py|algorithm|RSA"]
    assert r["missing_must_find"] == ["e.py|algorithm|ECDSA"]
    assert r["vanished_tp"] == ["c.py|algorithm|SHA-256"]
    assert r["severities"] == {"high": 1, "inventory": 1, "low": 4}


def test_totals_rates_and_check():
    r = {"repo": "x", **rw.evaluate([_f("a.py", "MD5"), _f("a.py", "AES-GCM"), _f("b.py", "RSA"),
                                     _f("c.py", "SHA-256"), _f("e.py", "ECDSA")],
                                    {**LABELS, "assets": {**LABELS["assets"],
                                                          "e.py|algorithm|ECDSA": {"label": "tp"}}})}
    t = rw.totals([r])
    assert t["labelled"] == 5
    assert (t["precision"], t["fp_rate"], t["noise_rate"]) == (0.8, 0.2, 0.2)
    assert rw.check_failures([r], t, 0.25) == []
    assert rw.check_failures([r], t, 0.05) == ["fp rate 20.00% > max 5.00%"]


def test_check_reports_every_problem_kind():
    r = {"repo": "x", **rw.evaluate([_f("x.py", "SHA-1")], LABELS)}
    problems = rw.check_failures([r], rw.totals([r]), 1.0)
    assert "x: unlabelled x.py|algorithm|SHA-1" in problems
    assert "x: must_find not reported a.py|algorithm|AES-GCM" in problems
    assert "x: labelled tp disappeared c.py|algorithm|SHA-256" in problems
    # a missing must_find is not double-reported as a vanished tp
    assert not any("disappeared a.py" in p for p in problems)


def test_empty_negative_control_is_clean():
    r = {"repo": "neg", **rw.evaluate([], {"assets": {}, "must_find": []})}
    t = rw.totals([r])
    assert t["precision"] == 1.0 and t["fp_rate"] == 0.0
    assert rw.check_failures([r], t, 0.05) == []
