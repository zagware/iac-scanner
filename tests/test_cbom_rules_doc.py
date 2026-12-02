"""docs/cbom/rules.md is rendered from the rules files; a rule added, changed
or retired without regenerating it would leave the published catalogue wrong."""
from __future__ import annotations

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _generator():
    spec = importlib.util.spec_from_file_location("gen_cbom_rules_doc", REPO / "tools" / "gen_cbom_rules_doc.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_rule_catalogue_is_current():
    gen = _generator()
    assert gen.OUT.read_text(encoding="utf-8") == gen.render(), (
        "docs/cbom/rules.md is stale: run python3 tools/gen_cbom_rules_doc.py")
