"""Crypto libraries among a repository's dependencies (docs/specs/cbom.md §7
Phase 4, item 6).

Joins the Syft SBOM the SCA engine already produced with a curated map of
packages that implement cryptography (``rules/libraries.json``). A match is
low-confidence inventory: depending on a crypto library says nothing about
which algorithms the code uses, so these assets never carry a severity.

Only package names in the curated map are ever reported; versions, purls and
manifest paths are copied from the SBOM and re-validated by the scanner.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from .common import FAMILIES

DETECTOR = "zagware:deps"
MAX_SBOM_BYTES = 256 * 1024 * 1024  # a monorepo SBOM can be large; still bounded

_RULES_PATH = Path(__file__).with_name("rules") / "libraries.json"
_RULE_ID = re.compile(r"ZCB-DEP-\d{4}\Z")
# purl types (https://github.com/package-url/purl-spec) the map is keyed on.
_ECOSYSTEMS = ("pypi", "npm", "maven", "golang", "cargo", "gem", "composer", "nuget")


def _load_rules() -> tuple[str, str, dict[str, dict[str, dict]], dict[str, list[tuple[str, dict]]]]:
    raw = _RULES_PATH.read_bytes()
    doc = json.loads(raw)
    rule_id = doc["rule_id"]
    if not _RULE_ID.match(rule_id):
        raise ValueError(f"libraries.json: malformed rule_id {rule_id!r}")
    exact: dict[str, dict[str, dict]] = {}
    prefixes: dict[str, list[tuple[str, dict]]] = {}
    for ecosystem, packages in doc["packages"].items():
        if ecosystem not in _ECOSYSTEMS:
            raise ValueError(f"libraries.json: unknown ecosystem {ecosystem!r}")
        for name, entry in packages.items():
            unknown = [f for f in entry.get("provides", []) if f not in FAMILIES]
            if unknown:
                raise ValueError(f"libraries.json: {ecosystem}/{name}: unknown families {unknown}")
            key = name.lower()
            if key.endswith("*"):
                prefixes.setdefault(ecosystem, []).append((key[:-1], entry))
            elif key in exact.setdefault(ecosystem, {}):
                raise ValueError(f"libraries.json: duplicate {ecosystem}/{name}")
            else:
                exact[ecosystem][key] = entry
    return hashlib.sha256(raw).hexdigest()[:12], rule_id, exact, prefixes


RULES_VERSION, _RULE, _EXACT, _PREFIXES = _load_rules()


def _purl_parts(purl: str) -> tuple[str, str] | None:
    """`pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar` ->
    ("maven", "org.bouncycastle:bcprov-jdk18on"); npm scopes and Go module
    paths keep their slashes. None if not a purl of a mapped type."""
    if not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    ptype, _, rest = body.partition("/")
    ptype = ptype.lower()
    if ptype not in _ECOSYSTEMS or not rest:
        return None
    path = rest.rsplit("@", 1)[0] if "@" in rest else rest
    path = path.replace("%40", "@").replace("%2F", "/").replace("%2f", "/")
    if ptype == "maven":
        group, _, artifact = path.rpartition("/")
        return ptype, f"{group}:{artifact}" if group else artifact
    return ptype, path


def _lookup(ecosystem: str, name: str) -> dict | None:
    key = name.lower()
    entry = _EXACT.get(ecosystem, {}).get(key)
    if entry is not None:
        return entry
    for prefix, candidate in _PREFIXES.get(ecosystem, ()):
        if key.startswith(prefix):
            return candidate
    return None


def match_package(purl: str) -> tuple[str, str, dict] | None:
    """(ecosystem, package name, map entry) for a purl the map knows, else None."""
    parts = _purl_parts(purl)
    if parts is None:
        return None
    entry = _lookup(*parts)
    return (parts[0], parts[1], entry) if entry is not None else None


def _own_package(art: dict) -> bool:
    """True for a package the scanned tree *is*, not one it depends on, as
    Syft marks them (checked against Syft 1.x output for multi-module Maven
    and npm workspace repositories):

    - Maven: a pom.xml's own project carries ``metadata.pomProject``; a
      declared dependency carries ``pomProperties`` instead.
    - npm: a package-lock entry with neither ``resolved`` nor ``integrity``
      is the root package or a workspace link, never a registry download.
    - Cargo workspace members have no purl at all, so they never match.

    Without this, a crypto library's own repository (jjwt, jose) would list
    itself as a dependency."""
    meta = art.get("metadata")
    if not isinstance(meta, dict):
        return False
    if isinstance(meta.get("pomProject"), dict):
        return True
    return ("resolved" in meta and "integrity" in meta
            and not meta.get("resolved") and not meta.get("integrity"))


def scan_sbom(sbom_path: str) -> list[dict]:
    """Library detections for every mapped package in a Syft JSON SBOM, one per
    (package, manifest path), sorted. Raises ValueError for an SBOM that is
    not Syft JSON, so a broken SBOM is never mistaken for "no libraries"."""
    path = Path(sbom_path)
    if path.stat().st_size > MAX_SBOM_BYTES:
        raise ValueError(f"SBOM larger than {MAX_SBOM_BYTES} bytes")
    try:
        doc = json.loads(path.read_bytes())
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"not JSON: {type(exc).__name__}") from exc
    artifacts = doc.get("artifacts") if isinstance(doc, dict) else None
    if not isinstance(artifacts, list):
        raise ValueError("no `artifacts` array (not a Syft JSON SBOM)")
    found: dict[tuple[str, str, str], dict] = {}
    for art in artifacts:
        if not isinstance(art, dict) or not isinstance(art.get("purl"), str) or _own_package(art):
            continue
        hit = match_package(art["purl"])
        if hit is None:
            continue
        ecosystem, name, entry = hit
        locations = art.get("locations") if isinstance(art.get("locations"), list) else []
        paths = [loc.get("path") for loc in locations
                 if isinstance(loc, dict) and isinstance(loc.get("path"), str)] or [""]
        for manifest in paths:
            key = (ecosystem, name, manifest)
            if key in found:
                continue
            found[key] = {
                "name": entry.get("display") or name,
                "ecosystem": ecosystem,
                "version": art.get("version") if isinstance(art.get("version"), str) else "",
                "purl": art["purl"],
                "provides": list(entry.get("provides", [])),
                "note": entry.get("note", ""),
                "file_path": manifest,
                "rule_id": _RULE,
                "detector": DETECTOR,
            }
    return [found[k] for k in sorted(found)]
