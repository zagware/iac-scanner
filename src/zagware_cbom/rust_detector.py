"""CBOM detector for Rust source (docs/specs/cbom.md §7 Phase 4).

Files are tokenized with :mod:`zagware_cbom.lex_rust` (scanned code is never
compiled, expanded or executed) and matched against the data-driven rules in
``rules/rust.json``. Rust picks its crypto mostly by *type and constant
paths* (``Md5::new()``, ``ring::digest::SHA256``, ``Hmac::<Sha1>``,
``ecb::Encryptor::<Aes128>``), so the core of this module is path
resolution: every path is rewritten to its fully-qualified crate path through
the file's ``use`` declarations (groups, ``self``, ``as`` renames, globs),
``extern crate x as y``, or a crate name written in place, and only then
looked up. An ``Md5`` that is not imported, or a local ``struct Sha1``, is
never a match. Generic arguments carry the algorithm for wrappers (HMAC,
PBKDF2, HKDF, block-mode types) and are consumed by them.

Scanned trees are attacker-authored: symlinks are never followed, only
regular files up to ``MAX_FILE_BYTES`` are read, files that mention none of
the known crates are never tokenized, and a detection carries no source text:
``evidence`` is the matched rule symbol, and parameters come from rule tables
or small integer literals.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path

from .clike import Token, literal
from .common import ASSET_TYPES, FAMILIES, MAX_FILE_BYTES, PRIMITIVES, finalize, run_file, walk
from .lex_rust import tokenize

__all__ = ["DETECTOR", "MAX_FILE_BYTES", "RULES_VERSION", "detect_source", "scan"]

DETECTOR = "zagware:rust"

_RULES_PATH = Path(__file__).with_name("rules") / "rust.json"

_FIELDS = ("asset_type", "primitive", "family", "parameter", "mode", "oid")
_RULE_ID = re.compile(r"ZCB-RS-\d{4}\Z")
_SEGMENTS = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_GENERICS = frozenset({"digest", "parameter", "cipher"})
_ENTRY_KEYS = frozenset({*_FIELDS, "is", "display", "arg", "arg_digest", "name_arg", "generic", "digest"})
_RULE_KEYS = frozenset({*_FIELDS, "id", "note", "symbols", "within"})
# Literal ints accepted as parameters (key sizes); bigger ones are not sizes.
_MAX_INT_PARAM = 1_000_000
_MAX_STR_LITERAL = 64
_MAX_SEGMENTS = 16
_MAX_DEPTH = 8
# An identifier after these is being declared or bound, not referenced.
_DECL_BEFORE = frozenset({
    "struct", "enum", "union", "trait", "type", "mod", "fn", "const", "static", "let",
    "as", "crate", "macro_rules",
})
_TYPE_DECLS = frozenset({"struct", "enum", "union", "trait", "type", "mod"})
_VALUE_DECLS = frozenset({"fn", "const", "static"})
_KEYWORDS = frozenset({
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
    "return", "self", "Self", "static", "struct", "super", "trait", "true", "type", "union", "unsafe",
    "use", "where", "while",
})
_LOCAL_HEADS = frozenset({"crate", "self", "super", "Self"})
_PASS_THROUGH_CALLS = frozenset({"Some"})


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


def _segs(path: str) -> tuple[str, ...]:
    return tuple(path.split("::"))


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

class _Table:
    __slots__ = ("name", "entries", "strings")

    def __init__(self, name: str, spec: dict) -> None:
        self.name = name
        if not spec.get("note"):
            raise ValueError(f"table {name}: needs a note")
        self.entries: dict[str, dict] = spec["entries"]
        self.strings: dict[str, str] = spec.get("strings", {})
        for key in (*self.entries, *self.strings):
            if _norm(key) != key:
                raise ValueError(f"table {name}: key {key!r} is not normalised")
        for key, target in self.strings.items():
            if target not in self.entries:
                raise ValueError(f"table {name}: {key!r} -> unknown entry {target!r}")
        for key, entry in self.entries.items():
            _check_fields(f"table {name} entry {key!r}", entry, needs_family=True)
            if set(entry) - set(_FIELDS) - {"display"}:
                raise ValueError(f"table {name} entry {key!r}: unknown keys")

    def get(self, key: str) -> dict | None:
        return self.entries.get(self.strings.get(key, key))


def _check_fields(where: str, entry: dict, needs_family: bool) -> None:
    if needs_family and not entry.get("family"):
        raise ValueError(f"{where}: no family")
    if entry.get("family") and entry["family"] not in FAMILIES:
        raise ValueError(f"{where}: family not in vocabulary")
    if needs_family and not entry.get("primitive"):
        raise ValueError(f"{where}: no primitive")
    if entry.get("primitive") and entry["primitive"] not in PRIMITIVES:
        raise ValueError(f"{where}: primitive not recognised")
    if "asset_type" in entry and entry["asset_type"] not in ASSET_TYPES:
        raise ValueError(f"{where}: asset_type not recognised")
    for f in _FIELDS:
        if f in entry and type(entry[f]) is not str:
            raise ValueError(f"{where}: {f} must be a string")


class _Rule:
    __slots__ = ("id", "within")

    def __init__(self, rid: str, within: frozenset[str]) -> None:
        self.id = rid
        self.within = within


class _Symbol:
    __slots__ = ("rule", "entry", "evidence")

    def __init__(self, rule: _Rule, entry: dict, evidence: str) -> None:
        self.rule, self.entry, self.evidence = rule, entry, evidence


class _Rules:
    def __init__(self) -> None:
        raw = _RULES_PATH.read_bytes()
        doc = json.loads(raw)
        if doc.get("schema") != 1 or not doc.get("about") or not doc.get("attribution"):
            raise ValueError("rust.json: needs schema 1, about and attribution")
        self.tables = {name: _Table(name, spec) for name, spec in doc["tables"].items()}
        if "hash" not in self.tables:
            raise ValueError("rust.json: needs a hash table")
        self.reexports: dict[tuple[str, ...], tuple[str, ...]] = {}
        for src, dst in doc.get("reexports", {}).items():
            if not _SEGMENTS.match(src) or not _SEGMENTS.match(dst) or src == dst:
                raise ValueError(f"reexport {src!r} -> {dst!r} is not a path rewrite")
            self.reexports[_segs(src)] = _segs(dst)
        self.reexport_lens = sorted({len(k) for k in self.reexports}, reverse=True)
        self.by_id: dict[str, _Rule] = {}
        self.symbols: dict[tuple[str, ...], _Symbol] = {}
        for spec in doc["rules"]:
            self._rule(spec)
        self.crates = frozenset(k[0] for k in self.symbols) | frozenset(k[0] for k in self.reexports)
        self.version = hashlib.sha256(raw).hexdigest()[:12]
        self.prefilter = re.compile(
            rb"\b(?:" + b"|".join(re.escape(w.encode()) for w in sorted(self.crates)) + rb")\b")

    def _rule(self, spec: dict) -> None:
        rid = spec.get("id", "")
        if not isinstance(rid, str) or not _RULE_ID.match(rid) or not spec.get("note"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-RS-NNNN id and a note")
        if rid in self.by_id:
            raise ValueError(f"duplicate rule id {rid}")
        if set(spec) - _RULE_KEYS:
            raise ValueError(f"{rid}: unknown keys {sorted(set(spec) - _RULE_KEYS)}")
        within = spec.get("within", [])
        if not isinstance(within, list) or not all(isinstance(w, str) and w.isidentifier() for w in within):
            raise ValueError(f"{rid}: 'within' must list method names")
        rule = _Rule(rid, frozenset(within))
        self.by_id[rid] = rule
        base = {f: spec[f] for f in _FIELDS if f in spec}
        symbols = spec.get("symbols")
        if not isinstance(symbols, dict) or not symbols:
            raise ValueError(f"{rid}: needs symbols")
        for module, members in symbols.items():
            if not _SEGMENTS.match(module) or not isinstance(members, dict) or not members:
                raise ValueError(f"{rid}: bad module {module!r}")
            for member, raw_entry in members.items():
                if not _SEGMENTS.match(member) or not isinstance(raw_entry, dict):
                    raise ValueError(f"{rid}: bad member {member!r}")
                entry = self._entry(f"{rid} {module}::{member}", base, raw_entry)
                key = _segs(module) + _segs(member)
                if key in self.symbols:
                    raise ValueError(f"{'::'.join(key)} matched by {self.symbols[key].rule.id} and {rid}")
                self.symbols[key] = _Symbol(rule, entry, f"{module.rpartition('::')[2]}::{member}")

    def _entry(self, where: str, base: dict, raw: dict) -> dict:
        if set(raw) - _ENTRY_KEYS:
            raise ValueError(f"{where}: unknown keys {sorted(set(raw) - _ENTRY_KEYS)}")
        entry = dict(base)
        ref = raw.get("is")
        if ref is not None:
            table, _, key = str(ref).partition(":")
            target = self.tables[table].entries.get(key) if table in self.tables else None
            if target is None:
                raise ValueError(f"{where}: 'is' names unknown entry {ref!r}")
            entry.update(target)
        entry.update((k, v) for k, v in raw.items() if k != "is")
        generic = entry.get("generic")
        if generic is not None and generic not in _GENERICS:
            raise ValueError(f"{where}: unknown generic {generic!r}")
        for opt in ("arg", "arg_digest"):
            if opt in entry and (type(entry[opt]) is not int or entry[opt] < 0):
                raise ValueError(f"{where}: {opt} must be a non-negative int")
        name_arg = entry.get("name_arg")
        if name_arg is not None:
            if not isinstance(name_arg, dict) or type(name_arg.get("pos")) is not int \
                    or name_arg.get("table") not in self.tables:
                raise ValueError(f"{where}: name_arg needs an int pos and a known table")
        if "digest" in entry and entry["digest"] not in self.tables["hash"].entries:
            raise ValueError(f"{where}: digest {entry['digest']!r} not in the hash table")
        # A cipher wrapper or a name lookup gets its family from elsewhere.
        _check_fields(where, entry, needs_family=generic != "cipher" and name_arg is None)
        entry.setdefault("asset_type", "algorithm")
        for f in ("family", "primitive", "parameter", "mode", "oid"):
            entry.setdefault(f, "")
        return entry

    def rewrite(self, path: tuple[str, ...]) -> tuple[str, ...]:
        for _ in range(4):
            for n in self.reexport_lens:
                if n <= len(path) and path[:n] in self.reexports:
                    path = self.reexports[path[:n]] + path[n:]
                    break
            else:
                return path
        return path

    def lookup(self, path: tuple[str, ...]) -> tuple[_Symbol, int] | None:
        for n in range(min(len(path), _MAX_SEGMENTS), 1, -1):
            sym = self.symbols.get(path[:n])
            if sym is not None:
                return sym, n
        return None


_RULES = _Rules()
RULES_VERSION = _RULES.version


# --------------------------------------------------------------------------
# Source
# --------------------------------------------------------------------------

def _is(tok: Token | None, value: str) -> bool:
    return tok is not None and tok.kind == "punct" and tok.value == value


class _Path:
    __slots__ = ("segs", "idxs", "gens", "end", "leading")

    def __init__(self) -> None:
        self.segs: list[str] = []
        self.idxs: list[int] = []
        self.gens: dict[int, list[tuple[int, int]]] = {}
        self.end = 0
        self.leading = False


class _Source:
    def __init__(self, toks: list[Token], file_path: str) -> None:
        self.t = toks
        self.n = len(toks)
        self.path = file_path
        self.uses: dict[str, tuple[str, ...]] = {}
        self.globs: list[tuple[str, ...]] = []
        self.local_types: set[str] = set()
        self.local_values: set[str] = set()
        self.skip = bytearray(self.n)
        self.parent = [-1] * self.n
        self.consts: dict[str, str | int] = {}
        self.consumed: set[int] = set()
        self.out: list[dict] = []
        self.soft: set[int] = set()
        # methods -> names of bindings passed whole (``&x``, ``x``) to those calls.
        self._passed: dict[frozenset[str], set[str]] = {}

    def tok(self, k: int) -> Token | None:
        return self.t[k] if 0 <= k < self.n else None

    def _colons(self, k: int) -> bool:
        return _is(self.tok(k), ":") and _is(self.tok(k + 1), ":")

    # ---- file-level facts ------------------------------------------------

    def header(self) -> None:
        t = self.t
        stack: list[int] = []
        count: dict[str, int] = {}
        literals: dict[str, str | int] = {}
        for k, tok in enumerate(t):
            self.parent[k] = stack[-1] if stack else -1
            if tok.kind == "punct":
                if tok.value in "([{":
                    stack.append(k)
                elif tok.value in ")]}":
                    if stack:
                        stack.pop()
                elif tok.value == "=" and not _is(self.tok(k + 1), "=") and not _is(self.tok(k + 1), ">"):
                    self._assignment(k, count)
                continue
            if tok.kind != "ident" or self.skip[k]:
                continue
            word = tok.value
            prev = self.tok(k - 1)
            if prev is not None and (_is(prev, ".") or _is(prev, ":")):
                continue
            if word == "use":
                self._use(k)
            elif word == "extern" and self._ident(k + 1, "crate"):
                self._extern_crate(k)
            elif word in _TYPE_DECLS or word in _VALUE_DECLS or word == "let":
                j = k + 1
                while self._ident(j, "mut") or self._ident(j, "ref"):
                    j += 1
                name = self.tok(j)
                if name is None or name.kind != "ident" or name.value in _KEYWORDS:
                    continue
                if word in _TYPE_DECLS:
                    self.local_types.add(name.value)
                elif word in _VALUE_DECLS:
                    self.local_values.add(name.value)
                if word in ("const", "static", "let"):
                    count[name.value] = count.get(name.value, 0) + 1
                    lit = self._bound_literal(j)
                    if lit is not None:
                        literals[name.value] = lit
        self.consts = {name: v for name, v in literals.items() if count.get(name) == 1}

    def _ident(self, k: int, value: str) -> bool:
        tok = self.tok(k)
        return tok is not None and tok.kind == "ident" and tok.value == value

    def _assignment(self, k: int, count: dict[str, int]) -> None:
        """``x = …`` / ``x += …`` outside a let/const/static binding counts as a reassignment."""
        prev = self.tok(k - 1)
        if prev is not None and prev.kind == "punct" and prev.value in "+-*/%&|^<>!":
            if prev.value in "<>!":
                return
            prev = self.tok(k - 2)
            target_at = k - 2
        else:
            target_at = k - 1
        if prev is None or prev.kind != "ident":
            return
        before = self.tok(target_at - 1)
        if before is not None and before.kind == "ident" and before.value in ("let", "mut", "ref", "const", "static"):
            return
        if _is(before, "."):
            return
        count[prev.value] = count.get(prev.value, 0) + 1

    def _bound_literal(self, name_at: int) -> str | int | None:
        """The literal a ``let``/``const``/``static`` binds the name at ``name_at`` to."""
        depth = 0
        for q in range(name_at + 1, min(self.n, name_at + 40)):
            tok = self.t[q]
            if tok.kind != "punct":
                continue
            if tok.value in "([{<":
                depth += 1
            elif tok.value in ")]}>":
                depth -= 1
            elif tok.value == ";" and depth <= 0:
                return None
            elif tok.value == "=" and depth <= 0:
                value, after = self.tok(q + 1), self.tok(q + 2)
                if value is None or value.kind not in ("number", "string") or not _is(after, ";"):
                    return None
                return literal([value])
        return None

    def _use(self, k: int) -> None:
        end = self._use_tree(k + 1, (), 0)
        while end < self.n and not _is(self.t[end], ";") and end - k < 4096:
            if _is(self.t[end], "{") or _is(self.t[end], "}"):
                break
            end += 1
        stop = min(self.n, end + 1)
        self.skip[k:stop] = b"\x01" * (stop - k)

    def _use_tree(self, k: int, prefix: tuple[str, ...], depth: int) -> int:
        """Parse one use tree at ``k`` under ``prefix``; index after it."""
        if depth > _MAX_DEPTH:
            return k
        segs = prefix
        if not prefix and self._colons(k):
            k += 2
        while k < self.n:
            tok = self.t[k]
            if tok.kind == "ident":
                name = tok.value
                k += 1
                if self._colons(k):
                    segs = segs + (name,)
                    k += 2
                    continue
                path = segs + (name,)
                alias = name
                if name == "self":
                    path = segs
                    alias = segs[-1] if segs else ""
                if self._ident(k, "as"):
                    nxt = self.tok(k + 1)
                    alias = nxt.value if nxt is not None and nxt.kind == "ident" else ""
                    k += 2
                if alias and alias != "_" and path:
                    self.uses[alias] = path
                return k
            if _is(tok, "*"):
                if segs:
                    self.globs.append(segs)
                return k + 1
            if _is(tok, "{"):
                k += 1
                while k < self.n:
                    if _is(self.t[k], "}"):
                        return k + 1
                    nxt = self._use_tree(k, segs, depth + 1)
                    if nxt == k:
                        return k
                    k = nxt
                    if _is(self.tok(k), ","):
                        k += 1
                    elif not _is(self.tok(k), "}"):
                        return k
                return k
            return k
        return k

    def _extern_crate(self, k: int) -> None:
        name, as_, alias = self.tok(k + 2), self.tok(k + 3), self.tok(k + 4)
        stop = k + 3
        if name is not None and name.kind == "ident" and as_ is not None and as_.kind == "ident" \
                and as_.value == "as" and alias is not None and alias.kind == "ident":
            self.uses[alias.value] = (name.value,)
            stop = k + 5
        stop = min(self.n, stop + 1)
        self.skip[k:stop] = b"\x01" * (stop - k)

    # ---- paths -----------------------------------------------------------

    def path_start(self, i: int) -> bool | None:
        """None if the identifier at ``i`` does not start a path, else
        whether the path has a leading ``::``."""
        prev = self.tok(i - 1)
        if prev is None:
            return False
        if _is(prev, "."):
            return None
        if _is(prev, ":") and _is(self.tok(i - 2), ":"):
            before = self.tok(i - 3)
            if before is not None and (before.kind == "ident" or _is(before, ">")):
                return None
            return True
        if prev.kind == "ident" and prev.value in _DECL_BEFORE:
            return None
        return False

    def parse_path(self, i: int) -> _Path:
        p = _Path()
        k = i
        while k < self.n and len(p.segs) < _MAX_SEGMENTS:
            tok = self.t[k]
            if tok.kind != "ident":
                break
            p.segs.append(tok.value)
            p.idxs.append(k)
            k += 1
            if not self._colons(k):
                break
            nxt = self.tok(k + 2)
            if _is(nxt, "<"):
                got = self.angle(k + 2)
                if got is None:
                    break
                p.gens[len(p.segs) - 1], close = got
                k = close + 1
                if self._colons(k) and (t := self.tok(k + 2)) is not None and t.kind == "ident":
                    k += 2
                    continue
                break
            if nxt is not None and nxt.kind == "ident":
                k += 2
                continue
            break
        p.end = k
        return p

    def angle(self, open_k: int) -> tuple[list[tuple[int, int]], int] | None:
        """Top-level argument ranges of the generic list opening at ``open_k``, and its ``>``."""
        depth = brackets = 0
        start = open_k + 1
        out: list[tuple[int, int]] = []
        for k in range(open_k, min(self.n, open_k + 256)):
            tok = self.t[k]
            if tok.kind != "punct":
                continue
            v = tok.value
            if v in "([{":
                brackets += 1
            elif v in ")]}":
                brackets -= 1
                if brackets < 0:
                    return None
            elif brackets == 0:
                if v == "<":
                    depth += 1
                elif v == ">" and not _is(self.tok(k - 1), "-"):
                    depth -= 1
                    if depth == 0:
                        if start < k:
                            out.append((start, k))
                        return out, k
                elif v == "," and depth == 1:
                    out.append((start, k))
                    start = k + 1
                elif v == ";":
                    return None
        return None

    def resolve(self, p: _Path) -> tuple[str, ...] | None:
        segs = tuple(p.segs)
        head = segs[0]
        if p.leading:
            base = segs
        elif head in _LOCAL_HEADS:
            return None
        elif head in self.uses:
            base = self.uses[head] + segs[1:]
        elif head in self.local_types or (len(segs) == 1 and head in self.local_values):
            return None
        elif head in _RULES.crates:
            base = segs
        else:
            for glob in self.globs:
                cand = _RULES.rewrite(glob + segs)
                if _RULES.lookup(cand) is not None:
                    return cand
            return None
        return _RULES.rewrite(base)

    def symbol_at(self, s: int, e: int) -> tuple[_Symbol, _Path, int] | None:
        """The symbol named by the path starting the token range [s, e), with
        the parsed path and the source segment index the match ends on."""
        while s < e and (_is(self.t[s], "&") or (self.t[s].kind == "ident" and self.t[s].value in ("mut", "dyn", "impl"))):
            s += 1
        leading = False
        if s + 2 < e and self._colons(s):
            leading, s = True, s + 2
        if s >= e or self.t[s].kind != "ident":
            return None
        p = self.parse_path(s)
        p.leading = leading
        return self._match(p)

    def _match(self, p: _Path) -> tuple[_Symbol, _Path, int] | None:
        if not p.segs or (_is(self.tok(p.end), "!") and not _is(self.tok(p.end + 1), "=")):
            return None  # a macro invocation (`sha2::Sha256!(…)`), not a path
        canon = self.resolve(p)
        if canon is None:
            return None
        hit = _RULES.lookup(canon)
        if hit is None:
            return None
        sym, length = hit
        last = min(max(len(p.segs) - 1 - (len(canon) - length), 0), len(p.segs) - 1)
        return sym, p, last

    def generics(self, p: _Path, last: int) -> list[tuple[int, int]] | None:
        if last in p.gens:
            return p.gens[last]
        if last == len(p.segs) - 1 and _is(self.tok(p.end), "<"):
            got = self.angle(p.end)
            if got is not None:
                p.end = got[1] + 1
                return got[0]
        return None

    def call_args(self, p: _Path, last: int) -> list[tuple[int, int]] | None:
        """Top-level argument ranges [start, end) of the call the path ends in."""
        if last != len(p.segs) - 1 or not _is(self.tok(p.end), "("):
            return None
        out: list[tuple[int, int]] = []
        start, depth = p.end + 1, 0
        for k in range(p.end + 1, self.n):
            tok = self.t[k]
            if tok.kind != "punct":
                continue
            if tok.value in "([{":
                depth += 1
            elif tok.value in ")]}":
                if depth == 0:
                    if start < k:
                        out.append((start, k))
                    return out
                depth -= 1
            elif tok.value == "," and depth == 0:
                out.append((start, k))
                start = k + 1
        return None

    def value(self, rng: tuple[int, int]) -> str | int | None:
        """A literal (or single-binding constant) filling the whole range."""
        s, e = rng
        if e - s != 1:
            return None
        tok = self.t[s]
        if tok.kind == "ident":
            return self.consts.get(tok.value)
        return literal([tok])

    # ---- typed arguments -------------------------------------------------

    def nested(self, s: int, e: int, depth: int = 0) -> dict | None:
        """The entry a type or digest argument names, consuming its path.
        A digest-generic wrapper (``Hmac<Sha256>``) yields its digest."""
        found = self.symbol_at(s, e)
        if found is None or depth > _MAX_DEPTH:
            return None
        sym, p, last = found
        self.consumed.add(p.idxs[0])
        entry = sym.entry
        if entry.get("generic") == "digest" and "display" not in entry:
            gens = self.generics(p, last)
            inner = self.nested(*gens[0], depth + 1) if gens else None
            return inner if inner is not None and "display" in inner else None
        return entry

    # ---- matching --------------------------------------------------------

    def run(self) -> list[dict]:
        self.header()
        t = self.t
        for i in range(self.n):
            if t[i].kind != "ident" or self.skip[i] or i in self.consumed:
                continue
            leading = self.path_start(i)
            if leading is None:
                continue
            p = self.parse_path(i)
            p.leading = leading
            found = self._match(p)
            if found is not None:
                self.apply(*found)
        strong = {(d["asset_type"], d["family"], d["mode"]) for d in self.out if d["parameter"]}
        return [d for d in self.out
                if not (id(d) in self.soft and (d["asset_type"], d["family"], d["mode"]) in strong)]

    def within(self, i: int, methods: frozenset[str]) -> bool:
        """Whether the path at *i* is an argument of a call to one of
        *methods*, directly or as part of a ``const``/``static``/``let``
        binding whose name is passed to such a call."""
        t = self.t
        top, o = i, self.parent[i]
        for _ in range(_MAX_DEPTH):
            if o < 0 or t[o].value == "{":
                name = self._binding_name(top)
                return name is not None and name in self._passed_names(methods)
            if t[o].value == "(":
                prev = self.tok(o - 1)
                if prev is not None and prev.kind == "ident":
                    if prev.value in methods:
                        return True
                    if prev.value not in _PASS_THROUGH_CALLS:
                        return False
            top, o = o, self.parent[o]
        return False

    def _binding_name(self, top: int) -> str | None:
        """The name a ``const``/``static``/``let`` binds when the expression
        starting at *top* is its whole initializer (``= &[…]``, ``= vec![…]``)."""
        k = top - 1
        while _is(self.tok(k), "&") or self._ident(k, "mut"):
            k -= 1
        if _is(self.tok(k), "!") and self._ident(k - 1, "vec"):
            k -= 2
        if not _is(self.tok(k), "="):
            return None
        # Back over an optional type annotation to the binding keyword.
        depth = 0
        for q in range(k - 1, max(-1, k - 64), -1):
            tok = self.t[q]
            if tok.kind == "punct":
                if tok.value in ")]}>":
                    depth += 1
                elif tok.value in "([{<":
                    depth -= 1
                    if depth < 0:
                        return None
                elif tok.value == ";" and depth == 0:
                    return None
                continue
            if depth == 0 and tok.kind == "ident" and tok.value in ("const", "static", "let"):
                j = q + 1
                while self._ident(j, "mut") or self._ident(j, "ref"):
                    j += 1
                name = self.tok(j)
                return name.value if name is not None and name.kind == "ident" else None
        return None

    def _passed_names(self, methods: frozenset[str]) -> set[str]:
        """Names passed as a whole argument (``x``, ``&x``) to a call of one of
        *methods*. One pass over the tokens whose parent is such a call's ``(``."""
        cached = self._passed.get(methods)
        if cached is not None:
            return cached
        t, parent, names = self.t, self.parent, set()
        args: dict[int, list[Token]] = {}
        for k in range(1, self.n):
            prev = t[k - 1]
            if _is(t[k], "(") and prev.kind == "ident" and prev.value in methods:
                args[k] = []
        if args:
            for q in range(self.n):
                arg = args.get(parent[q])
                if arg is None:
                    continue
                tok = t[q]
                if tok.kind == "punct" and tok.value in ",)]}":
                    # The call's own closer (and its commas) have the call's ( as parent.
                    while arg and (_is(arg[0], "&") or self._is_mut(arg[0])):
                        arg.pop(0)
                    if len(arg) == 1 and arg[0].kind == "ident":
                        names.add(arg[0].value)
                    arg.clear()
                else:
                    arg.append(tok)
        self._passed[methods] = names
        return names

    @staticmethod
    def _is_mut(tok: Token) -> bool:
        return tok.kind == "ident" and tok.value == "mut"

    def apply(self, sym: _Symbol, p: _Path, last: int) -> None:
        entry = sym.entry
        rule = sym.rule
        if rule.within and not self.within(p.idxs[0], rule.within):
            return
        det = {f: entry[f] for f in _FIELDS}
        soft = True
        generic = entry.get("generic")
        if generic is not None:
            gens = self.generics(p, last)
            arg = self.nested(*gens[0]) if gens else None
            if generic == "cipher":
                if arg is None or not arg.get("family"):
                    return
                det["family"] = arg["family"]
                det["parameter"] = arg.get("parameter", "")
                det["primitive"] = entry.get("primitive") or arg["primitive"]
            elif arg is not None:
                det["parameter"] = arg.get("display", "") if generic == "digest" else arg.get("parameter", "")
        if "arg" in entry or "arg_digest" in entry or "name_arg" in entry:
            soft = False
            args = self.call_args(p, last)
            if "arg" in entry and args is not None and entry["arg"] < len(args):
                v = self.value(args[entry["arg"]])
                if type(v) is int and 0 < v <= _MAX_INT_PARAM:
                    det["parameter"] = str(v)
            if "arg_digest" in entry and args is not None and entry["arg_digest"] < len(args):
                digest = self.nested(*args[entry["arg_digest"]])
                if digest is not None and "display" in digest:
                    det["parameter"] = digest["display"]
            if "name_arg" in entry:
                spec = entry["name_arg"]
                v = self.value(args[spec["pos"]]) if args is not None and spec["pos"] < len(args) else None
                if type(v) is not str or len(v) > _MAX_STR_LITERAL:
                    return
                named = _RULES.tables[spec["table"]].get(_norm(v))
                if named is None:
                    return
                for f in _FIELDS:
                    if f in named:
                        det[f] = named[f]
        if not det["family"]:
            return
        line = self.t[p.idxs[last]].line
        self.emit(det, rule, line, sym.evidence, soft and not det["parameter"])
        if "digest" in entry:
            digest = _RULES.tables["hash"].entries[entry["digest"]]
            self.emit({f: digest.get(f, "algorithm" if f == "asset_type" else "") for f in _FIELDS},
                      rule, line, sym.evidence, False)

    def emit(self, fields: dict, rule: _Rule, line: int, evidence: str, soft: bool) -> None:
        det = dict(fields)
        det.update(file_path=self.path, line=line, rule_id=rule.id, evidence=evidence, detector=DETECTOR)
        self.out.append(det)
        if soft:
            self.soft.add(id(det))


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

def detect_source(src: str, file_path: str) -> list[dict]:
    """Detections for one Rust file's text (unsorted)."""
    return _Source(tokenize(src), file_path).run()


def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every ``*.rs`` file under ``root``, sorted by
    (file_path, line, rule_id, ...). ``is_excluded`` gets repo-relative POSIX
    paths of directories (no trailing slash; True prunes the subtree) and of
    files. ``.git`` is always skipped and symlinks are never followed.
    ``stats``, if given, receives counters: files_seen, files_parsed (files
    that passed the byte prefilter and were tokenized), files_skipped (not
    regular / too large / unreadable) and files_prefiltered (could not match,
    never tokenized)."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "files_prefiltered": 0}
    found: list[dict] = []
    for rel, data in walk(root, is_excluded, lambda name: name.endswith(".rs"), counts):
        if not _RULES.prefilter.search(data):
            counts["files_prefiltered"] += 1
            continue
        counts["files_parsed"] += 1
        found.extend(run_file(counts, rel, lambda: detect_source(data.decode("utf-8", errors="replace"), rel)))
    if stats is not None:
        stats.update(counts)
    return finalize(found)
