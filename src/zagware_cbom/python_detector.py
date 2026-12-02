"""CBOM detector for Python source (docs/specs/cbom.md §7 Phase 2).

Parses ``*.py`` files with the stdlib :mod:`ast` (scanned code is never
imported or executed), resolves import aliases to fully-qualified names and
matches them against the data-driven rules in ``rules/python.json``. Output is
the detection dict shared with the Go detector; classification is the
scanner's job.

Scanned trees are attacker-authored: symlinks are never followed, only
regular files up to ``MAX_FILE_BYTES`` are read, unparsable files are
skipped, and a detection carries no source text beyond its ``evidence``
symbol (always one of the rule symbols) and table-derived or small-integer
parameters.
"""
from __future__ import annotations

import ast
import hashlib
import json
import logging
import os
import re
import stat
import typing
from collections.abc import Callable
from pathlib import Path

DETECTOR = "zagware:python"
MAX_FILE_BYTES = 1024 * 1024

_RULES_PATH = Path(__file__).with_name("rules") / "python.json"
_log = logging.getLogger(__name__)

FAMILIES = frozenset({
    "RSA", "DSA", "DH", "ECDSA", "ECDH", "EdDSA", "X25519", "X448", "ElGamal", "ML-KEM",
    "ML-DSA", "SLH-DSA", "LMS", "XMSS", "FN-DSA", "Hybrid-KEM", "AES", "ChaCha20-Poly1305",
    "ChaCha20", "XSalsa20-Poly1305", "Salsa20", "DES", "3DES", "RC2", "RC4", "Blowfish",
    "CAST5", "Twofish", "MD2", "MD4", "MD5", "SHA-1", "SHA-2", "SHA-3", "BLAKE2", "RIPEMD-160",
    "HMAC", "PBKDF2", "HKDF", "scrypt", "Argon2", "bcrypt", "TLS", "DTLS", "SSL", "CSPRNG",
    "JWT-none",
})
PRIMITIVES = frozenset({
    "pke", "signature", "kem", "key-agree", "hash", "mac", "block-cipher", "stream-cipher",
    "ae", "kdf", "drbg", "other",
})
ASSET_TYPES = frozenset({"algorithm", "protocol", "related-crypto-material"})
_FIELDS = ("asset_type", "primitive", "family", "parameter", "mode", "oid")
_RULE_ID = re.compile(r"ZCB-PY-\d{4}\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
# Literal ints accepted as parameters (key sizes); bigger ones are not sizes.
_MAX_INT_PARAM = 1_000_000
_MAX_STR_LITERAL = 64


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


class _Table:
    __slots__ = ("entries", "strings", "symbols", "suffixes")

    def __init__(self, name: str, spec: dict) -> None:
        self.entries: dict[str, dict] = spec["entries"]
        self.strings: dict[str, str] = spec.get("strings", {})
        self.symbols: dict[str, str] = spec.get("symbols", {})
        self.suffixes: dict[str, str] = spec.get("suffixes", {})
        for key in (*self.entries, *self.strings):
            if _norm(key) != key:
                raise ValueError(f"table {name}: key {key!r} is not normalised")
        for mapping in (self.strings, self.symbols, self.suffixes):
            for key, target in mapping.items():
                if target not in self.entries:
                    raise ValueError(f"table {name}: {key!r} -> unknown entry {target!r}")
        for key, entry in self.entries.items():
            if entry.get("family", "JWT-none") not in FAMILIES:
                raise ValueError(f"table {name}: entry {key!r} family not in vocabulary")
            if entry.get("primitive", "other") not in PRIMITIVES:
                raise ValueError(f"table {name}: entry {key!r} primitive not recognised")

    def by_string(self, key: str) -> dict | None:
        return self.entries.get(self.strings.get(key, key))

    def by_symbol(self, qualname: str) -> dict | None:
        target = self.symbols.get(qualname)
        if target is None and self.suffixes:
            target = self.suffixes.get(qualname.rpartition(".")[2])
        return None if target is None else self.entries[target]


class _Arg:
    __slots__ = ("pos", "kw", "table", "fields", "default")

    def __init__(self, rule_id: str, spec: dict, tables: dict[str, _Table]) -> None:
        self.pos: int | None = spec.get("pos")
        self.kw: str | None = spec.get("kw")
        if self.pos is None and self.kw is None:
            raise ValueError(f"{rule_id}: argument needs pos or kw")
        table = spec.get("table")
        if table is not None and table not in tables:
            raise ValueError(f"{rule_id}: unknown table {table!r}")
        self.table: _Table | None = tables[table] if table else None
        self.fields = _fields(rule_id, spec["fields"], self.table)
        self.default = None
        if "default" in spec:
            self.default = _literal_entry(spec["default"], self.table)
            if self.default is None:
                raise ValueError(f"{rule_id}: default {spec['default']!r} does not resolve")


class _Rule:
    __slots__ = ("id", "on", "symbols", "base", "self_table", "self_fields", "args")

    def __init__(self, spec: dict, tables: dict[str, _Table]) -> None:
        rid = spec["id"]
        if not _RULE_ID.match(rid) or not spec.get("note") or not spec.get("symbols"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-PY-NNNN id, a note and symbols")
        self.id: str = rid
        self.on = frozenset(spec.get("on", ("call",)))
        if not self.on or not self.on <= {"call", "ref"}:
            raise ValueError(f"{rid}: 'on' must be call and/or ref")
        self.symbols: list[str] = spec["symbols"]
        self.base = {f: spec.get(f, "") for f in _FIELDS}
        if self.base["asset_type"] not in ASSET_TYPES:
            raise ValueError(f"{rid}: bad asset_type")
        self.self_table: _Table | None = None
        self.self_fields: dict[str, str] = {}
        if "self" in spec:
            self.self_table = tables[spec["self"]["table"]]
            self.self_fields = _fields(rid, spec["self"]["fields"], self.self_table)
            for symbol in self.symbols:
                if self.self_table.by_symbol(symbol) is None:
                    raise ValueError(f"{rid}: symbol {symbol} missing from its self table")
        self.args = [_Arg(rid, a, tables) for a in spec.get("args", ())]
        sets_family = ("family" in self.self_fields
                       or any("family" in a.fields for a in self.args))
        if self.base["family"]:
            if self.base["family"] not in FAMILIES:
                raise ValueError(f"{rid}: family not in vocabulary")
        elif not sets_family:
            raise ValueError(f"{rid}: no family and nothing extracts one")
        if self.base["primitive"] and self.base["primitive"] not in PRIMITIVES:
            raise ValueError(f"{rid}: primitive not recognised")


def _fields(rule_id: str, spec: list | dict, table: _Table | None) -> dict[str, str]:
    fields = {f: f for f in spec} if isinstance(spec, list) else dict(spec)
    for target, source in fields.items():
        if target not in _FIELDS:
            raise ValueError(f"{rule_id}: cannot set field {target!r}")
        if table is None:
            if source != "value":
                raise ValueError(f"{rule_id}: literal extractor can only copy 'value'")
        elif any(source not in e for e in table.entries.values()):
            raise ValueError(f"{rule_id}: table entries lack field {source!r}")
    return fields


def _literal_entry(value: object, table: _Table | None) -> dict | None:
    """Table entry (or {"value": ...} without a table) for a literal, else None."""
    if type(value) is int:
        if not 0 < value <= _MAX_INT_PARAM:
            return None
        key = str(value)
        return {"value": key} if table is None else table.by_string(key)
    if type(value) is str and table is not None and len(value) <= _MAX_STR_LITERAL:
        return table.by_string(_norm(value))
    return None


def _load_rules() -> tuple[str, dict[str, str], dict[str, _Rule], dict[str, _Rule], frozenset[str], re.Pattern[bytes]]:
    raw = _RULES_PATH.read_bytes()
    doc = json.loads(raw)
    tables = {name: _Table(name, spec) for name, spec in doc["tables"].items()}
    call_rules: dict[str, _Rule] = {}
    ref_rules: dict[str, _Rule] = {}
    seen_ids: set[str] = set()
    symbols: set[str] = set()
    for spec in doc["rules"]:
        rule = _Rule(spec, tables)
        if rule.id in seen_ids:
            raise ValueError(f"duplicate rule id {rule.id}")
        seen_ids.add(rule.id)
        for symbol in rule.symbols:
            for kind, index in (("call", call_rules), ("ref", ref_rules)):
                if kind in rule.on:
                    if symbol in index:
                        raise ValueError(f"{symbol} matched by {index[symbol].id} and {rule.id}")
                    index[symbol] = rule
            symbols.add(symbol)
    for table in tables.values():
        symbols.update(table.symbols)
    aliases: dict[str, str] = doc.get("aliases", {})
    # Every dotted prefix of a known symbol: a star import only binds names
    # that lead to one.
    prefixes = set()
    for symbol in symbols:
        parts = symbol.replace("()", "").split(".")
        prefixes.update(".".join(parts[:i]) for i in range(1, len(parts) + 1))
    # A file can only resolve a rule symbol through an import naming its root
    # module, so files mentioning none of the roots are not parsed at all.
    roots = {p.split(".")[0] for p in (*prefixes, *aliases)}
    prefilter = re.compile(rb"\b(?:" + b"|".join(re.escape(r.encode()) for r in sorted(roots)) + rb")\b")
    version = hashlib.sha256(raw).hexdigest()[:12]
    return version, aliases, call_rules, ref_rules, frozenset(prefixes), prefilter


RULES_VERSION, _ALIASES, _CALL_RULES, _REF_RULES, _KNOWN_PREFIXES, _PREFILTER = _load_rules()


def _canonical(qualname: str) -> str:
    """Rewrite the longest aliased dotted prefix (Cryptodome -> Crypto, ...)."""
    if not _ALIASES:
        return qualname
    end = len(qualname)
    while end > 0:
        prefix = qualname[:end]
        target = _ALIASES.get(prefix)
        if target is not None:
            return target + qualname[end:]
        end = qualname.rfind(".", 0, end)
    return qualname


# --------------------------------------------------------------------------
# Scopes and name resolution
# --------------------------------------------------------------------------

_NOT_FOUND = object()


class _Scope:
    """Flow-insensitive bindings of one Python scope. An import binding wins
    over plain assignments in the same scope (``try: import X`` / ``except:
    X = None``); def/class/parameter/relative-import bindings hide imports
    from enclosing scopes; a name assigned exactly once from a call is an
    instance of that call's result (``key = crypto.PKey()``)."""

    __slots__ = ("kind", "parent", "module", "imports", "defs", "assigns", "declared",
                 "stars", "cache")

    def __init__(self, kind: str, parent: _Scope | None) -> None:
        self.kind = kind
        self.parent = parent
        self.module: _Scope = parent.module if parent is not None else self
        self.imports: dict[str, str] = {}
        self.defs: set[str] = set()
        self.assigns: dict[str, list[ast.Call | None]] = {}
        self.declared: dict[str, str] = {}
        self.stars: list[str] = []
        self.cache: dict[str, object] = {}

    def _target(self, name: str) -> _Scope | None:
        how = self.declared.get(name)
        if how is None:
            return self
        return self.module if how == "global" else None

    def bind_import(self, name: str, qualname: str) -> None:
        scope = self._target(name)
        if scope is not None:
            scope.imports.setdefault(name, qualname)

    def bind_def(self, name: str) -> None:
        scope = self._target(name)
        if scope is not None:
            scope.defs.add(name)

    def bind_assign(self, name: str, call: ast.Call | None = None) -> None:
        scope = self._target(name)
        if scope is not None:
            scope.assigns.setdefault(name, []).append(call)


def _binding(scope: _Scope, name: str) -> object:
    """Raw qualname bound to ``name`` in ``scope`` itself, None if bound to
    something unresolvable, _NOT_FOUND if the scope does not bind it."""
    cached = scope.cache.get(name, _NOT_FOUND)
    if cached is not _NOT_FOUND or name in scope.cache:
        return cached
    scope.cache[name] = None  # recursion guard for ``a = a()``
    result: object = _NOT_FOUND
    if name in scope.imports:
        result = scope.imports[name]
    elif name in scope.defs:
        result = None
    elif name in scope.assigns:
        values = scope.assigns[name]
        result = None
        if len(values) == 1 and values[0] is not None:
            func = _resolve(values[0].func, scope)
            result = None if func is None else func + "()"
    elif scope.stars:
        for module in scope.stars:
            candidate = f"{module}.{name}"
            if _canonical(candidate) in _KNOWN_PREFIXES:
                result = candidate
                break
    scope.cache[name] = result
    return result


def _lookup(scope: _Scope, name: str) -> str | None:
    current: _Scope | None = scope
    first = True
    while current is not None:
        if current.kind == "class" and not first:
            current = current.parent  # class bodies are invisible to nested scopes
            continue
        how = current.declared.get(name)
        if how == "global":
            current, first = current.module, False
            continue
        if how == "nonlocal":
            current, first = current.parent, False
            continue
        found = _binding(current, name)
        if found is not _NOT_FOUND:
            return found  # type: ignore[return-value]
        current, first = current.parent, False
    return None


def _resolve(node: ast.expr, scope: _Scope) -> str | None:
    """Raw dotted name of a Name/Attribute chain; ``f()`` in a chain becomes
    ``<f>()`` (an instance of f's result). None when not resolvable."""
    attrs: list[str] = []
    while True:
        kind = type(node)
        if kind is ast.Attribute:
            attrs.append(node.attr)  # type: ignore[union-attr]
            node = node.value  # type: ignore[union-attr]
        elif kind is ast.Name:
            base = _lookup(scope, node.id)  # type: ignore[union-attr]
            break
        elif kind is ast.Call:
            func = _resolve(node.func, scope)  # type: ignore[union-attr]
            base = None if func is None else func + "()"
            break
        else:
            return None
    if base is None:
        return None
    if attrs:
        attrs.reverse()
        return base + "." + ".".join(attrs)
    return base


# --------------------------------------------------------------------------
# Pass A: scopes, bindings and candidate nodes (iterative, so deeply nested
# expressions cannot exhaust the interpreter stack)
# --------------------------------------------------------------------------

_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
# Operator and context singletons carry nothing to resolve.
_LEAF_TYPES = (ast.expr_context, ast.operator, ast.boolop, ast.unaryop, ast.cmpop)
_CHILD_FIELDS: dict[type, tuple[str, ...]] = {}


def _node_classes(annotation: object) -> list[type]:
    if isinstance(annotation, type):
        return [annotation]
    return [c for a in typing.get_args(annotation) for c in _node_classes(a)]


def _child_fields(cls: type) -> tuple[str, ...]:
    """Fields of ``cls`` that can hold child nodes worth visiting (from
    ``_field_types``, Python 3.13+), cached per node class."""
    fields = _CHILD_FIELDS.get(cls)
    if fields is None:
        types = getattr(cls, "_field_types", None)
        if types is None:
            fields = cls._fields  # type: ignore[attr-defined]
        else:
            fields = tuple(
                name for name in cls._fields  # type: ignore[attr-defined]
                if any(issubclass(c, ast.AST) and not issubclass(c, _LEAF_TYPES)
                       for c in _node_classes(types.get(name)))
            )
        _CHILD_FIELDS[cls] = fields
    return fields


def _children(node: ast.AST, scope: _Scope) -> list[tuple[ast.AST, _Scope]]:
    out = []
    for name in _child_fields(type(node)):
        value = getattr(node, name, None)
        if type(value) is list:
            out.extend((c, scope) for c in value if isinstance(c, ast.AST))
        elif isinstance(value, ast.AST):
            out.append((value, scope))
    return out


def _arguments(args: ast.arguments, inner: _Scope, outer: _Scope, todo: list) -> None:
    for a in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
        if a is not None:
            inner.bind_def(a.arg)
            if a.annotation is not None:
                todo.append((a.annotation, outer))
    todo.extend((d, outer) for d in (*args.defaults, *args.kw_defaults) if d is not None)


def _collect(tree: ast.Module) -> list[tuple[ast.expr, _Scope, bool]]:
    """Pre-order (parents before children, siblings in source order) list of
    (node, scope, is_call): every Call, and every outermost Name/Attribute
    load that is not a call's callee."""
    module = _Scope("module", None)
    records: list[tuple[ast.expr, _Scope, bool]] = []
    hidden: set[int] = set()  # callees and inner links of attribute chains
    bound: set[int] = set()   # Name targets already bound by their Assign
    stack: list[tuple[ast.AST, _Scope]] = [(tree, module)]
    while stack:
        node, scope = stack.pop()
        kind = type(node)
        todo: list[tuple[ast.AST, _Scope]] | None = None
        if kind is ast.Name:
            ctx = type(node.ctx)  # type: ignore[attr-defined]
            if ctx is ast.Load:
                if id(node) not in hidden:
                    records.append((node, scope, False))  # type: ignore[arg-type]
            elif ctx is ast.Store and id(node) not in bound:
                scope.bind_assign(node.id)  # type: ignore[attr-defined]
            continue
        if kind is ast.Attribute:
            hidden.add(id(node.value))  # type: ignore[attr-defined]
            if type(node.ctx) is ast.Load and id(node) not in hidden:  # type: ignore[attr-defined]
                records.append((node, scope, False))  # type: ignore[arg-type]
            stack.append((node.value, scope))  # type: ignore[attr-defined]
            continue
        if kind is ast.Call:
            hidden.add(id(node.func))  # type: ignore[attr-defined]
            records.append((node, scope, True))  # type: ignore[arg-type]
        elif kind is ast.Constant:
            continue
        elif kind is ast.Import:
            for alias in node.names:  # type: ignore[attr-defined]
                if alias.asname:
                    scope.bind_import(alias.asname, alias.name)
                else:
                    root = alias.name.partition(".")[0]
                    scope.bind_import(root, root)
            continue
        elif kind is ast.ImportFrom:
            base = node.module  # type: ignore[attr-defined]
            for alias in node.names:  # type: ignore[attr-defined]
                if alias.name == "*":
                    if base and not node.level and scope is module:  # type: ignore[attr-defined]
                        module.stars.append(base)
                elif base and not node.level:  # type: ignore[attr-defined]
                    scope.bind_import(alias.asname or alias.name, f"{base}.{alias.name}")
                else:  # relative import: a local module, never a crypto library
                    scope.bind_def(alias.asname or alias.name)
            continue
        elif kind in _FUNCS:
            scope.bind_def(node.name)  # type: ignore[attr-defined]
            inner = _Scope("function", scope)
            todo = [(d, scope) for d in node.decorator_list]  # type: ignore[attr-defined]
            _arguments(node.args, inner, scope, todo)  # type: ignore[attr-defined]
            if node.returns is not None:  # type: ignore[attr-defined]
                todo.append((node.returns, scope))  # type: ignore[attr-defined]
            todo.extend((s, inner) for s in node.body)  # type: ignore[attr-defined]
        elif kind is ast.Lambda:
            inner = _Scope("function", scope)
            todo = []
            _arguments(node.args, inner, scope, todo)  # type: ignore[attr-defined]
            todo.append((node.body, inner))  # type: ignore[attr-defined]
        elif kind is ast.ClassDef:
            scope.bind_def(node.name)  # type: ignore[attr-defined]
            inner = _Scope("class", scope)
            todo = [(n, scope) for n in (*node.decorator_list, *node.bases, *node.keywords)]  # type: ignore[attr-defined]
            todo.extend((s, inner) for s in node.body)  # type: ignore[attr-defined]
        elif kind in _COMPREHENSIONS:
            inner = _Scope("comprehension", scope)
            todo = _children(node, inner)
        elif kind is ast.Global or kind is ast.Nonlocal:
            if scope is not module:  # a module-level `global` is a no-op
                how = "global" if kind is ast.Global else "nonlocal"
                for name in node.names:  # type: ignore[attr-defined]
                    scope.declared[name] = how
            continue
        elif kind is ast.Assign:
            targets = node.targets  # type: ignore[attr-defined]
            if (len(targets) == 1 and type(targets[0]) is ast.Name
                    and type(node.value) is ast.Call):  # type: ignore[attr-defined]
                scope.bind_assign(targets[0].id, node.value)  # type: ignore[attr-defined]
                bound.add(id(targets[0]))
        elif kind is ast.ExceptHandler or kind is ast.MatchAs or kind is ast.MatchStar:
            if node.name:  # type: ignore[attr-defined]
                scope.bind_assign(node.name)  # type: ignore[attr-defined]
        elif kind is ast.MatchMapping:
            if node.rest:  # type: ignore[attr-defined]
                scope.bind_assign(node.rest)  # type: ignore[attr-defined]
        if todo is None:
            todo = _children(node, scope)
        todo.reverse()
        stack.extend(todo)
    return records


# --------------------------------------------------------------------------
# Pass B: rule matching
# --------------------------------------------------------------------------

_UNREADABLE = object()  # argument may be hidden in *args / **kwargs


def _find_arg(call: ast.Call, arg: _Arg) -> ast.expr | object | None:
    """The argument's value node, None if absent, _UNREADABLE if it may be
    passed through *args/**kwargs."""
    if arg.kw is not None:
        for keyword in call.keywords:
            if keyword.arg == arg.kw:
                return keyword.value
    positional = call.args
    if arg.pos is not None:
        for i, value in enumerate(positional):
            if type(value) is ast.Starred:
                return _UNREADABLE
            if i == arg.pos:
                return value
    elif any(type(v) is ast.Starred for v in positional):
        return _UNREADABLE
    if any(k.arg is None for k in call.keywords):
        return _UNREADABLE
    return None


def _entry(node: ast.expr, table: _Table | None, scope: _Scope) -> dict | None:
    kind = type(node)
    if kind is ast.Constant:
        return _literal_entry(node.value, table)  # type: ignore[attr-defined]
    if table is None:
        return None
    if kind is ast.Call:
        func = _resolve(node.func, scope)  # type: ignore[attr-defined]
        return None if func is None else table.by_symbol(_canonical(func))
    if kind is ast.Name or kind is ast.Attribute:
        qualname = _resolve(node, scope)
        if qualname is not None:
            return table.by_symbol(_canonical(qualname))
        if kind is ast.Attribute and table.suffixes:
            # e.g. MODE_ECB on a cipher module imported in a way we cannot
            # resolve: the enclosing call already matched a cipher rule.
            target = table.suffixes.get(node.attr)  # type: ignore[attr-defined]
            return None if target is None else table.entries[target]
    return None


def _apply(rule: _Rule, node: ast.expr, canonical: str, evidence: str, scope: _Scope,
           consumed: set[int], out: list[dict], file_path: str) -> None:
    base = dict(rule.base)
    if rule.self_table is not None:
        entry = rule.self_table.by_symbol(canonical)
        if entry is not None:
            for target, source in rule.self_fields.items():
                base[target] = entry[source]
    variants = [base]
    used: list[int] = []
    if type(node) is ast.Call:
        for arg in rule.args:
            value = _find_arg(node, arg)  # type: ignore[arg-type]
            if value is _UNREADABLE:
                continue
            if value is None:
                if arg.default is None:
                    continue
                entries = [arg.default]
            else:
                elements = value.elts if type(value) in (ast.List, ast.Tuple, ast.Set) else (value,)  # type: ignore[union-attr]
                entries = []
                for element in elements:
                    entry = _entry(element, arg.table, scope)
                    if entry is not None:
                        entries.append(entry)
                        used.append(id(element))
                if not entries:
                    continue
            patches = [{t: e[s] for t, s in arg.fields.items()} for e in entries]
            variants = [{**v, **p} for v in variants for p in patches]
    emitted = False
    line = node.lineno
    for v in variants:
        if not v["family"]:
            continue
        emitted = True
        out.append({
            "asset_type": v["asset_type"], "primitive": v["primitive"], "family": v["family"],
            "parameter": v["parameter"], "mode": v["mode"], "oid": v["oid"],
            "file_path": file_path, "line": line, "rule_id": rule.id,
            "evidence": evidence, "detector": DETECTOR,
        })
    if emitted:
        consumed.update(used)


def detect_source(tree: ast.Module, file_path: str) -> list[dict]:
    """Detections for one parsed module (unsorted, may contain duplicates)."""
    out: list[dict] = []
    consumed: set[int] = set()
    for node, scope, is_call in _collect(tree):
        if id(node) in consumed:
            continue
        target = node.func if is_call else node  # type: ignore[attr-defined]
        if type(target) is not ast.Name and type(target) is not ast.Attribute:
            continue
        qualname = _resolve(target, scope)
        if qualname is None:
            continue
        canonical = _canonical(qualname)
        rule = (_CALL_RULES if is_call else _REF_RULES).get(canonical)
        if rule is not None:
            _apply(rule, node, canonical, qualname, scope, consumed, out, file_path)
    return out


# --------------------------------------------------------------------------
# Tree walk
# --------------------------------------------------------------------------

def _read_regular(path: str) -> bytes | None:
    """File bytes, or None if not a regular file within the size cap. Opened
    with O_NOFOLLOW (and O_NONBLOCK, so a FIFO swapped in cannot hang us)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)
    return None if len(data) > MAX_FILE_BYTES else data


def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every ``*.py`` under ``root``, sorted by (file_path,
    line, rule_id, ...). ``is_excluded`` gets repo-relative POSIX paths of
    directories (no trailing slash; True prunes the subtree) and of files.
    ``.git`` is always skipped and symlinks are never followed. ``stats``,
    if given, receives counters: files_seen, files_parsed, files_skipped
    (not regular / too large / unreadable) and parse_errors."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "parse_errors": 0}
    found: list[dict] = []
    root = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/") + "/"
        keep = []
        for name in sorted(dirnames):
            if name == ".git" or is_excluded(rel_dir + name):
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            rel = rel_dir + name
            if is_excluded(rel):
                continue
            counts["files_seen"] += 1
            path = os.path.join(dirpath, name)
            try:
                st = os.lstat(path)
                data = None
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE_BYTES:
                    data = _read_regular(path)
            except OSError:
                data = None
            if data is None:
                counts["files_skipped"] += 1
                continue
            if not _PREFILTER.search(data):
                continue
            try:
                tree = ast.parse(data, filename="<scanned>")
                counts["files_parsed"] += 1
                found.extend(detect_source(tree, rel))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                counts["parse_errors"] += 1
                _log.debug("cbom python: skipped unparsable file %s", rel)
    if stats is not None:
        stats.update(counts)
    unique = {tuple(sorted(d.items())): d for d in found}
    return sorted(unique.values(), key=lambda d: (
        d["file_path"], d["line"], d["rule_id"], d["family"], d["parameter"], d["mode"],
        d["asset_type"], d["primitive"], d["evidence"]))
