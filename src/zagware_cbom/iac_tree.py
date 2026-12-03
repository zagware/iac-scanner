"""A uniform, read-only document tree for infrastructure-as-code files:
Terraform HCL, JSON (``*.tf.json``, CloudFormation, ARM) and the YAML subset
CloudFormation templates use. No YAML library is involved and nothing is
evaluated.

* :class:`Obj` is a block, object or mapping: ``fields`` maps a key to a list
  of nodes. Lists are flattened into that list, and so are repeated HCL
  blocks, so ``a.b`` reaches every ``b`` under every ``a``.
* :class:`Scalar` is a leaf. ``value`` is the literal text (strings, numbers,
  ``true``/``false``) or ``None`` when it is not a literal: an interpolated
  string, a reference (``var.x``, ``!Ref X``), an expression, a YAML alias,
  block scalar or tag, ``null``.

Every node carries the 1-based line it starts on. Malformed input never
raises; nesting deeper than ``MAX_DEPTH`` is read as a non-literal.
"""
from __future__ import annotations

from .clike import Token

MAX_DEPTH = 64
_OPEN = {"(": ")", "[": "]", "{": "}"}


class Scalar:
    __slots__ = ("value", "line")

    def __init__(self, value: str | None, line: int) -> None:
        self.value = value
        self.line = line


class Obj:
    __slots__ = ("fields", "line")

    def __init__(self, fields: dict[str, list], line: int) -> None:
        self.fields = fields
        self.line = line


Node = Scalar | Obj


def _flat(node, out: list) -> list:
    if type(node) is list:
        for n in node:
            _flat(n, out)
    else:
        out.append(node)
    return out


# --------------------------------------------------------------------------
# HCL and JSON (tokens from zagware_cbom.lex_hcl)
# --------------------------------------------------------------------------

def _pairs(toks: list[Token]) -> list[int]:
    """Index of each opening bracket's partner (-1 when unbalanced)."""
    pairs = [-1] * len(toks)
    stack: list[int] = []
    for i, t in enumerate(toks):
        if t.kind != "punct":
            continue
        if t.value in _OPEN:
            stack.append(i)
        elif t.value in ")]}" and stack and _OPEN[toks[stack[-1]].value] == t.value:
            pairs[stack.pop()] = i
    return pairs


def _is(t: Token, value: str) -> bool:
    return t.kind == "punct" and t.value == value


class _Hcl:
    def __init__(self, toks: list[Token]) -> None:
        self.toks = toks
        self.pairs = _pairs(toks)

    def expr_end(self, i: int, end: int) -> int:
        """End of the expression starting at *i*: a newline outside brackets,
        a comma, or an unmatched closing bracket."""
        toks, pairs = self.toks, self.pairs
        j, last = i, toks[i].line
        while j < end:
            t = toks[j]
            if j > i and t.line != last:
                break
            if t.kind == "punct":
                if j > i and t.value == ",":
                    break
                if t.value in ")]}":
                    break
                if t.value in _OPEN:
                    k = pairs[j]
                    if k < 0 or k >= end:
                        return end
                    last, j = toks[k].line, k + 1
                    continue
            last = t.line
            j += 1
        return j

    def items(self, i: int, end: int) -> list[tuple[int, int]]:
        """Comma-separated [start, stop) ranges between *i* and *end*."""
        out, start, j = [], i, i
        while j < end:
            t = self.toks[j]
            if t.kind == "punct" and t.value in _OPEN:
                k = self.pairs[j]
                j = end if k < 0 or k >= end else k + 1
                continue
            if _is(t, ","):
                if j > start:
                    out.append((start, j))
                start = j + 1
            j += 1
        if end > start:
            out.append((start, end))
        return out

    def value(self, i: int, end: int, depth: int) -> list:
        toks = self.toks
        t = toks[i]
        if end - i == 1:
            if t.kind in ("string", "number") or (t.kind == "ident" and t.value in ("true", "false")):
                return [Scalar(t.value, t.line)]
            return [Scalar(None, t.line)]
        if depth < MAX_DEPTH and self.pairs[i] == end - 1:
            if _is(t, "["):
                out: list = []
                for a, b in self.items(i + 1, end - 1):
                    out.extend(self.value(a, b, depth + 1))
                return out
            if _is(t, "{"):
                return [Obj(self.body(i + 1, end - 1, depth + 1), t.line)]
        return [Scalar(None, t.line)]

    def body(self, i: int, end: int, depth: int) -> dict[str, list]:
        """Attributes (``k = v``; ``k: v`` in objects and JSON) and blocks
        (``type "label"... { ... }``). ``dynamic "x" { content { ... } }`` is
        kept under ``dynamic`` as ``{x: [block]}``, like Terraform JSON."""
        toks, pairs = self.toks, self.pairs
        fields: dict[str, list] = {}
        while i < end:
            t = toks[i]
            if t.kind not in ("ident", "string") or i + 1 >= end:
                i += 1
                continue
            nxt = toks[i + 1]
            if _is(nxt, "=") or _is(nxt, ":"):
                if i + 2 >= end:
                    break
                stop = self.expr_end(i + 2, end)
                fields.setdefault(t.value, []).extend(self.value(i + 2, stop, depth))
                i = max(stop, i + 3)
                continue
            j, labels = i + 1, []
            while j < end and toks[j].kind in ("ident", "string", "template") and toks[j].line == t.line:
                labels.append(toks[j])
                j += 1
            if j < end and _is(toks[j], "{") and j < pairs[j] < end:
                close = pairs[j]
                if depth < MAX_DEPTH:
                    block = Obj(self.body(j + 1, close, depth + 1), t.line)
                    if t.kind == "ident" and t.value == "resource" and len(labels) >= 1:
                        block = _Resource(labels, block)
                    if t.value == "dynamic" and labels and labels[0].kind != "template":
                        fields.setdefault("dynamic", []).append(Obj({labels[0].value: [block]}, t.line))
                    else:
                        fields.setdefault(t.value, []).append(block)
                i = close + 1
                continue
            i = max(j, i + 1)
        return fields


class _Resource(Obj):
    """An HCL ``resource "TYPE" "NAME" { ... }`` block."""
    __slots__ = ("type",)

    def __init__(self, labels: list[Token], block: Obj) -> None:
        super().__init__(block.fields, block.line)
        self.type = labels[0].value if labels[0].kind != "template" else None


def hcl_resources(toks: list[Token]) -> list[tuple[str, Obj]]:
    """(resource type, body) of every top-level ``resource`` block."""
    fields = _Hcl(toks).body(0, len(toks), 0)
    return [(r.type, r) for r in fields.get("resource", ()) if type(r) is _Resource and r.type]


def json_root(toks: list[Token]) -> Node | None:
    """The single top-level JSON value, or None."""
    if not toks:
        return None
    hcl = _Hcl(toks)
    end = hcl.pairs[0] + 1 if toks[0].kind == "punct" and toks[0].value in "[{" else 1
    if end <= 0:
        return None
    nodes = hcl.value(0, end, 0)
    return nodes[0] if len(nodes) == 1 else None


# --------------------------------------------------------------------------
# YAML (the block/flow subset CloudFormation templates use)
# --------------------------------------------------------------------------

class _Line:
    __slots__ = ("indent", "text", "no")

    def __init__(self, indent: int, text: str, no: int) -> None:
        self.indent = indent
        self.text = text
        self.no = no


def _strip_comment(text: str) -> str:
    """*text* without a trailing ``# comment`` (``#`` at the start or after
    whitespace, outside a quoted scalar)."""
    if "#" not in text:
        return text.rstrip()
    quote = None
    k, n = 0, len(text)
    while k < n:
        c = text[k]
        if quote:
            if c == "\\" and quote == '"':
                k += 2
                continue
            if c == quote:
                if quote == "'" and text.startswith("'", k + 1):
                    k += 2
                    continue
                quote = None
        elif c in "'\"" and (k == 0 or text[k - 1] in " \t[{,:-"):
            quote = c
        elif c == "#" and (k == 0 or text[k - 1] in " \t"):
            return text[:k].rstrip()
        k += 1
    return text.rstrip()


def _yaml_documents(text: str) -> list[list[_Line]]:
    docs: list[list[_Line]] = [[]]
    for no, raw in enumerate(text.split("\n"), 1):
        raw = raw.rstrip("\r").replace("\t", " ")
        body = raw.lstrip(" ")
        if raw.startswith(("---", "...")) and raw[3:4] in ("", " "):
            docs.append([])
            body = raw[3:].lstrip(" ")
            if not body or body.startswith("#"):
                continue
            # `--- value` on the marker line: rare in templates; read as a root line.
            docs[-1].append(_Line(0, _strip_comment(body), no))
            continue
        if not body or body.startswith("#") or (body.startswith("%") and raw[0] == "%"):
            continue
        content = _strip_comment(body)
        if content:
            docs[-1].append(_Line(len(raw) - len(body), content, no))
    return [d for d in docs if d]


def _is_seq(text: str) -> bool:
    return text == "-" or text.startswith("- ")


def _unquote(text: str, start: int = 0) -> tuple[str | None, int]:
    """(value, index past the closing quote) of the quoted scalar starting at
    ``text[start]``; (None, len) if it does not close. Indexes into *text*
    rather than taking a slice, so a flow collection of many quoted scalars
    stays linear."""
    q = text[start]
    out: list[str] = []
    k, n = start + 1, len(text)
    while k < n:
        c = text[k]
        if q == "'":
            if c == "'":
                if text.startswith("'", k + 1):
                    out.append("'")
                    k += 2
                    continue
                return "".join(out), k + 1
        else:
            if c == "\\" and k + 1 < n:
                e = text[k + 1]
                out.append({"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(e, e))
                k += 2
                continue
            if c == '"':
                return "".join(out), k + 1
        out.append(c)
        k += 1
    return None, n


def _map_entry(text: str) -> tuple[str, str] | None:
    """(key, rest) of a ``key: rest`` line, or None."""
    if not text or text[0] in "[{!&*|>%@`?," or _is_seq(text):
        return None
    if text[0] in "'\"":
        key, k = _unquote(text)
        if key is None:
            return None
        rest = text[k:].lstrip(" ")
        if rest == ":" or rest.startswith(": "):
            return key, rest[1:].strip(" ")
        return None
    k = 0
    while True:
        k = text.find(":", k)
        if k < 0:
            return None
        if k + 1 == len(text) or text[k + 1] == " ":
            key = text[:k].rstrip(" ")
            return (key, text[k + 1:].strip(" ")) if key else None
        k += 1


class _Flow:
    """``[a, b]`` / ``{k: v}`` flow collections, possibly spanning lines."""

    def __init__(self, text: str, line: int) -> None:
        self.text = text
        self.p = 0
        # Nodes are read left to right, so line numbers are counted incrementally.
        self._lp, self._ll = 0, line

    def line(self, p: int) -> int:
        if p < self._lp:
            return self._ll - self.text.count("\n", p, self._lp)
        self._ll += self.text.count("\n", self._lp, p)
        self._lp = p
        return self._ll

    def ws(self) -> None:
        t, n = self.text, len(self.text)
        while self.p < n and t[self.p] in " \n":
            self.p += 1

    def node(self, depth: int, key: bool = False):
        self.ws()
        t, n, p = self.text, len(self.text), self.p
        if p >= n:
            return Scalar(None, self.line(p))
        c, line = t[p], self.line(p)
        if c in "[{" and depth < MAX_DEPTH:
            close = "]" if c == "[" else "}"
            self.p += 1
            items: list = []
            fields: dict[str, list] = {}
            while True:
                self.ws()
                if self.p >= n:
                    break
                if t[self.p] == close:
                    self.p += 1
                    break
                if t[self.p] == ",":
                    self.p += 1
                    continue
                start = self.p
                first = self.node(depth + 1, key=True)
                self.ws()
                if self.p < n and t[self.p] == ":":
                    self.p += 1
                    value = self.node(depth + 1)
                    if c == "{" and type(first) is Scalar and first.value is not None:
                        fields.setdefault(first.value, []).extend(_flat(value, []))
                    else:
                        items.append(Obj({}, line))
                elif c == "[":
                    items.append(first)
                if self.p == start:
                    self.p += 1
            return Obj(fields, line) if c == "{" else items
        if c in "'\"":
            value, self.p = _unquote(t, p)
            return Scalar(value, line)
        stops = ",]}" + (":" if key else "")
        k = p
        while k < n and t[k] not in stops and not (t[k] == ":" and t[k + 1:k + 2] in (" ", "\n", "")):
            k += 1
        word = t[p:k].strip()
        self.p = k
        if not word or word[0] in "!*&":
            if word.startswith("&") and " " in word:
                rest = word.split(" ", 1)[1].strip()
                return Scalar(rest or None, line)
            return Scalar(None, line)
        return Scalar(word, line)


def _flow_depth(text: str, depth: int, quote: str | None) -> tuple[int, str | None]:
    """Bracket depth and open quote after scanning *text* from that state."""
    k, n = 0, len(text)
    while k < n:
        c = text[k]
        if quote:
            if c == "\\" and quote == '"':
                k += 1
            elif c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        k += 1
    return depth, quote


class _Yaml:
    def __init__(self, lines: list[_Line]) -> None:
        self.lines = lines
        self.n = len(lines)

    def skip(self, i: int, owner: int) -> int:
        """First line at or after *i* not indented deeper than *owner*."""
        while i < self.n and self.lines[i].indent > owner:
            i += 1
        return i

    def block(self, i: int, depth: int):
        ln = self.lines[i]
        if depth > MAX_DEPTH:
            return Scalar(None, ln.no), self.skip(i + 1, ln.indent - 1)
        if _is_seq(ln.text):
            return self.seq(i, depth)
        if _map_entry(ln.text) is not None:
            return self.mapping(i, depth)
        return self.inline(i, ln.text, ln.indent - 1, depth, False)

    def mapping(self, i: int, depth: int):
        indent, start = self.lines[i].indent, self.lines[i].no
        fields: dict[str, list] = {}
        while i < self.n and self.lines[i].indent >= indent:
            ln = self.lines[i]
            entry = _map_entry(ln.text) if ln.indent == indent else None
            if entry is None:
                i = self.skip(i + 1, indent)
                continue
            key, rest = entry
            node, i = self.inline(i, rest, indent, depth + 1, True)
            fields.setdefault(key, []).extend(_flat(node, []))
        return Obj(fields, start), i

    def seq(self, i: int, depth: int):
        indent = self.lines[i].indent
        items: list = []
        while i < self.n and self.lines[i].indent >= indent:
            ln = self.lines[i]
            if ln.indent != indent or not _is_seq(ln.text):
                i = self.skip(i + 1, indent)
                continue
            rest = ln.text[1:].lstrip(" ")
            if rest and (_is_seq(rest) or _map_entry(rest) is not None):
                self.lines[i] = _Line(indent + len(ln.text) - len(rest), rest, ln.no)
                node, i = self.block(i, depth + 1)
            else:
                node, i = self.inline(i, rest, indent, depth + 1, False)
            items.append(node)
        return items, i

    def inline(self, i: int, text: str, owner: int, depth: int, map_value: bool):
        """The value *text* found on line *i* (after ``key:`` or ``- ``), plus
        the lines that belong to it (indented deeper than *owner*)."""
        no = self.lines[i].no
        if text.startswith("&"):
            text = text.split(" ", 1)[1].lstrip(" ") if " " in text else ""
        nxt = i + 1
        if not text:
            if nxt < self.n and depth <= MAX_DEPTH:
                ln = self.lines[nxt]
                if ln.indent > owner or (map_value and ln.indent == owner and _is_seq(ln.text)):
                    return self.block(nxt, depth)
            return Scalar(None, no), nxt
        c = text[0]
        if c in "[{":
            parts = [text]
            depth_, quote = _flow_depth(text, 0, None)
            last = no
            while depth_ > 0 and nxt < self.n and self.lines[nxt].indent > owner:
                ln = self.lines[nxt]
                # Keep line distances (blank and comment lines were dropped).
                parts.append("\n" * (ln.no - last) + ln.text)
                last = ln.no
                depth_, quote = _flow_depth(ln.text, depth_, quote)
                nxt += 1
            node = _Flow("".join(parts), no).node(depth)
            return node, self.skip(nxt, owner)
        if c in "'\"":
            value, k = _unquote(text)
            if value is not None and text[k:].strip(" "):
                value = None
        elif c in "!*|>":
            value = None
        else:
            value = text
        end = self.skip(nxt, owner)
        # Continuation lines: a multi-line scalar, or a tagged block (`!If` + list).
        return Scalar(value if end == nxt else None, no), end


def yaml_roots(text: str) -> list[Node]:
    """The root node of each YAML document in *text*."""
    roots: list[Node] = []
    for lines in _yaml_documents(text):
        node, _ = _Yaml(lines).block(0, 0)
        roots.extend(_flat(node, []))
    return roots
