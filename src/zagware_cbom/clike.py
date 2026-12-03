"""A small tokenizer for C-family source, shared by the Java/Kotlin and
JavaScript/TypeScript CBOM detectors (docs/specs/cbom.md §7 Phase 3).

It is deliberately not a parser. Crypto in these languages is chosen mostly
through string literals (`Cipher.getInstance("AES/ECB/PKCS5Padding")`,
`createHash('md5')`, `{ name: 'RSA-OAEP', modulusLength: 2048 }`), so the
detectors need exactly three things done right: comments are not code,
string literals are values, and calls/objects/arrays can be delimited. Getting
those right in the presence of JS regex literals, template literals, Java text
blocks and Kotlin raw strings, nested comments and string templates is what
this module is for.

Template strings with interpolation are returned as kind ``template``, so a
detector can never mistake `` `aes-${bits}-cbc` `` for a literal. Nothing here
executes or evaluates scanned code.
"""
from __future__ import annotations

from dataclasses import dataclass

LANGS = ("java", "kotlin", "js")


@dataclass(frozen=True, slots=True)
class Token:
    kind: str    # ident | string | template | number | char | regex | punct
    value: str   # decoded string content, identifier, number text or punct char
    line: int


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "0": "\0", "v": "\v"}
# A JS `/` starts a regex literal (not a division) after these tokens.
_REGEX_AFTER_PUNCT = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_AFTER_WORD = frozenset((
    "return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw",
    "yield", "await", "instanceof",
))


def _is_ident_start(c: str) -> bool:
    return c.isalpha() or c in "_$"


def _is_ident_char(c: str) -> bool:
    return c.isalnum() or c in "_$"


def _regex_allowed(out: list[Token]) -> bool:
    if not out:
        return True
    last = out[-1]
    if last.kind == "punct":
        return last.value in _REGEX_AFTER_PUNCT
    return last.kind == "ident" and last.value in _REGEX_AFTER_WORD


_HEX = frozenset("0123456789abcdefABCDEF")


def _decode(raw: str, lang: str) -> str:
    """Resolve the escapes that matter for comparing a literal to a table key."""
    if "\\" not in raw:
        return raw
    out: list[str] = []
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c != "\\" or i + 1 == n:
            out.append(c)
            i += 1
            continue
        nxt = raw[i + 1]
        u4 = raw[i + 2:i + 6]
        x2 = raw[i + 2:i + 4]
        if nxt == "u" and len(u4) == 4 and _HEX.issuperset(u4):
            out.append(chr(int(u4, 16)))
            i += 6
        elif nxt == "x" and lang == "js" and len(x2) == 2 and _HEX.issuperset(x2):
            out.append(chr(int(x2, 16)))
            i += 4
        else:
            out.append(_ESCAPES.get(nxt, nxt))
            i += 2
    return "".join(out)


def _has_kotlin_template(raw: str) -> bool:
    i = raw.find("$")
    while i >= 0:
        if (i == 0 or raw[i - 1] != "\\") and i + 1 < len(raw) and (raw[i + 1] == "{" or _is_ident_start(raw[i + 1])):
            return True
        i = raw.find("$", i + 1)
    return False


def tokenize(src: str, lang: str) -> list[Token]:
    """Tokens of *src* in *lang* (``java``, ``kotlin`` or ``js`` — TypeScript is ``js``).

    Never raises on malformed input: an unterminated string, comment or regex
    simply runs to the end of the line (strings, regexes) or file (comments)."""
    if lang not in LANGS:
        raise ValueError(f"unknown language {lang!r}")
    out: list[Token] = []
    i, n, line = 0, len(src), 1
    jvm = lang != "js"
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r\f\v\ufeff":
            i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            end = _block_comment_end(src, i, nested=(lang == "kotlin"))
            line += src.count("\n", i, end)
            i = end
            continue
        if jvm and src.startswith('"""', i):
            j = src.find('"""', i + 3)
            end = n if j < 0 else j + 3
            while end < n and src[end] == '"':  # Kotlin allows trailing quotes inside
                end += 1
            body = src[i + 3:max(i + 3, end - 3)]
            kind = "template" if lang == "kotlin" and _has_kotlin_template(body) else "string"
            out.append(Token(kind, body if lang == "kotlin" else _decode(body, lang), line))
            line += src.count("\n", i, end)
            i = end
            continue
        if c in "\"'" or (c == "`" and lang == "js"):
            end, raw = _string_end(src, i, multiline=(c == "`"))
            if c == "'" and jvm:
                out.append(Token("char", _decode(raw, lang), line))
            elif c == "`":
                out.append(Token("template" if "${" in raw else "string", _decode(raw, lang), line))
            elif lang == "kotlin" and _has_kotlin_template(raw):
                out.append(Token("template", raw, line))
            else:
                out.append(Token("string", _decode(raw, lang), line))
            line += src.count("\n", i, end)
            i = end
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in "_." or
                             (src[j] in "+-" and src[j - 1] in "eE" and not src[i:j].lower().startswith("0x"))):
                j += 1
            out.append(Token("number", src[i:j], line))
            i = j
            continue
        if _is_ident_start(c):
            j = i + 1
            while j < n and _is_ident_char(src[j]):
                j += 1
            out.append(Token("ident", src[i:j], line))
            i = j
            continue
        if c == "/" and lang == "js" and _regex_allowed(out):
            end = _regex_end(src, i)
            if end is not None:
                out.append(Token("regex", src[i:end], line))
                i = end
                continue
        out.append(Token("punct", c, line))
        i += 1
    return out


def _block_comment_end(src: str, i: int, nested: bool) -> int:
    if not nested:
        j = src.find("*/", i + 2)
        return len(src) if j < 0 else j + 2
    depth, j, n = 0, i, len(src)
    while j < n:
        if src.startswith("/*", j):
            depth += 1
            j += 2
        elif src.startswith("*/", j):
            depth -= 1
            j += 2
            if depth == 0:
                return j
        else:
            j += 1
    return n


def _string_end(src: str, i: int, multiline: bool) -> tuple[int, str]:
    quote, j, n = src[i], i + 1, len(src)
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == quote:
            return j + 1, src[i + 1:j]
        if c == "\n" and not multiline:
            return j, src[i + 1:j]
        j += 1
    return n, src[i + 1:n]


def _regex_end(src: str, i: int) -> int | None:
    j, n, in_class = i + 1, len(src), False
    while j < n:
        c = src[j]
        if c == "\n":
            return None
        if c == "\\":
            j += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            j += 1
            while j < n and _is_ident_char(src[j]):
                j += 1
            return j
        j += 1
    return None


# --------------------------------------------------------------------------
# Structure helpers over a token list
# --------------------------------------------------------------------------

_PAIRS = {"(": ")", "[": "]", "{": "}"}


def match(tokens: list[Token], i: int) -> int:
    """Index of the bracket closing ``tokens[i]`` (one of ``( [ {``), or -1."""
    open_ = tokens[i].value
    close = _PAIRS[open_]
    depth = 0
    for j in range(i, len(tokens)):
        t = tokens[j]
        if t.kind != "punct":
            continue
        if t.value in _PAIRS:
            depth += 1
        elif t.value in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                return j if t.value == close else -1
    return -1


_CLOSERS = frozenset(")]}")


def partners(tokens: list[Token]) -> list[int]:
    """For each bracket, the index of the bracket :func:`match` pairs it
    with (brackets nest regardless of kind), -1 if none. One pass, so
    detectors can find any closing bracket in O(1) instead of rescanning,
    which on unbalanced input means rescanning to the end of the file."""
    pair = [-1] * len(tokens)
    stack: list[int] = []
    for j, t in enumerate(tokens):
        if t.kind != "punct":
            continue
        if t.value in _PAIRS:
            stack.append(j)
        elif t.value in _CLOSERS and stack:
            o = stack.pop()
            pair[o], pair[j] = j, o
    return pair


def closing(tokens: list[Token], pair: list[int], i: int) -> int:
    """:func:`match` through a :func:`partners` list: the bracket closing
    ``tokens[i]``, or -1 if there is none or it is of another kind."""
    j = pair[i]
    return j if j > i and tokens[j].value == _PAIRS[tokens[i].value] else -1


def next_index(tokens: list[Token], value: str) -> list[int]:
    """For each index k, the first index >= k of a ``value`` punct token
    (``len(tokens)`` if none)."""
    n = len(tokens)
    out = [n] * (n + 1)
    for k in range(n - 1, -1, -1):
        t = tokens[k]
        out[k] = k if t.kind == "punct" and t.value == value else out[k + 1]
    return out


def split(tokens: list[Token], open_i: int) -> tuple[list[list[Token]], int]:
    """Comma-separated items between ``tokens[open_i]`` and its closing
    bracket, and the closing index (-1 if unbalanced, with no items)."""
    close = match(tokens, open_i)
    if close < 0:
        return [], -1
    items: list[list[Token]] = []
    cur: list[Token] = []
    depth = 0
    for t in tokens[open_i + 1:close]:
        if t.kind == "punct" and t.value in _PAIRS:
            depth += 1
        elif t.kind == "punct" and t.value in (")", "]", "}"):
            depth -= 1
        if depth == 0 and t.kind == "punct" and t.value == ",":
            items.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        items.append(cur)
    return items, close


def literal(item: list[Token]) -> str | int | None:
    """A single string literal's text, or a single integer literal's value
    (decimal or hex, `_` separators and `L`/`n` suffixes allowed). Anything
    else, including templates and expressions, is None."""
    if len(item) != 1:
        return None
    t = item[0]
    if t.kind == "string":
        return t.value
    if t.kind == "number":
        text = t.value.replace("_", "").rstrip("lLnuU")
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return None
    return None


def object_props(item: list[Token]) -> dict[str, list[Token]] | None:
    """``{ key: value, 'k2': v2 }`` -> {key: value tokens}, shallow. None if
    *item* is not exactly one object literal. Shorthand and spread entries
    are ignored."""
    if not item or item[0].kind != "punct" or item[0].value != "{" or match(item, 0) != len(item) - 1:
        return None
    entries, _ = split(item, 0)
    props: dict[str, list[Token]] = {}
    for entry in entries:
        if len(entry) >= 3 and entry[0].kind in ("ident", "string") and entry[1].kind == "punct" \
                and entry[1].value == ":":
            props.setdefault(entry[0].value, entry[2:])
    return props


def array_items(item: list[Token]) -> list[list[Token]] | None:
    """``[a, b]`` -> its items. None if *item* is not exactly one array literal."""
    if not item or item[0].kind != "punct" or item[0].value != "[" or match(item, 0) != len(item) - 1:
        return None
    items, _ = split(item, 0)
    return items
