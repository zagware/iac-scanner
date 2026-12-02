"""A C# tokenizer producing :class:`zagware_cbom.clike.Token` lists, for the
C# CBOM detector (docs/specs/cbom.md §7 Phase 4).

Like :mod:`zagware_cbom.clike` it is deliberately not a parser: comments are
not code, string literals are values, and brackets can be delimited. It knows
C#'s literal forms: regular ``"..."`` strings with escapes, verbatim ``@"..."``
strings (``""`` is a quote), interpolated ``$"..."`` / ``$@"..."`` / ``@$"..."``
strings, raw string literals ``\"\"\"...\"\"\"`` (C# 11, also ``$\"\"\"``
with any number of ``$``), char literals, numbers with suffixes and ``_``
separators, and ``@`` verbatim identifiers. Preprocessor lines (``#if``,
``#region``...) are skipped. An interpolated string that contains a hole is
returned as kind ``template`` and is never a literal. Never raises on
malformed input: an unterminated string runs to the end of its line (regular
strings) or the file (verbatim, raw, interpolated), an unterminated comment
to the end of the file.
"""
from __future__ import annotations

from .clike import Token

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "0": "\0", "v": "\v", "a": "\a", "e": "\x1b"}
_HEX = frozenset("0123456789abcdefABCDEF")
_SPACE = frozenset(" \t\r\f\v\ufeff")


def _is_ident_start(c: str) -> bool:
    return c.isalpha() or c == "_"


def _is_ident_char(c: str) -> bool:
    return c.isalnum() or c == "_"


def _decode(raw: str) -> str:
    """Resolve C# escape sequences (``\\n``, ``\\u0041``, ``\\x41``, ``\\U00000041``)."""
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
        if nxt in "uU":
            width = 4 if nxt == "u" else 8
            digits = raw[i + 2:i + 2 + width]
            if len(digits) == width and _HEX.issuperset(digits) and int(digits, 16) <= 0x10FFFF:
                out.append(chr(int(digits, 16)))
                i += 2 + width
                continue
        elif nxt == "x":
            j = i + 2
            while j < n and j < i + 6 and raw[j] in _HEX:
                j += 1
            if j > i + 2:
                out.append(chr(int(raw[i + 2:j], 16)))
                i = j
                continue
        out.append(_ESCAPES.get(nxt, nxt))
        i += 2
    return "".join(out)


def _regular_end(src: str, i: int) -> int:
    """End (exclusive) of the regular string or char literal whose quote is at ``i``."""
    quote, j, n = src[i], i + 1, len(src)
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == quote:
            return j + 1
        if c == "\n":
            return j
        j += 1
    return n


def _verbatim_end(src: str, i: int) -> int:
    """End of the verbatim body starting at ``i`` (just after its opening quote)."""
    j, n = i, len(src)
    while j < n:
        if src[j] == '"':
            if j + 1 < n and src[j + 1] == '"':
                j += 2
                continue
            return j + 1
        j += 1
    return n


def _literal_end(src: str, i: int) -> int:
    """End of any string/char literal starting at ``i`` (used to skip literals
    nested inside an interpolation hole)."""
    k = i
    while k < len(src) and src[k] in "$@":
        k += 1
    if k < len(src) and src.startswith('"""', k):
        return _raw_end(src, k)[0]
    prefix = src[i:k]
    if "$" in prefix:
        return _interpolated_end(src, k + 1, verbatim="@" in prefix)[0]
    if "@" in prefix:
        return _verbatim_end(src, k + 1)
    return _regular_end(src, k)


def _hole_end(src: str, i: int) -> int:
    """End of the interpolation hole whose ``{`` is at ``i``."""
    depth, j, n = 0, i, len(src)
    while j < n:
        c = src[j]
        if c in "\"'" or (c in "$@" and j + 1 < n and src[j + 1] in '"$@'):
            j = _literal_end(src, j)
            continue
        if c == "/" and src.startswith("/*", j):
            end = src.find("*/", j + 2)
            j = n if end < 0 else end + 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


def _interpolated_end(src: str, i: int, verbatim: bool) -> tuple[int, bool, str]:
    """(end, has a hole, text) of an interpolated body starting at ``i``."""
    j, n = i, len(src)
    holes = False
    text: list[str] = []
    while j < n:
        c = src[j]
        if c == "\\" and not verbatim:
            text.append(src[j:j + 2])
            j += 2
            continue
        if c == '"':
            if verbatim and j + 1 < n and src[j + 1] == '"':
                text.append('"')
                j += 2
                continue
            return j + 1, holes, "".join(text)
        if c == "\n" and not verbatim:
            return j, holes, "".join(text)
        if c in "{}" and j + 1 < n and src[j + 1] == c:
            text.append(c)
            j += 2
            continue
        if c == "{":
            holes = True
            j = _hole_end(src, j)
            continue
        text.append(c)
        j += 1
    return n, holes, "".join(text)


def _raw_end(src: str, i: int, dollars: int = 0) -> tuple[int, bool, str]:
    """(end, has a hole, content) of the raw string literal whose quotes start at ``i``."""
    n = len(src)
    q = i
    while q < n and src[q] == '"':
        q += 1
    width = q - i
    close = src.find('"' * width, q)
    if close < 0:
        body, end = src[q:], n
    else:
        end = close + width
        while end < n and src[end] == '"':
            end += 1
        body = src[q:end - width]
    holes = dollars > 0 and "{" * dollars in body
    if "\n" in body:
        lines = body.split("\n")
        indent = lines[-1] if not lines[-1].strip() else ""
        lines = lines[1:-1] if len(lines) > 2 or not lines[-1].strip() else lines[1:]
        body = "\n".join(ln[len(indent):] if ln.startswith(indent) else ln.lstrip() for ln in lines)
    return end, holes, body


def tokenize(src: str) -> list[Token]:
    """Tokens of C# source *src*. Never raises."""
    out: list[Token] = []
    i, n, line = 0, len(src), 1
    bol = True  # only whitespace since the start of the line
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            bol = True
            continue
        if c in _SPACE:
            i += 1
            continue
        if c == "#" and bol:
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        bol = False
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            end = n if j < 0 else j + 2
            line += src.count("\n", i, end)
            i = end
            continue
        if c in "$@":
            k = i
            while k < n and src[k] in "$@":
                k += 1
            prefix = src[i:k]
            dollars = prefix.count("$")
            if k < n and src[k] == '"' and prefix.count("@") <= 1:
                if src.startswith('"""', k) and "@" not in prefix:
                    end, holes, body = _raw_end(src, k, dollars)
                    out.append(Token("template" if holes else "string", body, line))
                elif dollars:
                    end, holes, body = _interpolated_end(src, k + 1, verbatim="@" in prefix)
                    out.append(Token("template" if holes else "string",
                                     body if "@" in prefix else _decode(body), line))
                else:
                    end = _verbatim_end(src, k + 1)
                    close = end - 1 if end > k + 1 and src[end - 1] == '"' else end
                    out.append(Token("string", src[k + 1:close].replace('""', '"'), line))
                line += src.count("\n", i, end)
                i = end
                continue
            if c == "@" and k == i + 1 and k < n and _is_ident_start(src[k]):
                j = k + 1
                while j < n and _is_ident_char(src[j]):
                    j += 1
                out.append(Token("ident", src[k:j], line))
                i = j
                continue
            out.append(Token("punct", c, line))
            i += 1
            continue
        if src.startswith('"""', i):
            end, _, body = _raw_end(src, i)
            out.append(Token("string", body, line))
            line += src.count("\n", i, end)
            i = end
            continue
        if c in "\"'":
            end = _regular_end(src, i)
            body = src[i + 1:end - 1] if end > i + 1 and src[end - 1] == c else src[i + 1:end]
            out.append(Token("string" if c == '"' else "char", _decode(body), line))
            i = end
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            j = i + 1
            hexa = src.startswith(("0x", "0X"), i)
            while j < n and (src[j].isalnum() or src[j] == "_" or
                             (src[j] == "." and j + 1 < n and src[j + 1].isdigit()) or
                             (src[j] in "+-" and src[j - 1] in "eE" and not hexa)):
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
        out.append(Token("punct", c, line))
        i += 1
    return out
