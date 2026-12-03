"""A PHP tokenizer producing :class:`.clike.Token` lists for the PHP CBOM
detector (docs/specs/cbom.md §7 Phase 4).

Only code between ``<?php`` / ``<?=`` and ``?>`` is tokenized: inline HTML is
not code, so a file without an open tag yields no tokens. ``?>`` is emitted
as ``;`` (it ends a statement) and ``<?=`` as the identifier ``echo``.

Token conventions, so the clike structure helpers work unchanged:

- ``//``, ``#`` and ``/* */`` comments are dropped (a line comment also ends
  at ``?>``); ``#[`` opens an attribute, which is code.
- Single-quoted strings, nowdocs and double-quoted strings / heredocs
  without interpolation are kind ``string`` with their escapes decoded.
  Double-quoted strings and heredocs with a ``$var`` / ``{$expr}`` /
  ``${...}`` hole, and backtick shell strings, are kind ``template``.
- ``$name`` is one ``ident`` (the ``$`` kept); a lone ``$`` is punct.
- Namespaced names (``\\Foo\\Bar``, ``Foo\\Bar``, ``namespace\\foo``) are one
  ``ident`` including their backslashes.
- Every punctuation token is a single character (``::`` is two ``:``,
  ``=>`` is ``=`` then ``>``).

Never raises on malformed input: unterminated strings and comments run to
the end of the file. Nothing here executes or evaluates scanned code.
"""
from __future__ import annotations

import re

from .clike import Token

_OPEN_TAG = re.compile(r"<\?(?:php(?=[\s]|\Z)|=)", re.IGNORECASE)
_HEREDOC = re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*)\1\r?\n")
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "e": "\x1b", "f": "\f", "\\": "\\",
                   "$": "$", '"': '"'}
_OCT = frozenset("01234567")
_HEX = frozenset("0123456789abcdefABCDEF")


def _ident_start(c: str) -> bool:
    return c.isalpha() or c == "_" or c >= "\x80"


def _ident_char(c: str) -> bool:
    return c.isalnum() or c == "_" or c >= "\x80"


def _has_hole(raw: str) -> bool:
    """True if a double-quoted / heredoc body interpolates anything."""
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c == "\\":
            i += 2
            continue
        if c == "$" and i + 1 < n and (_ident_start(raw[i + 1]) or raw[i + 1] == "{"):
            return True
        if c == "{" and i + 1 < n and raw[i + 1] == "$":
            return True
        i += 1
    return False


def _decode_double(raw: str) -> str:
    """Resolve double-quoted / heredoc escapes (unknown ones stay verbatim)."""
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
        if nxt in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[nxt])
            i += 2
        elif nxt in _OCT:
            j = i + 1
            while j < n and j < i + 4 and raw[j] in _OCT:
                j += 1
            out.append(chr(int(raw[i + 1:j], 8) & 0xFF))
            i = j
        elif nxt == "x" and i + 2 < n and raw[i + 2] in _HEX:
            j = i + 2
            while j < n and j < i + 4 and raw[j] in _HEX:
                j += 1
            out.append(chr(int(raw[i + 2:j], 16)))
            i = j
        elif nxt == "u" and i + 2 < n and raw[i + 2] == "{":
            end = raw.find("}", i + 3)
            digits = raw[i + 3:end] if end > 0 else ""
            if digits and len(digits) <= 6 and _HEX.issuperset(digits) and int(digits, 16) <= 0x10FFFF:
                out.append(chr(int(digits, 16)))
                i = end + 1
            else:
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _decode_single(raw: str) -> str:
    if "\\" not in raw:
        return raw
    out: list[str] = []
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c == "\\" and i + 1 < n and raw[i + 1] in "\\'":
            out.append(raw[i + 1])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _quoted(src: str, i: int, quote: str) -> tuple[int, str]:
    """(index just past the closing quote, raw body) of the string opening
    at i; an unterminated string runs to the end of the file."""
    j, n = i + 1, len(src)
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == quote:
            return j + 1, src[i + 1:j]
        j += 1
    return n, src[i + 1:n]


def _heredoc(src: str, i: int, m: re.Match) -> tuple[int, str, bool]:
    """(end index, body, is_nowdoc) of the heredoc/nowdoc whose ``<<<`` is at i.

    PHP 7.3+ flexible syntax: the closing identifier may be indented and be
    followed by any non-identifier character; that indentation is removed
    from every body line."""
    label = m.group(2)
    nowdoc = m.group(1) == "'"
    start = m.end()
    pos, n = start, len(src)
    while pos <= n:
        eol = src.find("\n", pos)
        line_end = n if eol < 0 else eol
        line = src[pos:line_end]
        stripped = line.lstrip(" \t")
        if stripped.startswith(label) and (len(stripped) == len(label) or not _ident_char(stripped[len(label)])):
            indent = len(line) - len(stripped)
            body_lines = src[start:pos].split("\n")[:-1] if pos > start else []
            if indent:
                body_lines = [ln[indent:] if ln[:indent].strip(" \t") == "" else ln for ln in body_lines]
            body = "\n".join(body_lines)
            if body.endswith("\r"):
                body = body[:-1]
            return pos + indent + len(label), body, nowdoc
        if eol < 0:
            break
        pos = eol + 1
    return n, src[start:n], nowdoc


def tokenize(src: str) -> list[Token]:
    """Tokens of the PHP code in *src* (inline HTML skipped)."""
    out: list[Token] = []
    i, n, line = 0, len(src), 1
    while i < n:
        m = _OPEN_TAG.search(src, i)
        if m is None:
            break
        line += src.count("\n", i, m.end())
        if m.group(0) == "<?=":
            out.append(Token("ident", "echo", line))
        i, line, halted = _code(src, m.end(), line, out)
        if halted:
            break
    return out


def _code(src: str, i: int, line: int, out: list[Token]) -> tuple[int, int, bool]:
    """Tokenize code from i up to and including ``?>``. Returns (index after
    the close tag, line, halted by __halt_compiler)."""
    n = len(src)
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r\f\v\ufeff":
            i += 1
            continue
        if c == "?" and src.startswith("?>", i):
            out.append(Token("punct", ";", line))
            return i + 2, line, False
        if c == "#" and not src.startswith("#[", i) or (c == "/" and src.startswith("//", i)):
            j = i + 1
            while j < n and src[j] != "\n":
                if src[j] == "?" and src.startswith("?>", j):
                    break
                j += 1
            i = j
            continue
        if c == "/" and src.startswith("/*", i):
            j = src.find("*/", i + 2)
            end = n if j < 0 else j + 2
            line += src.count("\n", i, end)
            i = end
            continue
        if c == "<" and src.startswith("<<<", i):
            m = _HEREDOC.match(src, i)
            if m is not None:
                end, body, nowdoc = _heredoc(src, i, m)
                if nowdoc:
                    out.append(Token("string", body, line))
                elif _has_hole(body):
                    out.append(Token("template", body, line))
                else:
                    out.append(Token("string", _decode_double(body), line))
                line += src.count("\n", i, end)
                i = end
                continue
        if c in "bB" and i + 1 < n and src[i + 1] in "'\"":
            i += 1  # binary string prefix b'...' / b"..."
            c = src[i]
        if c == "'":
            end, raw = _quoted(src, i, "'")
            out.append(Token("string", _decode_single(raw), line))
            line += src.count("\n", i, end)
            i = end
            continue
        if c == '"' or c == "`":
            end, raw = _quoted(src, i, c)
            if c == "`" or _has_hole(raw):
                out.append(Token("template", raw, line))
            else:
                out.append(Token("string", _decode_double(raw), line))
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
        if c == "$" and i + 1 < n and _ident_start(src[i + 1]):
            j = i + 2
            while j < n and _ident_char(src[j]):
                j += 1
            out.append(Token("ident", src[i:j], line))
            i = j
            continue
        if _ident_start(c) or (c == "\\" and i + 1 < n and _ident_start(src[i + 1])):
            j = i + 1
            while j < n:
                if _ident_char(src[j]):
                    j += 1
                elif src[j] == "\\" and j + 1 < n and _ident_start(src[j + 1]):
                    j += 2
                else:
                    break
            word = src[i:j]
            out.append(Token("ident", word, line))
            i = j
            if word.lower() == "__halt_compiler":
                return n, line, True
            continue
        out.append(Token("punct", c, line))
        i += 1
    return n, line, False

