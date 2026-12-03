"""A small tokenizer for HashiCorp Configuration Language (Terraform ``*.tf``)
and JSON (``*.tf.json``, CloudFormation and ARM templates).

It produces :class:`zagware_cbom.clike.Token` lists, so the shared structure
helpers apply. Comments (``#``, ``//``, ``/* */``) are dropped. A quoted
string containing a ``${...}`` interpolation or a ``%{...}`` directive is a
``template`` token and is never a literal; ``$${`` and ``%%{`` are the
escaped, literal forms. A heredoc is always a ``template``: it is multi-line
text (a policy document, a script), never an enum value, and Terraform keeps
its trailing newline. Identifiers may contain ``-`` as in HCL.
Punctuation is one character per token. Malformed input never raises: an
unterminated string ends at its line, an unterminated comment, heredoc or
interpolation at the end of the input.
"""
from __future__ import annotations

import re

from .clike import Token

_HEREDOC = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n")
_NUMBER = re.compile(r"\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", '"': '"', "\\": "\\", "/": "/"}
# Interpolations nest strings that nest interpolations; deeper than this the
# rest of the input is one template token (no legitimate file gets close).
_MAX_NESTING = 32


def _skip_interp(src: str, i: int, nesting: int) -> int:
    """Index just past the ``}`` closing an interpolation whose body starts at *i*."""
    n, depth = len(src), 1
    while i < n:
        c = src[i]
        if c == '"':
            i = _quoted(src, i, nesting + 1)[0]
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _quoted(src: str, i: int, nesting: int = 0) -> tuple[int, str, bool]:
    """(index past the closing quote, decoded value, is_template) for the
    string starting at ``src[i] == '"'``."""
    n = len(src)
    if nesting > _MAX_NESTING:
        return n, "", True
    out: list[str] = []
    template = False
    j = i + 1
    while j < n:
        c = src[j]
        if c == '"':
            return j + 1, "".join(out), template
        if c == "\n":
            # HCL and JSON strings never span lines: unterminated.
            return j, "".join(out), True
        if c == "\\" and j + 1 < n:
            e = src[j + 1]
            if e in "uU":
                width = 4 if e == "u" else 8
                digits = src[j + 2:j + 2 + width]
                try:
                    out.append(chr(int(digits, 16)) if len(digits) == width else e)
                    j += 2 + width if len(digits) == width else 2
                except (ValueError, OverflowError):
                    out.append(e)
                    j += 2
                continue
            out.append(_ESCAPES.get(e, e))
            j += 2
            continue
        if c in "$%" and j + 1 < n:
            if src[j + 1] == c and src.startswith("{", j + 2):
                out.append(c + "{")
                j += 3
                continue
            if src[j + 1] == "{":
                template = True
                j = _skip_interp(src, j + 2, nesting)
                continue
        out.append(c)
        j += 1
    return n, "".join(out), True


def _heredoc(src: str, m: re.Match) -> int:
    """Index past the heredoc's closing marker line (the end of input if none)."""
    end_marker = re.compile(r"^[ \t]*" + re.escape(m.group(2)) + r"[ \t]*\r?$", re.M)
    close = end_marker.search(src, m.end())
    return len(src) if close is None else close.end()


def tokenize(src: str) -> list[Token]:
    """Tokens of HCL or JSON *src*."""
    out: list[Token] = []
    append = out.append
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
        elif c in " \t\r\f\v\ufeff":
            i += 1
        elif c == "#" or (c == "/" and src.startswith("/", i + 1)):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif c == "/" and src.startswith("*", i + 1):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += src.count("\n", i, j)
            i = j
        elif c == '"':
            j, value, template = _quoted(src, i)
            append(Token("template" if template else "string", value, line))
            line += src.count("\n", i, j)
            i = j
        elif c == "<" and src.startswith("<", i + 1) and (m := _HEREDOC.match(src, i)):
            j = _heredoc(src, m)
            append(Token("template", src[m.end():j], line))
            line += src.count("\n", i, j)
            i = j
        elif c.isdigit():
            m = _NUMBER.match(src, i)
            append(Token("number", m.group(), line))
            i = m.end()
        elif c.isalpha() or c == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in "_-"):
                j += 1
            append(Token("ident", src[i:j], line))
            i = j
        else:
            append(Token("punct", c, line))
            i += 1
    return out
