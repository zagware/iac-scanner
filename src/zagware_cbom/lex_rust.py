"""A Rust tokenizer producing :class:`zagware_cbom.clike.Token` lists, so the
clike structure helpers (``match``, ``split``, ``literal``) work on Rust too
(docs/specs/cbom.md §7 Phase 4).

Like clike it is deliberately not a parser. It gets the lexical traps right:
line and nested block comments (doc comments included) are not code; string,
byte-string, C-string and raw-string literals (``r#"…"#`` with any number of
``#``) are values, never code; a char literal (``'a'``, ``'\\u{1F600}'``) is
told apart from a lifetime or label (``&'a str``, ``'outer:``), which is
emitted as an ``ident`` whose value keeps the quote so it can never equal a
real name. Raw identifiers (``r#type``) keep their ``r#`` prefix for the same
reason. Integer literals are normalised to decimal text without type suffix
(``1024usize`` -> ``1024``, ``0x10_u32`` -> ``16``) so ``clike.literal`` reads
them. ``::`` is two ``:`` punct tokens; every punct token is one character.

String literals directly inside a formatting or concatenating macro
(``format!``, ``concat!``, ``println!``…) are emitted as kind ``template``: the
macro's value is computed, so the strings in it are never literals.

Never raises on malformed input: an unterminated literal or comment runs to
the end of the file. Nothing here executes or evaluates scanned code.
"""
from __future__ import annotations

import re

from .clike import Token

# Strings directly inside these macro invocations are templates, not literals.
_FMT_MACROS = frozenset({
    "format", "format_args", "concat", "print", "println", "eprint", "eprintln", "write", "writeln",
    "panic", "unreachable", "todo", "unimplemented", "assert", "assert_eq", "assert_ne",
    "debug_assert", "debug_assert_eq", "debug_assert_ne", "trace", "debug", "info", "warn", "error",
    "log", "const_format", "formatcp", "concatcp",
})

_WS = re.compile(r"\s+")
_IDENT = re.compile(r"[^\W\d]\w*")
_NUM = re.compile(
    r"(0[xX][0-9a-fA-F_]*|0[oO][0-7_]*|0[bB][01_]*)((?:[iu](?:8|16|32|64|128|size))?)"
    r"|(\d[\d_]*(?:\.\d[\d_]*|\.(?![.\w]))?(?:[eE][+-]?_*\d[\d_]*)?)((?:[iu](?:8|16|32|64|128|size)|f32|f64)?)")
_STR_BODY = re.compile(r'(?:[^"\\]+|\\.)*', re.S)
_CHAR = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F_]{0,8}\}|x[0-9a-fA-F]{2}|[^\n])|[^\\'\n\r\t])'")
_COMMENT_DELIM = re.compile(r"/\*|\*/")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", "'": "'", '"': '"'}
_OPEN = frozenset("([{")
_CLOSE = frozenset(")]}")


def _decode(raw: str) -> str:
    """Resolve Rust string escapes (``\\n``, ``\\x41``, ``\\u{…}``, and a
    backslash-newline that skips the following whitespace)."""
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
        if nxt == "\n" or (nxt == "\r" and raw[i + 2:i + 3] == "\n"):
            i += 2
            while i < n and raw[i] in " \t\r\n":
                i += 1
            continue
        if nxt == "x" and i + 4 <= n:
            try:
                out.append(chr(int(raw[i + 2:i + 4], 16)))
                i += 4
                continue
            except ValueError:
                pass
        if nxt == "u" and raw[i + 2:i + 3] == "{":
            end = raw.find("}", i + 3)
            if 0 <= end <= i + 12:
                try:
                    out.append(chr(int(raw[i + 3:end].replace("_", ""), 16)))
                    i = end + 1
                    continue
                except (ValueError, OverflowError):
                    pass
        out.append(_ESCAPES.get(nxt, nxt))
        i += 2
    return "".join(out)


def _number(body: str) -> str:
    """Decimal text of an integer literal body; floats and junk unchanged."""
    text = body.replace("_", "")
    low = text[:2].lower()
    try:
        if low == "0x":
            return str(int(text[2:], 16))
        if low == "0o":
            return str(int(text[2:], 8))
        if low == "0b":
            return str(int(text[2:], 2))
        if text.isdigit():
            return str(int(text))
    except ValueError:
        pass
    return body


def tokenize(src: str) -> list[Token]:
    """Tokens of Rust source *src* (see the module docstring)."""
    out: list[Token] = []
    stack: list[bool] = []  # per open bracket: is it a formatting macro's?
    i, n, line = 0, len(src), 1
    if src.startswith("#!") and not src.startswith("#!["):
        j = src.find("\n")
        i = n if j < 0 else j

    def string(kind_raw: bool, start: int, body: str, end: int) -> None:
        nonlocal line
        kind = "template" if stack and stack[-1] else "string"
        out.append(Token(kind, body if kind_raw else _decode(body), line))
        line += src.count("\n", start, end)

    while i < n:
        c = src[i]
        if c.isspace():
            m = _WS.match(src, i)
            line += m.group().count("\n")
            i = m.end()
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth, end = 0, n
            for m in _COMMENT_DELIM.finditer(src, i):
                depth += 1 if m.group() == "/*" else -1
                if depth == 0:
                    end = m.end()
                    break
            line += src.count("\n", i, end)
            i = end
            continue
        if c == '"':
            m = _STR_BODY.match(src, i + 1)
            end = m.end() + 1 if m.end() < n else n
            string(False, i, m.group(), end)
            i = end
            continue
        if c == "'":
            m = _CHAR.match(src, i)
            if m is not None:
                out.append(Token("char", _decode(m.group()[1:-1]), line))
                i = m.end()
                continue
            m = _IDENT.match(src, i + 1)
            if m is not None:
                out.append(Token("ident", "'" + m.group(), line))
                i = m.end()
                continue
            out.append(Token("punct", "'", line))
            i += 1
            continue
        if "0" <= c <= "9":
            m = _NUM.match(src, i)
            body = m.group(1) if m.group(1) is not None else m.group(3)
            out.append(Token("number", _number(body), line))
            i = m.end()
            continue
        m = _IDENT.match(src, i)
        if m is not None:
            word, j = m.group(), m.end()
            nxt = src[j] if j < n else ""
            if word in ("r", "br", "cr") and nxt in ('"', "#"):
                h = j
                while h < n and src[h] == "#":
                    h += 1
                if h < n and src[h] == '"':
                    close = '"' + "#" * (h - j)
                    k = src.find(close, h + 1)
                    end = n if k < 0 else k + len(close)
                    string(True, i, src[h + 1:n if k < 0 else k], end)
                    i = end
                    continue
                if word == "r" and h == j + 1:
                    raw = _IDENT.match(src, h)
                    if raw is not None:
                        out.append(Token("ident", "r#" + raw.group(), line))
                        i = raw.end()
                        continue
            elif word in ("b", "c") and nxt == '"':
                body = _STR_BODY.match(src, j + 1)
                end = body.end() + 1 if body.end() < n else n
                string(False, i, body.group(), end)
                i = end
                continue
            elif word == "b" and nxt == "'":
                ch = _CHAR.match(src, j)
                if ch is not None:
                    out.append(Token("char", _decode(ch.group()[1:-1]), line))
                    i = ch.end()
                    continue
            out.append(Token("ident", word, line))
            i = j
            continue
        if c in _OPEN:
            stack.append(len(out) >= 2 and out[-1].kind == "punct" and out[-1].value == "!"
                         and out[-2].kind == "ident" and out[-2].value in _FMT_MACROS)
        elif c in _CLOSE and stack:
            stack.pop()
        out.append(Token("punct", c, line))
        i += 1
    return out
