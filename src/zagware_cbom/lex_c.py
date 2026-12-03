"""A C / C++ / Objective-C tokenizer producing :class:`zagware_cbom.clike.Token`
lists, so the clike structure helpers (``match``, ``split``, ``literal``) work
on C too (docs/specs/cbom.md §7 Phase 4).

Like clike it is deliberately not a parser, and it never runs the
preprocessor. It gets the lexical traps right:

- ``//`` comments (continued onto the next line by a trailing backslash) and
  ``/* */`` comments are not code; a backslash-newline splice is whitespace.
- String literals, with any encoding prefix (``L""``, ``u8""``, ``u""``,
  ``U""``), are values, never code. Escapes are decoded (``\\x41``, octal,
  ``\\u``). Adjacent string literals are concatenated, as the language does
  (``"ML-KEM-" "768"`` is one literal). C++11 raw strings
  (``R"delim(…)delim"``, any prefix) are kept verbatim.
- Character literals are kind ``char``; ``'`` inside a number is a digit
  separator (``1'024``). Integer literals are normalised to decimal text
  without suffix (``0x400u`` -> ``1024``, ``0b1`` -> ``1``, ``0400`` -> ``256``)
  so ``clike.literal`` reads them; other numbers keep their text.
- Preprocessor directives (``#`` first on a line) are not code. ``#include``,
  ``#include_next`` and Objective-C ``#import`` record the header as written
  in :attr:`Lexed.includes`. ``#define NAME body`` records object-like macros
  in :attr:`Lexed.defines`, and the body tokens of every ``#define`` are also
  emitted into the token stream, framed by ``;`` punct tokens, so crypto API
  use inside a macro body is still seen. Conditional directives are skipped,
  so both branches of ``#if``/``#else`` (and ``#if 0`` blocks) read as code.

C has no interpolated strings, so kind ``template`` is never produced. Every
punct token is one character (``->`` is ``-`` then ``>``, ``::`` is two
``:``). Never raises on malformed input: an unterminated string or character
literal ends at the end of its line, an unterminated comment or raw string at
the end of the file. Nothing here executes or evaluates scanned code.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .clike import Token

_HWS = re.compile(r"[ \t\r\f\v\ufeff]+")
_IDENT = re.compile(r"(?:[^\W\d]|\$)[\w$]*")
_NUMBER = re.compile(r"0[xX](?:[\w.]|'(?=\w)|(?<=[pP])[+-])*|\.?\d(?:[\w.]|'(?=\w)|(?<=[eEpP])[+-])*")
_INT = re.compile(
    r"(?:0[xX]([0-9a-fA-F]+)|0[bB]([01]+)|(0[0-7]*)|([1-9][0-9]*))(?:[uUlLzZ]{0,3}|[uU]?(?:wb|WB))")
_STR_BODY = re.compile(r'(?:[^"\\\n]+|\\.)*', re.S)
_CHAR_BODY = re.compile(r"(?:[^'\\\n]+|\\.)*", re.S)
_ESC = re.compile(r"\\(?:[xX]([0-9a-fA-F]+)|([0-7]{1,3})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|\r?\n|(.))", re.S)
_SIMPLE_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "a": "\a", "e": "\x1b"}
_STR_PREFIXES = frozenset(("L", "u", "U", "u8"))
_RAW_PREFIXES = frozenset(("R", "LR", "uR", "UR", "u8R"))
_RAW_DELIM_BAD = frozenset(" ()\\\t\v\f\r\n")
_INCLUDE_DIRECTIVES = frozenset(("include", "include_next", "import"))
# Longest header path recorded; longer ones are not real include paths.
_MAX_HEADER = 256


@dataclass(slots=True)
class Lexed:
    tokens: list[Token]
    # (header as written between <> or "", line)
    includes: list[tuple[str, int]] = field(default_factory=list)
    # object-like macros: (name, body tokens, line)
    defines: list[tuple[str, list[Token], int]] = field(default_factory=list)


def _unescape(m: re.Match) -> str:
    hexa, octal, u4, u8, simple = m.groups()
    if simple is not None:
        return _SIMPLE_ESC.get(simple, simple)
    text = hexa or u4 or u8
    if text is not None:
        if len(text) > 8:
            return "\ufffd"
        value = int(text, 16)
    elif octal is not None:
        value = int(octal, 8)
    else:  # backslash-newline splice
        return ""
    return chr(value) if value <= 0x10FFFF and not 0xD800 <= value <= 0xDFFF else "\ufffd"


def _decode(raw: str) -> str:
    return _ESC.sub(_unescape, raw) if "\\" in raw else raw


def _number_value(text: str) -> str:
    """Decimal text of an integer literal, else the literal without separators."""
    text = text.replace("'", "")
    m = _INT.fullmatch(text)
    if m is None:
        return text
    hexa, binary, octal, dec = m.groups()
    if hexa is not None:
        return str(int(hexa, 16))
    if binary is not None:
        return str(int(binary, 2))
    if octal is not None:
        return str(int(octal, 8))
    return dec


def _push_string(out: list[Token], value: str, line: int) -> None:
    if out and out[-1].kind == "string":
        prev = out[-1]
        out[-1] = Token("string", prev.value + value, prev.line)
    else:
        out.append(Token("string", value, line))


class _Lexer:
    __slots__ = ("src", "n", "i", "line", "bol", "lexed")

    def __init__(self, src: str) -> None:
        self.src = src
        self.n = len(src)
        self.i = 0
        self.line = 1
        self.bol = True  # only whitespace/comments so far on this line
        self.lexed = Lexed([])

    def run(self, out: list[Token], eol: bool) -> None:
        """Tokens into *out* until the end of input, or (``eol``) the end of
        the current logical line, which is left unconsumed."""
        src, n = self.src, self.n
        while self.i < n:
            i = self.i
            c = src[i]
            if c == "\n":
                if eol:
                    return
                self.line += 1
                self.i = i + 1
                self.bol = True
                continue
            if c in " \t\r\f\v\ufeff":
                self.i = _HWS.match(src, i).end()
                continue
            if c == "\\":
                j = i + 2 if src.startswith("\r\n", i + 1) else i + 1
                if j < n and src[j] == "\n":
                    self.line += 1
                    self.i = j + 1
                    continue
                out.append(Token("punct", c, self.line))
                self.i = i + 1
                self.bol = False
                continue
            if c == "/" and i + 1 < n and src[i + 1] in "/*":
                self.comment()
                continue
            if c == "#" and self.bol and not eol:
                self.directive()
                continue
            self.bol = False
            if c == '"':
                self.string(out, i)
            elif c == "'":
                self.char(out, i)
            elif c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
                m = _NUMBER.match(src, i)
                out.append(Token("number", _number_value(m.group()), self.line))
                self.i = m.end()
            else:
                m = _IDENT.match(src, i)
                if m is None:
                    out.append(Token("punct", c, self.line))
                    self.i = i + 1
                    continue
                word, j = m.group(), m.end()
                if j < n and src[j] in "\"'":
                    if word in _STR_PREFIXES:
                        if src[j] == '"':
                            self.string(out, j)
                        else:
                            self.char(out, j)
                        continue
                    if word in _RAW_PREFIXES and src[j] == '"' and self.raw_string(out, j):
                        continue
                out.append(Token("ident", word, self.line))
                self.i = j

    def comment(self) -> None:
        src, i = self.src, self.i
        if src[i + 1] == "*":
            j = src.find("*/", i + 2)
            end = self.n if j < 0 else j + 2
            self.line += src.count("\n", i, end)
            self.i = end
            return
        j = src.find("\n", i)
        while j > 0 and (src[j - 1] == "\\" or src[j - 2:j] == "\\\r"):
            self.line += 1
            j = src.find("\n", j + 1)
        self.i = self.n if j < 0 else j

    def string(self, out: list[Token], q: int) -> None:
        src = self.src
        end = _STR_BODY.match(src, q + 1).end()
        raw = src[q + 1:end]
        if end < self.n and src[end] == '"':
            end += 1
        _push_string(out, _decode(raw), self.line)
        self.line += raw.count("\n")
        self.i = end

    def char(self, out: list[Token], q: int) -> None:
        src = self.src
        end = _CHAR_BODY.match(src, q + 1).end()
        raw = src[q + 1:end]
        if end < self.n and src[end] == "'":
            end += 1
        out.append(Token("char", _decode(raw), self.line))
        self.line += raw.count("\n")
        self.i = end

    def raw_string(self, out: list[Token], q: int) -> bool:
        """``R"delim(…)delim"`` starting at the quote; False if malformed."""
        src = self.src
        paren = src.find("(", q + 1, q + 18)
        if paren < 0:
            return False
        delim = src[q + 1:paren]
        if any(ch in _RAW_DELIM_BAD for ch in delim):
            return False
        close = src.find(")" + delim + '"', paren + 1)
        if close < 0:
            body, end = src[paren + 1:], self.n
        else:
            body, end = src[paren + 1:close], close + len(delim) + 2
        _push_string(out, body, self.line)
        self.line += body.count("\n")
        self.i = end
        return True

    def skip_blanks(self) -> None:
        """Spaces, splices and block comments within the current line."""
        src, n = self.src, self.n
        while self.i < n:
            c = src[self.i]
            if c in " \t\r\f\v":
                self.i += 1
            elif c == "\\" and (src.startswith("\n", self.i + 1) or src.startswith("\r\n", self.i + 1)):
                self.i = src.find("\n", self.i) + 1
                self.line += 1
            elif src.startswith("/*", self.i):
                self.comment()
            else:
                return

    def directive(self) -> None:
        src, n = self.src, self.n
        line = self.line
        self.i += 1
        self.skip_blanks()
        m = _IDENT.match(src, self.i)
        name = m.group() if m else ""
        if m:
            self.i = m.end()
        if name in _INCLUDE_DIRECTIVES:
            self.skip_blanks()
            if self.i < n and src[self.i] in '<"':
                close = ">" if src[self.i] == "<" else '"'
                j = self.i + 1
                while j < n and src[j] != close and src[j] != "\n" and j - self.i <= _MAX_HEADER:
                    j += 1
                if j < n and src[j] == close:
                    self.lexed.includes.append((src[self.i + 1:j], line))
                    self.i = j + 1
        elif name == "define":
            self.skip_blanks()
            m = _IDENT.match(src, self.i)
            if m is None:
                self.run([], eol=True)
                return
            macro = m.group()
            self.i = m.end()
            function_like = self.i < n and src[self.i] == "("
            if function_like:
                j = self.i
                while j < n and src[j] not in ")\n":
                    j += 1
                self.i = j + 1 if j < n and src[j] == ")" else j
            body: list[Token] = []
            self.run(body, eol=True)
            if not function_like:
                self.lexed.defines.append((macro, body, line))
            if body:
                out = self.lexed.tokens
                out.append(Token("punct", ";", line))
                out.extend(body)
                out.append(Token("punct", ";", body[-1].line))
            return
        self.run([], eol=True)


def lex(src: str) -> Lexed:
    """Tokens, includes and object-like macros of one C/C++/Objective-C source."""
    lx = _Lexer(src)
    lx.run(lx.lexed.tokens, eol=False)
    return lx.lexed


def tokenize(src: str) -> list[Token]:
    """Just the tokens of *src* (see :func:`lex`)."""
    return lex(src).tokens


__all__ = ["Lexed", "lex", "tokenize"]
