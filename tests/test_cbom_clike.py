"""The shared C-family tokenizer (src/zagware_cbom/clike.py) the Java/Kotlin
and JS/TS CBOM detectors stand on: comments are not code, literals are values,
interpolated strings are never literals, and brackets delimit calls."""
from __future__ import annotations

import pytest

from zagware_cbom.clike import array_items, literal, object_props, split, tokenize


def kinds(src, lang):
    return [(t.kind, t.value) for t in tokenize(src, lang)]


def strings(src, lang):
    return [t.value for t in tokenize(src, lang) if t.kind == "string"]


class TestComments:
    @pytest.mark.parametrize("lang", ["java", "kotlin", "js"])
    def test_comments_hide_code(self, lang):
        src = '// Cipher.getInstance("DES")\n/* createHash("md5") */\nx("AES");'
        assert strings(src, lang) == ["AES"]

    def test_kotlin_block_comments_nest(self):
        assert strings('/* a /* b */ "hidden" */ "seen"', "kotlin") == ["seen"]

    def test_java_block_comments_do_not_nest(self):
        assert strings('/* a /* b */ "seen" */', "java") == ["seen"]

    def test_line_numbers_survive_multiline_comments_and_strings(self):
        toks = tokenize('/*\n\n*/\n`a\nb`\nx', "js")
        assert [(t.kind, t.line) for t in toks] == [("string", 4), ("ident", 6)]


class TestStrings:
    def test_escapes_are_decoded(self):
        assert strings(r'"a\"b" "\u0041" ' + r"'\x41'", "js") == ['a"b', "A", "A"]

    def test_js_template_with_interpolation_is_not_a_literal(self):
        assert kinds("`aes-${bits}-cbc` `aes-128-ecb`", "js") == [
            ("template", "aes-${bits}-cbc"), ("string", "aes-128-ecb")]

    def test_kotlin_string_templates_are_not_literals(self):
        assert [t.kind for t in tokenize('"AES/$mode" "AES/${m}" "a\\$b" "AES"', "kotlin")] == [
            "template", "template", "string", "string"]

    def test_java_text_block_and_kotlin_raw_string(self):
        assert strings('"""\nAES/ECB/NoPadding"""', "java") == ["\nAES/ECB/NoPadding"]
        assert strings('"""MD5"""', "kotlin") == ["MD5"]

    def test_java_char_literal_is_not_a_string(self):
        assert kinds("'a'", "java") == [("char", "a")]
        assert kinds("'a'", "js") == [("string", "a")]

    def test_unterminated_string_stops_at_end_of_line(self):
        assert kinds('"MD5\nx', "java") == [("string", "MD5"), ("ident", "x")]


class TestJsRegex:
    def test_regex_literal_is_not_code(self):
        assert strings("const r = /createHash\\('md5'\\)/g; f('sha1')", "js") == ["sha1"]

    def test_division_is_not_a_regex(self):
        toks = kinds("a / b / c('md5')", "js")
        assert ("string", "md5") in toks and ("punct", "/") in toks

    def test_regex_with_slash_in_class(self):
        assert strings("x = /[/]/; y('ok')", "js") == ["ok"]


class TestNumbers:
    def test_literals(self):
        toks = tokenize("1024 0x400 1_024L 2048n 1.5e-3", "js")
        assert [literal([t]) for t in toks[:4]] == [1024, 1024, 1024, 2048]
        assert literal([toks[4]]) is None


class TestStructure:
    def test_split_respects_nesting(self):
        toks = tokenize("f('rsa', { modulusLength: 1024, publicKeyEncoding: { type: 'spki' } }, g(1, 2))", "js")
        args, close = split(toks, 1)
        assert close == len(toks) - 1
        assert [literal(a) for a in args] == ["rsa", None, None]
        props = object_props(args[1])
        assert literal(props["modulusLength"]) == 1024
        assert object_props(props["publicKeyEncoding"]) == {"type": [tokenize("'spki'", "js")[0]]}

    def test_arrays(self):
        toks = tokenize("['HS256', 'none', x]", "js")
        assert [literal(i) for i in array_items(toks)] == ["HS256", "none", None]

    def test_unbalanced_returns_nothing(self):
        toks = tokenize("f('a', (", "js")
        assert split(toks, 1) == ([], -1)

    def test_object_props_rejects_non_objects(self):
        assert object_props(tokenize("x", "js")) is None
        assert object_props(tokenize("{a: 1} + 1", "js")) is None
