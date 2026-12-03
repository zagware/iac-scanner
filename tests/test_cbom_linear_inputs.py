"""Hostile input must cost linear time (3.9.1). Each case below used to rescan
to the end of the file once per unclosed bracket, so a few hundred kilobytes
took minutes: 20,000 unclosed `setEnabledProtocols(` in Java took 152 s,
12,000 `Aes.Create(` in C# 28 s, 12,000 `$a = array(` in PHP 33 s.

Each case runs at two sizes, 4x apart. A quadratic walk grows ~16x, a linear
one ~4x; the bound leaves room for a busy machine without letting O(n²) pass.
"""
from __future__ import annotations

import time

import pytest

from zagware_cbom import c_detector, csharp_detector, jvm_detector, php_detector

CASES = {
    "java: unclosed setEnabledProtocols(": (
        lambda s: jvm_detector.detect_source(s, "A.java", "java"),
        "import javax.net.ssl.SSLSocket;\nclass A{void f(SSLSocket s){", "s.setEnabledProtocols("),
    "java: unclosed getInstance(": (
        lambda s: jvm_detector.detect_source(s, "A.java", "java"),
        "import javax.crypto.Cipher;\nclass A{void f(){", "Cipher.getInstance("),
    "kotlin: unclosed initialize(": (
        lambda s: jvm_detector.detect_source(s, "A.kt", "kotlin"),
        "import java.security.KeyPairGenerator\nfun f() { val kpg = KeyPairGenerator.getInstance(\"RSA\")\n",
        "kpg.initialize("),
    "c#: unclosed Aes.Create(": (
        lambda s: csharp_detector.detect_source(s, "A.cs", csharp_detector.Usings()),
        "using System.Security.Cryptography;\nclass A{void F(){", "Aes.Create("),
    "c#: unclosed SslProtocols value": (
        lambda s: csharp_detector.detect_source(s, "A.cs", csharp_detector.Usings()),
        "using System.Security.Authentication;\nclass A{void F(){", "x.SslProtocols = ("),
    "c: unclosed EVP call": (
        lambda s: c_detector.detect_source(s, "a.c", frozenset({"openssl"})),
        "#include <openssl/evp.h>\nvoid f(){", "EVP_CipherInit_ex(ctx, "),
    "php: unclosed array(": (
        lambda s: php_detector.detect_source(s, "a.php"), "<?php\n", "$a = array("),
    "php: unclosed openssl_encrypt(": (
        lambda s: php_detector.detect_source(s, "a.php"), "<?php\n", "openssl_encrypt($d, "),
}


@pytest.mark.parametrize("name", CASES)
def test_unbalanced_input_scales_linearly(name):
    detect, head, unit = CASES[name]
    timings = []
    for n in (3000, 12000):
        start = time.perf_counter()
        detect(head + unit * n)
        timings.append(time.perf_counter() - start)
    assert timings[1] < 10, timings
    assert timings[1] < 10 * max(timings[0], 0.02), timings


def test_c_include_index_resolves_deep_paths(tmp_path):
    """The include index keeps only the last four path components per file;
    a longer include still resolves, by its tail and then in full."""
    deep = tmp_path / "vendor" / "a" / "b" / "c" / "d" / "e"
    deep.mkdir(parents=True)
    (deep / "crypto.h").write_text("#include <openssl/evp.h>\n")
    (tmp_path / "main.c").write_text('#include "a/b/c/d/e/crypto.h"\nvoid f(void){ EVP_md5(); }\n')
    (tmp_path / "other.c").write_text('#include "x/b/c/d/e/crypto.h"\nvoid g(void){ EVP_md5(); }\n')
    found = c_detector.scan(str(tmp_path), lambda rel: False)
    assert [(d["file_path"], d["family"]) for d in found] == [("main.c", "MD5")]


def test_c_and_csharp_read_files_again_and_record_a_vanished_one(tmp_path, monkeypatch):
    """Both detectors drop the bytes after the first pass. A file that cannot
    be read in the second is listed as not inspected, not silently lost."""
    (tmp_path / "a.c").write_text("#include <openssl/evp.h>\nvoid f(void){ EVP_md5(); }\n")
    (tmp_path / "A.cs").write_text("using System.Security.Cryptography;\nclass A { void F() { MD5.Create(); } }\n")
    real = c_detector.read_regular

    def vanish(path):
        raise FileNotFoundError(path)

    for module in (c_detector, csharp_detector):
        monkeypatch.setattr(module, "read_regular", vanish)
        stats: dict = {}
        assert module.scan(str(tmp_path), lambda rel: False, stats) == []
        assert [reason for _, reason in stats["not_inspected"]] == ["unreadable"]
        monkeypatch.setattr(module, "read_regular", real)
        assert [d["family"] for d in module.scan(str(tmp_path), lambda rel: False)] == ["MD5"]
