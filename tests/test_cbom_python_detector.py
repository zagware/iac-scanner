"""Phase 2 Python CBOM detector (docs/specs/cbom.md §7 Phase 2): rules are data
(src/zagware_cbom/rules/python.json); every rule id has a positive case here
and the coverage guard below fails when a rule is added without one."""
from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path

import pytest

from zagware_cbom import python_detector as det

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "python.json"
PY_APP = Path(__file__).resolve().parent / "fixtures" / "cbom" / "python-app"

CRY = "from cryptography.hazmat.primitives"
ASYM = "from cryptography.hazmat.primitives.asymmetric"


def _never(_path: str) -> bool:
    return False


def _write(root: Path, rel: str, source: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source))
    return path


def _scan_src(tmp_path: Path, source: str) -> set[tuple[str, str, str, str]]:
    _write(tmp_path, "m.py", source)
    return {(d["rule_id"], d["family"], d["parameter"], d["mode"]) for d in det.scan(str(tmp_path), _never)}


# (source, expected {(rule_id, family, parameter, mode)}); the source must
# produce exactly the expected set.
POSITIVE: list[tuple[str, set[tuple[str, str, str, str]]]] = [
    ("import hashlib\nhashlib.md5(b'')\nf = hashlib.sha3_512\nhashlib.blake2s()\n",
     {("ZCB-PY-0001", "MD5", "", ""), ("ZCB-PY-0001", "SHA-3", "512", ""), ("ZCB-PY-0001", "BLAKE2", "256", "")}),
    ("import hashlib\nhashlib.new('SHA-256')\nhashlib.new(name='md5')\nhashlib.new(n)\nhashlib.new('attacker-text')\n",
     {("ZCB-PY-0002", "SHA-2", "256", ""), ("ZCB-PY-0002", "MD5", "", "")}),
    ("import hashlib\nhashlib.pbkdf2_hmac('sha1', b'p', b's', 1000)\n", {("ZCB-PY-0003", "PBKDF2", "SHA-1", "")}),
    ("import hashlib\nhashlib.scrypt(b'p', salt=b's', n=2, r=8, p=1)\n", {("ZCB-PY-0004", "scrypt", "", "")}),
    ("import hashlib\nhashlib.file_digest(f, 'sha512')\nhashlib.file_digest(f, hashlib.sha1)\n",
     {("ZCB-PY-0005", "SHA-2", "512", ""), ("ZCB-PY-0005", "SHA-1", "", "")}),
    ("import hmac, hashlib\nhmac.new(k, m, hashlib.sha1)\nhmac.new(k, digestmod='sha256')\nhmac.HMAC(k, m, digestmod=d)\n",
     {("ZCB-PY-0006", "HMAC", "SHA-1", ""), ("ZCB-PY-0006", "HMAC", "SHA-256", ""), ("ZCB-PY-0006", "HMAC", "", "")}),
    ("import hmac\nhmac.digest(k, m, 'md5')\n", {("ZCB-PY-0007", "HMAC", "MD5", "")}),
    ("import ssl\nssl.PROTOCOL_SSLv3\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)\nssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n",
     {("ZCB-PY-0008", "SSL", "3", ""), ("ZCB-PY-0008", "TLS", "1.1", "")}),
    ("import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_2\n", {("ZCB-PY-0009", "TLS", "1.2", "")}),
    ("import secrets\nsecrets.token_bytes(32)\nsecrets.compare_digest(a, b)\n", {("ZCB-PY-0010", "CSPRNG", "", "")}),
    (f"{ASYM} import rsa\nrsa.generate_private_key(65537, 3072)\nrsa.generate_private_key(public_exponent=65537, key_size=n)\n",
     {("ZCB-PY-0011", "RSA", "3072", ""), ("ZCB-PY-0011", "RSA", "", "")}),
    (f"{ASYM} import ec\nec.generate_private_key(ec.SECP384R1())\nec.generate_private_key(curve=ec.SECP256K1())\n",
     {("ZCB-PY-0012", "ECDSA", "P-384", ""), ("ZCB-PY-0012", "ECDSA", "secp256k1", "")}),
    (f"{ASYM} import ec\nec.derive_private_key(1, ec.SECP521R1())\n", {("ZCB-PY-0013", "ECDSA", "P-521", "")}),
    (f"{ASYM} import ec\nk.exchange(ec.ECDH(), peer)\n", {("ZCB-PY-0014", "ECDH", "", "")}),
    (f"{ASYM} import ec\nk.sign(d, ec.ECDSA(algo))\n", {("ZCB-PY-0015", "ECDSA", "", "")}),
    (f"{ASYM}.ed25519 import Ed25519PublicKey\nEd25519PublicKey.from_public_bytes(b)\n",
     {("ZCB-PY-0016", "EdDSA", "Ed25519", "")}),
    (f"{ASYM} import ed448\ned448.Ed448PrivateKey.generate()\n", {("ZCB-PY-0017", "EdDSA", "Ed448", "")}),
    (f"{ASYM} import x25519\nx25519.X25519PrivateKey.generate()\n", {("ZCB-PY-0018", "X25519", "", "")}),
    (f"{ASYM}.x448 import X448PrivateKey\nX448PrivateKey.from_private_bytes(b)\n", {("ZCB-PY-0019", "X448", "", "")}),
    (f"{ASYM} import dsa\ndsa.generate_private_key(key_size=1024)\ndsa.generate_parameters(2048)\n",
     {("ZCB-PY-0020", "DSA", "1024", ""), ("ZCB-PY-0020", "DSA", "2048", "")}),
    (f"{ASYM} import dh\ndh.generate_parameters(generator=2, key_size=512)\n", {("ZCB-PY-0021", "DH", "512", "")}),
    (f"{CRY}.ciphers import Cipher, algorithms, modes\nCipher(algorithms.AES(k), modes.ECB())\n"
     "from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES\nCipher(TripleDES(k), mode=modes.CBC(iv))\n",
     {("ZCB-PY-0022", "AES", "", "ecb"), ("ZCB-PY-0022", "3DES", "", "cbc")}),
    (f"{CRY}.ciphers import Cipher, algorithms\nalgo = algorithms.ARC4(k)\nCipher(algo, None)\nalgorithms.AES256(k)\n",
     {("ZCB-PY-0023", "RC4", "", ""), ("ZCB-PY-0023", "AES", "256", "")}),
    (f"{CRY}.ciphers.aead import ChaCha20Poly1305, AESCCM\nChaCha20Poly1305(k)\nAESCCM(k)\n",
     {("ZCB-PY-0024", "ChaCha20-Poly1305", "256", ""), ("ZCB-PY-0024", "AES", "", "ccm")}),
    (f"{CRY}.ciphers.aead import AESSIV\nAESSIV.generate_key(bit_length=512)\nAESSIV.generate_key(n)\n",
     {("ZCB-PY-0025", "AES", "512", "siv"), ("ZCB-PY-0025", "AES", "", "siv")}),
    (f"{CRY} import hashes\nhashes.MD5()\nhashes.SHA3_256()\nhashes.Hash(hashes.SHA1())\n",
     {("ZCB-PY-0026", "MD5", "", ""), ("ZCB-PY-0026", "SHA-3", "256", ""), ("ZCB-PY-0026", "SHA-1", "", "")}),
    (f"{CRY} import hashes, hmac\nhmac.HMAC(k, hashes.SHA512())\n", {("ZCB-PY-0027", "HMAC", "SHA-512", "")}),
    (f"{CRY}.kdf.pbkdf2 import PBKDF2HMAC\n{CRY} import hashes\n"
     "PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=s, iterations=1)\n", {("ZCB-PY-0028", "PBKDF2", "SHA-1", "")}),
    (f"{CRY}.kdf.hkdf import HKDF, HKDFExpand\n{CRY} import hashes\n"
     "HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'')\nHKDFExpand(hashes.SHA384(), 32, b'')\n",
     {("ZCB-PY-0029", "HKDF", "SHA-256", ""), ("ZCB-PY-0029", "HKDF", "SHA-384", "")}),
    (f"{CRY}.kdf.scrypt import Scrypt\nScrypt(salt=s, length=32, n=2**14, r=8, p=1)\n", {("ZCB-PY-0030", "scrypt", "", "")}),
    (f"{CRY}.kdf.argon2 import Argon2id\nArgon2id(salt=s, length=32, iterations=1, lanes=4, memory_cost=65536)\n",
     {("ZCB-PY-0031", "Argon2", "", "")}),
    ("from cryptography.fernet import Fernet\nFernet(k)\n", {("ZCB-PY-0032", "AES", "128", "cbc")}),
    ("from Cryptodome.Cipher import AES\nAES.new(k, AES.MODE_ECB)\nAES.new(k, mode=AES.MODE_GCM, nonce=n)\nAES.new(k, m)\n",
     {("ZCB-PY-0033", "AES", "", "ecb"), ("ZCB-PY-0033", "AES", "", "gcm"), ("ZCB-PY-0033", "AES", "", "")}),
    ("from Crypto.Cipher import ARC4, ChaCha20_Poly1305, Salsa20\nARC4.new(k)\nChaCha20_Poly1305.new(key=k)\nSalsa20.new(key=k)\n",
     {("ZCB-PY-0034", "RC4", "", ""), ("ZCB-PY-0034", "ChaCha20-Poly1305", "256", ""), ("ZCB-PY-0034", "Salsa20", "", "")}),
    ("from Crypto.Cipher import DES\nmode = DES.MODE_ECB\nDES.new(k, mode)\n",
     {("ZCB-PY-0035", "DES", "", "ecb"), ("ZCB-PY-0033", "DES", "", "")}),
    ("from Crypto.Hash import SHA256, MD5\nSHA256.new(b'')\nMD5.new()\n",
     {("ZCB-PY-0036", "SHA-2", "256", ""), ("ZCB-PY-0036", "MD5", "", "")}),
    ("from Crypto.Hash import HMAC, SHA256\nHMAC.new(k, digestmod=SHA256)\nHMAC.new(k, b'msg')\n",
     {("ZCB-PY-0037", "HMAC", "SHA-256", ""), ("ZCB-PY-0037", "HMAC", "MD5", "")}),
    ("from Crypto.PublicKey import RSA\nRSA.generate(1024)\n", {("ZCB-PY-0038", "RSA", "1024", "")}),
    ("from Crypto.PublicKey import RSA\nRSA.import_key(data)\nRSA.construct((n, 65537))\n", {("ZCB-PY-0039", "RSA", "", "")}),
    ("from Crypto.PublicKey import DSA\nDSA.generate(bits=2048)\n", {("ZCB-PY-0040", "DSA", "2048", "")}),
    ("from Crypto.PublicKey import ECC\nECC.generate(curve='P-256')\nECC.generate(curve='Ed25519')\nECC.generate(curve='secp192r1')\n",
     {("ZCB-PY-0041", "ECDSA", "P-256", ""), ("ZCB-PY-0041", "EdDSA", "Ed25519", ""), ("ZCB-PY-0041", "ECDSA", "P-192", "")}),
    ("from Crypto.Protocol.KDF import PBKDF2\nfrom Crypto.Hash import SHA512\n"
     "PBKDF2(p, s, 32, count=1000, hmac_hash_module=SHA512)\nPBKDF2(p, s)\n",
     {("ZCB-PY-0042", "PBKDF2", "SHA-512", ""), ("ZCB-PY-0042", "PBKDF2", "SHA-1", "")}),
    ("from Crypto.Protocol.KDF import scrypt\nscrypt(p, s, 32, N=2**14, r=8, p=1)\n", {("ZCB-PY-0043", "scrypt", "", "")}),
    ("from Crypto.Protocol.KDF import HKDF\nfrom Crypto.Hash import SHA256\nHKDF(m, 32, s, SHA256)\n",
     {("ZCB-PY-0044", "HKDF", "SHA-256", "")}),
    ("from Crypto.Protocol import KDF\nKDF.bcrypt(p, 12)\n", {("ZCB-PY-0045", "bcrypt", "", "")}),
    ("from Crypto.Random import get_random_bytes\nget_random_bytes(16)\n", {("ZCB-PY-0046", "CSPRNG", "", "")}),
    ("import nacl.secret\nnacl.secret.SecretBox(k)\n", {("ZCB-PY-0047", "XSalsa20-Poly1305", "256", "")}),
    ("from nacl.secret import Aead\nAead(k)\n", {("ZCB-PY-0048", "ChaCha20-Poly1305", "256", "")}),
    ("from nacl.public import PrivateKey, Box\nsk = PrivateKey.generate()\nBox(sk, pk)\n", {("ZCB-PY-0049", "X25519", "", "")}),
    ("from nacl.signing import SigningKey\nSigningKey.generate()\n", {("ZCB-PY-0050", "EdDSA", "Ed25519", "")}),
    ("import nacl.pwhash\nnacl.pwhash.str(p)\nnacl.pwhash.argon2i.kdf(32, p, s)\n", {("ZCB-PY-0051", "Argon2", "", "")}),
    ("from nacl import pwhash\npwhash.scryptsalsa208sha256.str(p)\n", {("ZCB-PY-0052", "scrypt", "", "")}),
    ("import nacl.hash\nnacl.hash.sha256(m)\n", {("ZCB-PY-0053", "SHA-2", "256", "")}),
    ("import nacl.utils\nnacl.utils.random(24)\n", {("ZCB-PY-0054", "CSPRNG", "", "")}),
    ("import jwt\njwt.encode(p, k)\njwt.encode(p, k, algorithm='RS256')\njwt.encode(p, k, 'none')\n",
     {("ZCB-PY-0055", "HMAC", "SHA-256", ""), ("ZCB-PY-0055", "RSA", "", ""), ("ZCB-PY-0055", "JWT-none", "", "")}),
    ("import jwt\njwt.decode(t, k, algorithms=['HS256', 'none', alg])\n",
     {("ZCB-PY-0056", "HMAC", "SHA-256", ""), ("ZCB-PY-0056", "JWT-none", "", "")}),
    ("from jose import jwt\njwt.encode(c, k, algorithm='ES512')\n", {("ZCB-PY-0057", "ECDSA", "P-521", "")}),
    ("from jose import jwt\njwt.decode(t, k, algorithms='ES256K')\n", {("ZCB-PY-0058", "ECDSA", "secp256k1", "")}),
    ("import paramiko\nparamiko.RSAKey.generate(1024)\n", {("ZCB-PY-0059", "RSA", "1024", "")}),
    ("from paramiko import RSAKey\nRSAKey.from_private_key_file(p)\n", {("ZCB-PY-0060", "RSA", "", "")}),
    ("from paramiko.dsskey import DSSKey\nDSSKey.generate()\nDSSKey.generate(bits=2048)\n",
     {("ZCB-PY-0061", "DSA", "1024", ""), ("ZCB-PY-0061", "DSA", "2048", "")}),
    ("import paramiko\nparamiko.DSSKey(filename=p)\n", {("ZCB-PY-0062", "DSA", "", "")}),
    (f"import paramiko\n{ASYM} import ec\nparamiko.ECDSAKey.generate()\n"
     "paramiko.ECDSAKey.generate(curve=ec.SECP384R1())\nparamiko.ECDSAKey.generate(bits=521)\n",
     {("ZCB-PY-0063", "ECDSA", "P-256", ""), ("ZCB-PY-0063", "ECDSA", "P-384", ""), ("ZCB-PY-0063", "ECDSA", "P-521", "")}),
    ("import paramiko\nparamiko.ECDSAKey.from_private_key(f)\n", {("ZCB-PY-0064", "ECDSA", "", "")}),
    ("import paramiko\nparamiko.Ed25519Key(filename=p)\n", {("ZCB-PY-0065", "EdDSA", "Ed25519", "")}),
    ("from OpenSSL import crypto\nkey = crypto.PKey()\nkey.generate_key(crypto.TYPE_RSA, 1024)\n"
     "crypto.PKey().generate_key(crypto.TYPE_DSA, 2048)\n",
     {("ZCB-PY-0066", "RSA", "1024", ""), ("ZCB-PY-0066", "DSA", "2048", "")}),
    ("from OpenSSL import crypto\ncrypto.sign(k, d, 'sha1')\n", {("ZCB-PY-0067", "SHA-1", "", "")}),
    ("from OpenSSL import crypto\ncrypto.verify(c, s, d, 'sha256')\n", {("ZCB-PY-0068", "SHA-2", "256", "")}),
    ("from OpenSSL import crypto\ncert = crypto.X509()\ncert.sign(k, 'md5')\n", {("ZCB-PY-0069", "MD5", "", "")}),
    ("from OpenSSL import SSL\nSSL.Context(SSL.TLSv1_METHOD)\n", {("ZCB-PY-0070", "TLS", "1.0", "")}),
    ("from OpenSSL import SSL\nctx.set_min_proto_version(SSL.TLS1_3_VERSION)\n", {("ZCB-PY-0071", "TLS", "1.3", "")}),
    ("import bcrypt\nbcrypt.hashpw(p, bcrypt.gensalt())\n", {("ZCB-PY-0072", "bcrypt", "", "")}),
    ("import rsa\nrsa.newkeys(512)\n", {("ZCB-PY-0073", "RSA", "512", "")}),
]


@pytest.mark.parametrize("source,expected", POSITIVE, ids=[sorted(e)[0][0] for _, e in POSITIVE])
def test_rule_positive(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


def test_every_rule_has_a_positive_case():
    rule_ids = {r["id"] for r in json.loads(RULES_FILE.read_text())["rules"]}
    covered = {rid for _, expected in POSITIVE for rid, *_ in expected}
    assert rule_ids - covered == set()
    assert covered <= rule_ids


def test_rules_file_ids_are_unique_stable_and_noted():
    rules = json.loads(RULES_FILE.read_text())["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    assert all(r["note"].strip() for r in rules)


NEGATIVE = {
    "local function named like an API": "def md5(x):\n    return x\nmd5(b'')\n",
    "parameter shadows the module": "import hashlib\ndef f(hashlib):\n    return hashlib.md5(b'')\n",
    "local assignment shadows the module": "import hashlib\ndef f():\n    hashlib = make()\n    return hashlib.md5()\n",
    "string and comment": "import hashlib\n# hashlib.md5(b'')\nx = 'hashlib.md5(b\"\")'\n",
    "method on an unrelated object": (
        "import hashlib\nclass H:\n    def md5(self):\n        return 1\nH().md5()\nobj.md5()\nself.hashlib.md5()\n"),
    "unrelated module with the same attribute": (
        "import mylib\nfrom mylib import rsa\nmylib.md5(b'')\nrsa.generate_private_key(65537, 1024)\n"),
    "relative import": "from . import hashlib\nfrom .crypto import rsa\nhashlib.md5()\nrsa.newkeys(512)\n",
    "class body is invisible to methods": "class C:\n    import hashlib\n    def m(self):\n        return hashlib.md5()\n",
    "annotation only": f"{ASYM} import rsa\ndef f() -> rsa.RSAPrivateKey:\n    pass\n",
    "attribute that merely contains a rule symbol": "import hashlib\nhashlib.md5.__name__\nhashlib.sha1x()\n",
}


@pytest.mark.parametrize("source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, source):
    assert _scan_src(tmp_path, source) == set()


ALIASES = {
    "from hashlib import md5 as h": ("from hashlib import md5 as h\nh(b'')\n", {("ZCB-PY-0001", "MD5", "", "")}),
    "import hashlib as hl": ("import hashlib as hl\nhl.sha1()\n", {("ZCB-PY-0001", "SHA-1", "", "")}),
    "asymmetric import rsa as r": (
        f"{ASYM} import rsa as r\nr.generate_private_key(public_exponent=65537, key_size=1024)\n",
        {("ZCB-PY-0011", "RSA", "1024", "")}),
    "import a.b.c binds a": (
        "import cryptography.hazmat.primitives.hashes\ncryptography.hazmat.primitives.hashes.SHA1()\n",
        {("ZCB-PY-0026", "SHA-1", "", "")}),
    "star import": ("from hashlib import *\nmd5()\n", {("ZCB-PY-0001", "MD5", "", "")}),
    "try/except ImportError fallback": (
        "try:\n    from Cryptodome.Cipher import AES\nexcept ImportError:\n    AES = None\nAES.new(k, AES.MODE_CBC)\n",
        {("ZCB-PY-0033", "AES", "", "cbc")}),
    "global import in a function": (
        "def f():\n    global hashlib\n    import hashlib\ndef g():\n    return hashlib.md5()\n",
        {("ZCB-PY-0001", "MD5", "", "")}),
}


@pytest.mark.parametrize("source,expected", ALIASES.values(), ids=ALIASES.keys())
def test_alias_resolution(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


def test_function_level_import_does_not_leak_to_other_functions(tmp_path):
    _write(tmp_path, "m.py", """\
        def f():
            import hashlib as x
            return x.md5()
        def g():
            return x.md5()
        """)
    found = det.scan(str(tmp_path), _never)
    assert [(d["line"], d["family"], d["evidence"]) for d in found] == [(3, "MD5", "hashlib.md5")]


@pytest.mark.parametrize("arg,parameter", [
    ("1024", "1024"), ("n", ""), ("True", ""), ("2**4096", ""), ("99999999", ""), ("-1", ""), ("'2048'", ""),
])
def test_key_size_literal_vs_non_literal(tmp_path, arg, parameter):
    source = f"{ASYM} import rsa\nrsa.generate_private_key(public_exponent=65537, key_size={arg})\n"
    assert _scan_src(tmp_path, source) == {("ZCB-PY-0011", "RSA", parameter, "")}


def test_starred_arguments_leave_the_parameter_unknown(tmp_path):
    source = f"{ASYM} import rsa\nrsa.generate_private_key(*args)\nrsa.generate_private_key(65537, **kw)\n"
    assert _scan_src(tmp_path, source) == {("ZCB-PY-0011", "RSA", "", "")}


def test_consumed_arguments_are_not_double_counted(tmp_path):
    source = (
        "import ssl, hmac, hashlib\nfrom Crypto.Cipher import AES\n"
        "ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
        "AES.new(k, AES.MODE_ECB)\n"
        "hmac.new(k, m, hashlib.md5)\n"
    )
    assert _scan_src(tmp_path, source) == {
        ("ZCB-PY-0008", "TLS", "1.0", ""), ("ZCB-PY-0033", "AES", "", "ecb"), ("ZCB-PY-0006", "HMAC", "MD5", ""),
    }


def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "m.py", (
        f"{CRY}.ciphers.aead import AESGCM\nimport jwt\n"
        "AESGCM(b'TOPSECRETKEYBYTES0123456789abcdef')\n"
        "jwt.decode(t, 'TOPSECRETHMACKEY', algorithms=['TOPSECRETALG', 'HS512'])\n"))
    found = det.scan(str(tmp_path), _never)
    assert {(d["family"], d["parameter"]) for d in found} == {("AES", ""), ("HMAC", "SHA-512")}
    assert "TOPSECRET" not in json.dumps(found)


def test_fixture_python_app_full_set():
    found = det.scan(str(PY_APP), _never)
    assert all(d["file_path"] == "app.py" and d["detector"] == "zagware:python" for d in found)
    assert [(d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"], d["parameter"], d["mode"])
            for d in found] == [
        (14, "ZCB-PY-0001", "algorithm", "hash", "MD5", "", ""),
        (15, "ZCB-PY-0001", "algorithm", "hash", "SHA-1", "", ""),
        (16, "ZCB-PY-0001", "algorithm", "hash", "SHA-2", "256", ""),
        (21, "ZCB-PY-0011", "algorithm", "pke", "RSA", "2048", ""),
        (22, "ZCB-PY-0026", "algorithm", "hash", "SHA-2", "256", ""),
        (26, "ZCB-PY-0011", "algorithm", "pke", "RSA", "1024", ""),
        (30, "ZCB-PY-0012", "algorithm", "signature", "ECDSA", "P-256", ""),
        (31, "ZCB-PY-0015", "algorithm", "signature", "ECDSA", "", ""),
        (31, "ZCB-PY-0026", "algorithm", "hash", "SHA-2", "256", ""),
        (35, "ZCB-PY-0016", "algorithm", "signature", "EdDSA", "Ed25519", ""),
        (39, "ZCB-PY-0025", "algorithm", "ae", "AES", "256", "gcm"),
        (40, "ZCB-PY-0024", "algorithm", "ae", "AES", "", "gcm"),
        (44, "ZCB-PY-0032", "algorithm", "block-cipher", "AES", "128", "cbc"),
        (48, "ZCB-PY-0033", "algorithm", "block-cipher", "3DES", "", "cbc"),
        (53, "ZCB-PY-0008", "protocol", "other", "TLS", "1.0", ""),
    ]
    assert {d["evidence"] for d in found if d["line"] in (14, 48, 53)} == {
        "hashlib.md5", "Crypto.Cipher.DES3.new", "ssl.PROTOCOL_TLSv1"}


def test_parse_errors_are_skipped_and_counted(tmp_path):
    _write(tmp_path, "bad.py", "import hashlib\ndef (:\n    hashlib.md5()\n")
    (tmp_path / "nul.py").write_bytes(b"import hashlib\x00\nhashlib.md5()\n")
    _write(tmp_path, "deep.py", "import hashlib\nx = " + "+".join(["1"] * 5000) + "\nhashlib.sha1()\n")
    _write(tmp_path, "good.py", "import hashlib\nhashlib.md5()\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert [(d["file_path"], d["family"]) for d in found] == [("deep.py", "SHA-1"), ("good.py", "MD5")]
    assert stats["parse_errors"] == 2


def test_excluded_paths_and_git_are_pruned(tmp_path):
    md5 = "import hashlib\nhashlib.md5()\n"
    for rel in ("src/app.py", "src/skip.py", "vendor/lib/x.py", ".git/hooks/h.py", "docs/notes.txt"):
        _write(tmp_path, rel, md5)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "vendor" or rel == "src/skip.py"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["src/app.py"]
    assert "vendor" in asked and "src/skip.py" in asked
    assert not any(a.startswith((".git", "vendor/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "secret.py", "import hashlib\nhashlib.md5()\n")
    repo = tmp_path / "repo"
    _write(repo, "ok.py", "import hashlib\nhashlib.sha1()\n")
    os.symlink(outside / "secret.py", repo / "link.py")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["family"]) for d in found] == [("ok.py", "SHA-1")]
    assert read == [str(repo / "ok.py")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "big.py", "import hashlib\nhashlib.md5()\n" + "#" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    for name in ("b.py", "a.py", "c/z.py"):
        _write(tmp_path, name, "import hashlib, jwt\njwt.decode(t, k, algorithms=['none', 'HS256'])\nhashlib.md5()\n")
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::3]] == ["a.py", "b.py", "c/z.py"]
