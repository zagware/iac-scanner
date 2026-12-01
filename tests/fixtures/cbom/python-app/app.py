"""CBOM fixture: Python crypto usage. Not executed by tests; parsed only."""
import hashlib
import ssl

from Crypto.Cipher import DES3
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def digests(data: bytes) -> list[str]:
    return [
        hashlib.md5(data).hexdigest(),       # broken
        hashlib.sha1(data).hexdigest(),      # broken
        hashlib.sha256(data).hexdigest(),    # quantum-weakened
    ]


def rsa_sign(data: bytes) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def weak_rsa() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def ecdsa_sign(data: bytes) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def ed25519_sign(data: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.generate().sign(data)


def aes_gcm(data: bytes) -> bytes:
    key = AESGCM.generate_key(bit_length=256)
    return AESGCM(key).encrypt(b"\x00" * 12, data, None)


def fernet(data: bytes) -> bytes:
    return Fernet(Fernet.generate_key()).encrypt(data)


def triple_des(data: bytes) -> bytes:
    cipher = DES3.new(b"0123456789abcdef01234567", DES3.MODE_CBC, iv=b"\x00" * 8)
    return cipher.encrypt(data)


def legacy_tls() -> ssl.SSLContext:
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)
