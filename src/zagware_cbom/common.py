"""Shared plumbing for the Zagware CBOM detectors: the detection vocabulary,
the attacker-safe tree walk and the deterministic output order.

Every detector in this package reads attacker-authored trees, so the walk
never follows symlinks, reads only regular files up to ``MAX_FILE_BYTES``
(opened with O_NOFOLLOW|O_NONBLOCK so a FIFO swapped in cannot hang it) and
always skips ``.git``.
"""
from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator

MAX_FILE_BYTES = 1024 * 1024

# The families the scanner's classification table (scanner._CBOM_ALGO_CLASS)
# keys on. A detection outside this set is a bug in a rules file.
FAMILIES = frozenset({
    "RSA", "DSA", "DH", "ECDSA", "ECDH", "EdDSA", "X25519", "X448", "ElGamal", "ML-KEM",
    "ML-DSA", "SLH-DSA", "LMS", "XMSS", "FN-DSA", "Hybrid-KEM", "AES", "ChaCha20-Poly1305",
    "ChaCha20", "XSalsa20-Poly1305", "Salsa20", "DES", "3DES", "RC2", "RC4", "Blowfish",
    "CAST5", "Twofish", "MD2", "MD4", "MD5", "SHA-1", "SHA-2", "SHA-3", "BLAKE2", "RIPEMD-160",
    "HMAC", "PBKDF2", "HKDF", "scrypt", "Argon2", "bcrypt", "TLS", "DTLS", "SSL", "CSPRNG",
    "JWT-none",
})
PRIMITIVES = frozenset({
    "pke", "signature", "kem", "key-agree", "hash", "mac", "block-cipher", "stream-cipher",
    "ae", "kdf", "drbg", "other",
})
ASSET_TYPES = frozenset({"algorithm", "protocol", "related-crypto-material"})


def read_regular(path: str) -> bytes | None:
    """File bytes, or None if not a regular file within the size cap."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)
    return None if len(data) > MAX_FILE_BYTES else data


def walk(root: str, is_excluded: Callable[[str], bool], accept: Callable[[str], bool],
         counts: dict[str, int]) -> Iterator[tuple[str, bytes]]:
    """Yield (repo-relative POSIX path, bytes) for every accepted regular file.

    ``accept(name)`` filters on the file name. ``is_excluded`` gets the
    repo-relative paths of directories (no trailing slash; True prunes the
    subtree) and of files. ``counts`` gains files_seen and files_skipped (not
    regular, too large or unreadable)."""
    counts.setdefault("files_seen", 0)
    counts.setdefault("files_skipped", 0)
    root = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/") + "/"
        dirnames[:] = [d for d in sorted(dirnames) if d != ".git" and not is_excluded(rel_dir + d)]
        for name in sorted(filenames):
            if not accept(name):
                continue
            rel = rel_dir + name
            if is_excluded(rel):
                continue
            counts["files_seen"] += 1
            path = os.path.join(dirpath, name)
            try:
                st = os.lstat(path)
                data = read_regular(path) if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE_BYTES else None
            except OSError:
                data = None
            if data is None:
                counts["files_skipped"] += 1
                continue
            yield rel, data


def finalize(found: list[dict]) -> list[dict]:
    """Deduplicate and sort detections into the order every detector emits."""
    unique = {tuple(sorted(d.items())): d for d in found}
    return sorted(unique.values(), key=lambda d: (
        d["file_path"], d["line"], d["rule_id"], d["family"], d["parameter"], d["mode"],
        d["asset_type"], d["primitive"], d["evidence"]))
