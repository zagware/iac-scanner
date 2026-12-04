"""Shared plumbing for the Zagware CBOM detectors: the detection vocabulary,
the attacker-safe tree walk, the per-file work budget and the deterministic
output order.

Every detector in this package reads attacker-authored trees, so the walk
never follows symlinks, reads only regular files up to ``MAX_FILE_BYTES``
(opened with O_NOFOLLOW|O_NONBLOCK so a FIFO swapped in cannot hang it) and
always skips ``.git``. Each file's analysis runs through ``run_file``, which
bounds its time (``budget``) and its retained detections, so one hostile
file cannot hang the scan or exhaust memory: it is skipped and reported as
not inspected instead.
"""
from __future__ import annotations

import contextlib
import os
import signal
import stat
import threading
import time
from collections.abc import Callable, Iterator

MAX_FILE_BYTES = 1024 * 1024

# The families the scanner's classification table (scanner._CBOM_ALGO_CLASS)
# keys on. A detection outside this set is a bug in a rules file.
FAMILIES = frozenset({
    "RSA", "DSA", "DH", "ECDSA", "ECDH", "EdDSA", "X25519", "X448", "ElGamal", "ML-KEM",
    "ML-DSA", "SLH-DSA", "LMS", "XMSS", "FN-DSA", "Hybrid-KEM", "AES", "ChaCha20-Poly1305",
    "ChaCha20", "XSalsa20-Poly1305", "Salsa20", "DES", "3DES", "RC2", "RC4", "Blowfish",
    "CAST5", "Twofish", "MD2", "MD4", "MD5", "SHA-1", "SHA-2", "SHA-3", "Keccak", "BLAKE2",
    "RIPEMD-160", "HMAC", "PBKDF2", "HKDF", "scrypt", "Argon2", "bcrypt", "TLS", "DTLS", "SSL",
    "CSPRNG", "JWT-none",
})
PRIMITIVES = frozenset({
    "pke", "signature", "kem", "key-agree", "hash", "mac", "block-cipher", "stream-cipher",
    "ae", "kdf", "drbg", "other",
})
ASSET_TYPES = frozenset({"algorithm", "protocol", "related-crypto-material"})

# Why a file was not inspected, as reported to the scanner (and from there to
# the PR comment). Non-regular entries (symlinks, devices) are only counted:
# symlinked files are common and theia covers the ones that matter.
TOO_LARGE = "too-large"
PARSE_ERROR = "parse-error"
TIME_BUDGET = "time-budget"
UNREADABLE = "unreadable"

# Above this many detections in one file, run_file merges them per asset (the
# scanner keeps one finding per asset and file anyway), so a file of 100k
# identical calls costs one detection, not 100k.
COLLAPSE_ABOVE = 256


class DeadlineExceeded(Exception):
    """The detector ran past the total budget given to ``budget``."""


class _FileBudgetExceeded(BaseException):
    # BaseException, so a detector's own `except Exception` cannot swallow it.
    pass


_FILE_SECONDS = 0.0
_DEADLINE: float | None = None


@contextlib.contextmanager
def budget(file_seconds: float, total_seconds: float):
    """Within the block, run_file gives each file at most *file_seconds* of
    wall-clock time (0 = unlimited) and raises DeadlineExceeded once
    *total_seconds* (0 = unlimited) have passed since entry.

    The per-file limit uses SIGALRM, so it applies only on the main thread
    of a POSIX process (the scanner's case). Elsewhere only the total limit,
    checked between files, applies."""
    global _FILE_SECONDS, _DEADLINE
    saved = _FILE_SECONDS, _DEADLINE
    _FILE_SECONDS = max(0.0, float(file_seconds))
    _DEADLINE = time.monotonic() + total_seconds if total_seconds > 0 else None
    try:
        yield
    finally:
        _FILE_SECONDS, _DEADLINE = saved


def not_inspected(counts: dict, rel: str, reason: str) -> None:
    """Record that *rel* was not (fully) analysed, and why."""
    counts.setdefault("not_inspected", []).append((rel, reason))


def _on_alarm(signum, frame):
    raise _FileBudgetExceeded()


def run_file(counts: dict, rel: str, analyse: Callable[[], list[dict]]) -> list[dict]:
    """``analyse()`` for one file, under the active ``budget``.

    A file that runs out of time contributes nothing and is recorded as not
    inspected (TIME_BUDGET); past the total deadline, DeadlineExceeded is
    raised instead, so the caller fails rather than reporting a partial
    inventory as complete."""
    limit = _FILE_SECONDS
    if _DEADLINE is not None:
        remaining = _DEADLINE - time.monotonic()
        if remaining <= 0:
            raise DeadlineExceeded()
        limit = min(limit, remaining) if limit else remaining
    timed = (limit > 0 and hasattr(signal, "setitimer")
             and threading.current_thread() is threading.main_thread())
    previous = None
    if timed:
        previous = signal.signal(signal.SIGALRM, _on_alarm)
        signal.setitimer(signal.ITIMER_REAL, limit)
    try:
        found = analyse()
    except _FileBudgetExceeded:
        if _DEADLINE is not None and time.monotonic() >= _DEADLINE:
            raise DeadlineExceeded() from None
        counts["files_over_budget"] = counts.get("files_over_budget", 0) + 1
        not_inspected(counts, rel, TIME_BUDGET)
        return []
    finally:
        if timed:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
    return _collapse(found) if len(found) > COLLAPSE_ABOVE else found


_MERGE_IGNORES = frozenset(("line", "evidence", "rule_id", "context"))


def _collapse(found: list[dict]) -> list[dict]:
    """One detection per asset, as the scanner's merge would keep it: the
    lowest line (with that occurrence's evidence and rule), and the
    non-security context only if every occurrence has it."""
    merged: dict[tuple, dict] = {}
    for d in sorted(found, key=lambda d: d["line"]):
        key = tuple(sorted((k, str(v)) for k, v in d.items() if k not in _MERGE_IGNORES))
        prev = merged.get(key)
        if prev is None:
            merged[key] = dict(d)
        elif prev.get("context") != d.get("context"):
            prev.pop("context", None)
    return list(merged.values())


def display_path(rel: str) -> str:
    """*rel* as valid Unicode. os.walk returns names that are not UTF-8 with
    surrogate escapes, which cannot be encoded, hashed or sent as JSON; they
    become U+FFFD, as in the Go detector."""
    try:
        rel.encode("utf-8")
        return rel
    except UnicodeEncodeError:
        return rel.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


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
         counts: dict, paths: dict[str, str] | None = None) -> Iterator[tuple[str, bytes]]:
    """Yield (repo-relative POSIX path, bytes) for every accepted regular file.

    ``accept(name)`` filters on the file name. ``is_excluded`` gets the
    repo-relative paths of directories (no trailing slash; True prunes the
    subtree) and of files. Paths are made valid Unicode (display_path).
    ``counts`` gains files_seen and files_skipped (not regular, too large or
    unreadable); files over the size cap or unreadable are also recorded as
    not inspected. If *paths* is given, it maps each yielded path to the file
    on disk, so a detector can drop the bytes and re-read them later."""
    counts.setdefault("files_seen", 0)
    counts.setdefault("files_skipped", 0)
    root = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else display_path(rel_dir.replace(os.sep, "/")) + "/"
        dirnames[:] = [d for d in sorted(dirnames)
                       if d != ".git" and not is_excluded(rel_dir + display_path(d))]
        for name in sorted(filenames):
            if not accept(name):
                continue
            rel = rel_dir + display_path(name)
            if is_excluded(rel):
                continue
            counts["files_seen"] += 1
            path = os.path.join(dirpath, name)
            reason = None
            try:
                st = os.lstat(path)
                if not stat.S_ISREG(st.st_mode):
                    data = None
                elif st.st_size > MAX_FILE_BYTES:
                    data, reason = None, TOO_LARGE
                else:
                    data = read_regular(path)
                    if data is None:
                        reason = TOO_LARGE  # grew past the cap after lstat
            except OSError:
                data, reason = None, UNREADABLE
            if data is None:
                counts["files_skipped"] += 1
                if reason:
                    not_inspected(counts, rel, reason)
                continue
            if paths is not None:
                paths[rel] = path
            yield rel, data


def finalize(found: list[dict]) -> list[dict]:
    """Deduplicate and sort detections into the order every detector emits."""
    unique = {tuple(sorted(d.items())): d for d in found}
    return sorted(unique.values(), key=lambda d: (
        d["file_path"], d["line"], d["rule_id"], d["family"], d["parameter"], d["mode"],
        d["asset_type"], d["primitive"], d["evidence"]))
