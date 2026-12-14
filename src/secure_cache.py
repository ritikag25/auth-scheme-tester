"""
Keep the warm OAuth token caches (oauth_cache/*.json) encrypted at rest.

The VALID case of an interactive OAuth scheme runs with EncryptOAuthSettings=false so the
tester can read the refresh token back, which leaves a plain-text token on disk. Between
runs every cache is stored as <file>.dpapi, encrypted with Windows DPAPI for the current
user, and the .json is reset to "{}". It's decrypted only for the VALID case that uses it.
(Security review 2026-12-14, finding 3.)

If the tester is killed mid-run, the next protect_all() (start and end of every job)
re-encrypts whatever was left in plain text.
"""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from pathlib import Path

_EMPTY = b"{}"


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _crypt(data: bytes, protect: bool) -> bytes:
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    src = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = _Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    # flags: CRYPTPROTECT_UI_FORBIDDEN (0x1) — never show a prompt
    if not fn(ctypes.byref(src), None, None, None, None, 0x1, ctypes.byref(out)):
        raise OSError(ctypes.get_last_error() or "DPAPI call failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def available() -> bool:
    return sys.platform == "win32"


def _sealed(path: Path) -> Path:
    return path.with_name(path.name + ".dpapi")


def protect(path: str | Path) -> None:
    """Encrypt a cache file's contents into <file>.dpapi and blank the plain file."""
    p = Path(path)
    if not available() or not p.exists():
        return
    data = p.read_bytes().strip()
    if data and data != _EMPTY:
        _sealed(p).write_bytes(_crypt(data, protect=True))
        p.write_bytes(_EMPTY)


def unprotect(path: str | Path) -> None:
    """Restore a cache file from <file>.dpapi just before the driver uses it."""
    p = Path(path)
    s = _sealed(p)
    if not available() or not s.exists():
        return
    current = p.read_bytes().strip() if p.exists() else b""
    if current and current != _EMPTY:
        return            # newer plain data (e.g. an interrupted run) wins; protect() reseals it
    p.write_bytes(_crypt(s.read_bytes(), protect=False))


def protect_all(folder: str | Path) -> None:
    for p in Path(folder).glob("*.json"):
        try:
            protect(p)
        except Exception:
            pass


def seal(data: bytes) -> bytes:
    """Encrypt bytes for the current Windows user (DPAPI)."""
    return _crypt(data, protect=True)


def unseal(data: bytes) -> bytes:
    return _crypt(data, protect=False)
