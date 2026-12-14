"""
Find installed CData drivers of every edition and turn "product + edition" into the
target the worker loads (src/backends.py).

  jdbc    C:/Program Files/CData/CData JDBC Driver for X YYYY/lib/cdata.jdbc.x.jar
  odbc    registered ODBC driver "CData ODBC Driver for X"
  adonet  C:/Program Files/CData/CData ADO.NET Provider for X YYYY/lib/System.Data.CData.X.dll
  python  module cdata.x (pip-installed into this tester's Python environment)
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from .backends import EDITIONS

# Editions this tester offers. The Python backend exists but is switched off for now
# (user decision 2026-12-14); add "python" here to turn it back on.
ENABLED = ("jdbc", "odbc", "adonet")

CDATA = Path("C:/Program Files/CData")
_FOLDER = {
    "jdbc": re.compile(r"^CData JDBC Driver for (.+?) (\d{4})(_.*)?$"),
    "adonet": re.compile(r"^CData ADO\.NET Provider for (.+?) (\d{4})(_.*)?$"),
}
_ODBC_PREFIX = "CData ODBC Driver for "


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def normalize_edition(edition: str) -> str:
    e = norm(edition)
    aliases = {"jdbc": "jdbc", "odbc": "odbc", "adonet": "adonet", "ado": "adonet",
               "net": "adonet", "dotnet": "adonet", "python": "python", "py": "python"}
    if e not in aliases:
        raise ValueError(f"Unknown edition '{edition}'. Use one of {ENABLED}.")
    if aliases[e] not in ENABLED:
        raise ValueError(f"The {aliases[e]} edition is turned off for now. Use one of {ENABLED}.")
    return aliases[e]


def _newest(edition: str, pattern: str) -> dict[str, str]:
    """product → newest file (plain year folders beat build-suffixed ones)."""
    best: dict[str, tuple] = {}
    for f in CDATA.glob(pattern):
        m = _FOLDER[edition].match(f.parent.parent.name)
        if not m:
            continue
        name, year, suffix = m.group(1), int(m.group(2)), m.group(3)
        rank = (year, suffix is None, f.stat().st_mtime)
        if name not in best or rank > best[name][0]:
            best[name] = (rank, str(f))
    return {n: p for n, (_, p) in best.items()}


def installed(edition: str) -> dict[str, str]:
    """product name → target, for one edition."""
    edition = normalize_edition(edition)
    if edition == "jdbc":
        return _newest("jdbc", "CData JDBC Driver for */lib/cdata.jdbc.*.jar")
    if edition == "adonet":
        out = {}
        for d in CDATA.glob("CData ADO.NET Provider for *"):
            m = _FOLDER["adonet"].match(d.name)
            if not m:
                continue
            dlls = [p for p in (d / "lib").glob("System.Data.CData.*.dll")
                    if not re.search(r"\.(Designer|Entities)", p.name)]
            if dlls:
                out.setdefault(m.group(1), [])
                out[m.group(1)].append(((int(m.group(2)), m.group(3) is None, d.stat().st_mtime), str(dlls[0])))
        return {n: max(v)[1] for n, v in out.items()}
    if edition == "odbc":
        return {n[len(_ODBC_PREFIX):]: n for n in _odbc_driver_names()}
    if edition == "python":
        return {m: f"cdata.{m}" for m in _python_modules()}
    return {}


def _odbc_driver_names() -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg
    names = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\ODBC\ODBCINST.INI\ODBC Drivers") as k:
            i = 0
            while True:
                try:
                    name, _, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                if name.startswith(_ODBC_PREFIX):
                    names.append(name)
                i += 1
    except OSError:
        pass
    return sorted(names)


def _python_modules() -> list[str]:
    import importlib.util
    import pkgutil
    spec = importlib.util.find_spec("cdata")
    if spec is None or not spec.submodule_search_locations:
        return []
    # The packages also ship SQLAlchemy dialects (cdata.sqlalchemy_x): not connectors.
    return sorted(m.name for m in pkgutil.iter_modules(spec.submodule_search_locations)
                  if not m.name.startswith("sqlalchemy"))


def resolve(product: str, edition: str) -> str | None:
    """Installed target for a product name in an edition, or None."""
    found = installed(edition)
    key = norm(product)
    exact = [t for n, t in found.items() if norm(n) == key]
    if exact:
        return exact[0]
    partial = sorted((t for n, t in found.items() if key and key in norm(n)), key=len)
    return partial[0] if partial else None


def detect(path_or_name: str) -> tuple[str, str]:
    """(edition, target) from a JAR/DLL path, an ODBC driver name or a Python module."""
    s = path_or_name.strip()
    low = s.lower()
    if low.endswith(".jar"):
        return "jdbc", s
    if low.endswith(".dll"):
        return "adonet", s
    if low.startswith(_ODBC_PREFIX.lower()):
        return "odbc", s
    if low.startswith("cdata.") and "/" not in s and "\\" not in s:
        return normalize_edition("python"), s          # raises while Python is turned off
    raise ValueError(f"Can't tell the edition of '{s}'. Pass edition= (one of {ENABLED}).")


def slug(edition: str, target: str) -> str:
    """Short driver name used for config/drivers/<slug>.json and cache file names."""
    if edition == "odbc":
        return norm(target[len(_ODBC_PREFIX):] if target.startswith(_ODBC_PREFIX) else target)
    if edition == "adonet":
        m = re.match(r"System\.Data\.CData\.(.+)\.dll$", Path(target).name, re.I)
        return norm(m.group(1) if m else Path(target).stem)
    if edition == "python":
        return norm(target.split(".")[-1])
    return norm(Path(target).stem.replace("cdata.jdbc.", ""))


def product_name(edition: str, target: str) -> str:
    """Best-effort product name from a target (for cross-edition lookups)."""
    if edition == "odbc":
        return target[len(_ODBC_PREFIX):] if target.startswith(_ODBC_PREFIX) else target
    if edition == "adonet":
        m = _FOLDER["adonet"].match(Path(target).parent.parent.name) if Path(target).parent.name == "lib" else None
        return m.group(1) if m else slug(edition, target)
    if edition == "python":
        return target.split(".")[-1]
    m = _FOLDER["jdbc"].match(Path(target).parent.parent.name)
    return m.group(1) if m else slug(edition, target)


def file_version(edition: str, target: str) -> str:
    """Driver version without connecting: ODBC/ADO.NET DLL file version, Python package version."""
    if edition == "python":
        import importlib.metadata as md
        want = norm(target.split(".")[-1])
        for dist in md.distributions():
            name = norm(dist.metadata.get("Name") or "")
            if name.startswith("cdata") and want in name and "sqlalchemy" not in name:
                return dist.version
        return ""
    if sys.platform != "win32" or edition not in ("odbc", "adonet"):
        return ""
    path = target
    if edition == "odbc":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\ODBC\ODBCINST.INI\{target}") as k:
                path = winreg.QueryValueEx(k, "Driver")[0]
        except OSError:
            return ""
    import ctypes
    from ctypes import wintypes
    ver = ctypes.WinDLL("version")
    size = ver.GetFileVersionInfoSizeW(path, None)
    if not size:
        return ""
    buf = ctypes.create_string_buffer(size)
    if not ver.GetFileVersionInfoW(path, 0, size, buf):
        return ""
    ptr, length = ctypes.c_void_p(), wintypes.UINT()
    if not ver.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(length)):
        return ""
    ms, ls = ctypes.cast(ptr, ctypes.POINTER(wintypes.DWORD * 4)).contents[2:4]
    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
