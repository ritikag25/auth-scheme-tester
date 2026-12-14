"""
Download CData driver builds (JDBC, ODBC, ADO.NET) directly, with no extra program.

Two sources:
  * public  — downloads.cdata.com/cdatabuilds/support/<SKU>_<build>.exe. No sign-in.
              Has many recent JDBC builds and some ODBC/ADO.NET ones, not every product.
  * nightly — CData's internal build share (Azure Files; address set in AUTHTESTER_NIGHTLY_BASE): the newest Full/Beta/QA build of every
              product. Needs a one-time Microsoft sign-in with your CData work account in the
              browser; the sign-in is remembered (encrypted with Windows DPAPI) in
              ~/.auth-scheme-tester/msal_cache.dpapi.

source="auto" (default) uses nightly when you're already signed in, otherwise public; if
public has nothing it tells you to use source="nightly".

Product codes come from data/product_codes.json (exported from CData's build catalogue).
SKU format: <code><edition><year><platform>, e.g. Sage Intacct JDBC 2026 = CTRN-V,
ADO.NET = CTRN-A, ODBC = CTDN-A. The public site uses the same SKU without the dash.

Every installer is still checked by installer_trust (CData signature) before it runs.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

import httpx

from . import settings  # noqa: F401  (loads .env before the settings below are read)
from . import secure_cache

_ROOT = Path(__file__).resolve().parent.parent
CODES_FILE = _ROOT / "data" / "product_codes.json"

PUBLIC_BASE = "https://downloads.cdata.com/cdatabuilds/support/"
# Address of CData's internal nightly build share (Azure Files ".../Publish/"). Internal, so it
# isn't in the code: set AUTHTESTER_NIGHTLY_BASE in the environment or in .env.
NIGHTLY_BASE = os.environ.get("AUTHTESTER_NIGHTLY_BASE", "").strip()
if NIGHTLY_BASE and not NIGHTLY_BASE.endswith("/"):
    NIGHTLY_BASE += "/"
NIGHTLY_SEGMENT = {"full": "full/", "beta": "beta/", "qa": "qa/full/", "qa-beta": "qa/beta/"}  # full falls back to free/

EDITION_CHARS = {"jdbc": ("R", "V"), "adonet": ("R", "A"), "odbc": ("D", "A")}
YEAR_CHARS = {2021: "G", 2022: "H", 2023: "J", 2024: "K", 2025: "M", 2026: "N"}

# Microsoft sign-in for the nightly share. Default client: the Azure CLI's public client
# (no secret needed). Override with AUTHTESTER_AZURE_CLIENT_ID if your tenant requires another.
AZURE_CLIENT_ID = os.environ.get("AUTHTESTER_AZURE_CLIENT_ID", "04b07795-8ddb-461a-bbee-02f9e1bf7b46")
AZURE_AUTHORITY = "https://login.microsoftonline.com/organizations"
STORAGE_SCOPE = ["https://storage.azure.com/.default"]
TOKEN_CACHE = Path.home() / ".auth-scheme-tester" / "msal_cache.dpapi"

_UA = {"User-Agent": "auth-scheme-tester"}


class BuildNotFound(Exception):
    pass


# ── product codes / SKUs ──────────────────────────────────────────────────── #

def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


@lru_cache(maxsize=1)
def _codes() -> dict[str, str]:
    return json.loads(CODES_FILE.read_text(encoding="utf-8"))["codes"]


def product_code(product: str) -> tuple[str, str]:
    """(code, catalogue name) for a product name like 'Sage Intacct', 'Jira', 'MS Teams'."""
    q = _norm(product.replace("CData", "").replace("JDBC Driver for", "").replace("ODBC Driver for", ""))
    if re.fullmatch(r"[a-z]{2}", q) and q.upper() in set(_codes().values()):
        return q.upper(), q.upper()
    exact: dict[str, str] = {}
    partial: dict[str, str] = {}
    for name, code in _codes().items():
        outer = re.sub(r"\s*\(.*?\)", "", name)
        inner = " ".join(re.findall(r"\((.*?)\)", name))
        keys = {_norm(name), _norm(outer), _norm(inner)} - {""}
        if q in keys:
            exact.setdefault(code, name)
        elif any(q in k for k in keys):
            partial.setdefault(code, name)
    for found in (exact, partial):
        if len(found) == 1:
            code, name = next(iter(found.items()))
            return code, name
        if len(found) > 1:
            raise BuildNotFound(f"'{product}' matches several products: "
                                + ", ".join(f"{n} ({c})" for c, n in sorted(found.items(), key=lambda x: x[1]))
                                + ". Use the exact name.")
    raise BuildNotFound(f"No CData product named '{product}' in data/product_codes.json.")


def sku(code: str, edition: str, year: int, dash: bool = True) -> str:
    if edition not in EDITION_CHARS:
        raise BuildNotFound(f"Edition '{edition}' has no build downloads here (use jdbc, odbc or adonet).")
    if year not in YEAR_CHARS:
        raise BuildNotFound(f"Unknown version year {year} (known: {', '.join(map(str, YEAR_CHARS))}).")
    ed, plat = EDITION_CHARS[edition]
    return f"{code}{ed}{YEAR_CHARS[year]}{'-' if dash else ''}{plat}"


def build_number(day: _dt.date | None = None) -> int:
    """CData build number = days since 2000-01-01 (UTC)."""
    day = day or _dt.datetime.now(_dt.timezone.utc).date()
    return (day - _dt.date(2000, 1, 1)).days


def build_date(number: int) -> str:
    return (_dt.date(2000, 1, 1) + _dt.timedelta(days=number)).isoformat()


# ── public source ─────────────────────────────────────────────────────────── #

def find_public(sku_nodash: str, max_days: int = 120, prefer_zip: bool = False) -> tuple[int, str] | None:
    """Newest (build_number, url) on downloads.cdata.com within max_days, else None."""
    exts = ("zip", "exe") if prefer_zip else ("exe", "zip")
    today = build_number()
    with httpx.Client(timeout=20, headers=_UA) as c:
        def probe(b: int) -> str | None:
            for ext in exts:
                url = f"{PUBLIC_BASE}{sku_nodash}_{b}.{ext}"
                try:
                    if c.head(url).status_code == 200:
                        return url
                except httpx.HTTPError:
                    pass
            return None
        with ThreadPoolExecutor(16) as ex:
            for start in range(today, today - max_days, -16):       # newest first, 16 days at a time
                days = list(range(start, max(start - 16, today - max_days), -1))
                for b, url in zip(days, ex.map(probe, days)):
                    if url:
                        return b, url
    return None


# ── nightly source (Microsoft sign-in) ────────────────────────────────────── #

def _msal_app():
    import msal
    cache = msal.SerializableTokenCache()
    if TOKEN_CACHE.exists():
        try:
            cache.deserialize(secure_cache.unseal(TOKEN_CACHE.read_bytes()).decode("utf-8"))
        except Exception:                                   # noqa: BLE001 — unreadable: sign in again
            pass
    app = msal.PublicClientApplication(AZURE_CLIENT_ID, authority=AZURE_AUTHORITY, token_cache=cache)
    return app, cache


def _save_cache(cache) -> None:
    if cache.has_state_changed:
        TOKEN_CACHE.parent.mkdir(parents=True, exist_ok=True)
        TOKEN_CACHE.write_bytes(secure_cache.seal(cache.serialize().encode("utf-8")))


def signed_in() -> bool:
    """True if a remembered Microsoft sign-in can get a storage token without a browser."""
    if not NIGHTLY_BASE or not TOKEN_CACHE.exists():
        return False
    try:
        return bool(_token(interactive=False))
    except Exception:                                       # noqa: BLE001
        return False


def _token(interactive: bool) -> str | None:
    app, cache = _msal_app()
    result = None
    accounts = app.get_accounts()
    if accounts:
        result = app.acquire_token_silent(STORAGE_SCOPE, account=accounts[0])
    if not result and interactive:
        result = app.acquire_token_interactive(STORAGE_SCOPE, prompt="select_account", timeout=300)
    _save_cache(cache)
    if not result:
        return None
    if "access_token" not in result:
        raise BuildNotFound("Microsoft sign-in failed: "
                            + (result.get("error_description") or result.get("error") or "unknown error")[:300])
    return result["access_token"]


def sign_out() -> None:
    TOKEN_CACHE.unlink(missing_ok=True)


def _share_headers(token: str) -> dict:
    return {**_UA, "Authorization": f"Bearer {token}", "x-ms-version": "2023-11-03",
            "x-ms-file-request-intent": "backup",
            "x-ms-date": _dt.datetime.now(_dt.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")}


def find_nightly(sku_dash: str, build_type: str = "full", interactive: bool = True) -> tuple[int, str, dict]:
    """(build_number, url, headers) of the newest nightly build on CData's build share."""
    if not NIGHTLY_BASE:
        raise BuildNotFound("Nightly builds aren't configured: set AUTHTESTER_NIGHTLY_BASE (in .env) to CData's "
                            "nightly build share address. Public builds work without it (source='public').")
    seg = NIGHTLY_SEGMENT.get(build_type.lower())
    if not seg:
        raise BuildNotFound(f"build_type must be one of {', '.join(NIGHTLY_SEGMENT)}.")
    token = _token(interactive)
    if not token:
        raise BuildNotFound("Not signed in to CData's build share. Call download_driver with "
                            "source='nightly' to sign in with your CData Microsoft account.")
    # Free products (e.g. TigerGraph) publish their production builds under free/ instead of full/.
    for seg in [seg] + (["free/"] if build_type.lower() == "full" else []):
        folder = f"{NIGHTLY_BASE}{seg}{sku_dash}"
        r = httpx.get(f"{folder}?restype=directory&comp=list", headers=_share_headers(token), timeout=60)
        if r.status_code != 404:
            break
    if r.status_code == 404:
        raise BuildNotFound(f"No {build_type} build published for {sku_dash}.")
    if r.status_code in (401, 403):
        raise BuildNotFound(f"CData's build share refused access ({r.status_code}). Your account may "
                            "not have read access to the nightly builds.")
    r.raise_for_status()
    names = re.findall(r"<Name>([^<]*)</Name>", r.text)
    bld = [int(m.group(1)) for n in names if (m := re.search(r"(\d{4,5})\D*\.bld$", n))]
    if "setup.exe" not in names:
        raise BuildNotFound(f"No setup.exe in the {build_type} folder for {sku_dash} (files: {', '.join(names[:8])}).")
    return (max(bld) if bld else 0), f"{folder}/setup.exe", _share_headers(token)


# ── entry point ───────────────────────────────────────────────────────────── #

def _save(url: str, headers: dict, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with httpx.stream("GET", url, headers=headers, timeout=900, follow_redirects=False) as r:
        r.raise_for_status()
        with open(tmp, "wb") as f:
            for chunk in r.iter_bytes(1 << 20):
                f.write(chunk)
    tmp.replace(dest)


def download_latest(product: str, edition: str, version: str = "", build_type: str = "Full",
                    save_dir: str = "", check_only: bool = False, source: str = "auto",
                    max_days: int = 120) -> dict:
    """Find (and unless check_only, download) the newest build of product+edition."""
    code, name = product_code(product)
    year = int(version) if version else _dt.date.today().year
    bt = (build_type or "Full").lower()
    source = (source or "auto").lower()
    if source not in ("auto", "public", "nightly"):
        raise BuildNotFound("source must be auto, public or nightly.")
    if bt != "full" and source == "public":
        raise BuildNotFound("Beta/QA builds are only on the nightly share (source='nightly').")
    sku_dash = sku(code, edition, year)
    use_nightly = source == "nightly" or bt != "full" or (source == "auto" and signed_in())

    info = {"product": name, "product_code": code, "edition": edition, "version": str(year), "sku": sku_dash}
    if use_nightly:
        number, url, headers = find_nightly(sku_dash, bt, interactive=True)
        info.update(source=f"nightly ({bt})", build_number=number, build_date=build_date(number) if number else "")
    else:
        hit = find_public(sku(code, edition, year, dash=False), max_days)
        if not hit:
            raise BuildNotFound(f"No public build of {name} {edition.upper()} {year} ({sku_dash}) in the last "
                                f"{max_days} days. Use source='nightly' (one-time Microsoft sign-in) for the "
                                f"latest build.")
        number, url = hit
        headers = _UA
        info.update(source="public", build_number=number, build_date=build_date(number))
    ext = Path(url).suffix or ".exe"
    filename = f"{sku_dash}-{str(year)[2:]}v{number}{ext}" if number else f"{sku_dash}{ext}"
    info["download_url"] = url
    if check_only:
        return info
    dest = Path(save_dir or (Path.home() / "Downloads")) / filename
    _save(url, headers, dest)
    info["saved_to"] = str(dest)
    info["size_mb"] = round(dest.stat().st_size / 1e6, 1)
    return info
