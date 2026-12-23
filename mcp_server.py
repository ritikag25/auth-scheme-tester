"""
CData Auth Scheme Tester — MCP Server (JDBC, ODBC and ADO.NET editions)

Workflow:
  0. install_driver(installer_path)   → silently installs the driver (any edition)
  1. load_driver(jar_path | product+edition) → version, schemes, known props
  2. fetch_from_1password(item_names) → [optional] section + label layout (NO values)
  3. run_tests(driver_id, ...)        → runs every case (one JVM per case), exports Excel

Each test case runs in its own Python+JVM process (src/case_worker.py), so no
driver static state — OAuth tokens, sessions, metadata caches — leaks between cases.

1Password: everything goes through ONE long-lived process (this server), and
`op` approvals are per calling process, so expect one approval prompt per
server session (until 10 min idle / app lock).
"""
from __future__ import annotations
import asyncio
import datetime
import json
import logging
import subprocess
import sys
import time
import uuid
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from src import bug_detector, builds_client, editions, installer_trust, op_mapping, wire_check as _wire
from src.jar_inspector import JarInspector, read_jar_metadata
from src.jdbc_tester import JdbcTester, is_headless_oauth, is_oauth_case
from src.test_generator import is_structural, is_address as _never_mutated_address
from src.models import DriverInfo, JobStatus, MutationType, TestJob, TestStatus
from src.reporter import Reporter
from src.test_generator import TestGenerator

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("mcp_auth_tester")

_inspector = JarInspector(config_dir=ROOT / "config")
_generator = TestGenerator()
_reporter  = Reporter(results_dir=ROOT / "results")

_drivers: dict[str, DriverInfo] = {}
_jobs:    dict[str, TestJob]    = {}
_findings: dict[str, list] = {}

_NO_CREDENTIAL_SCHEMES = frozenset({"none", "anonymous", "azuremsi"})

# ── MCP setup ─────────────────────────────────────────────────────────────── #
try:
    try:
        from mcp.server.mcpserver import MCPServer as _MCP  # mcp v2
    except ImportError:
        from mcp.server.fastmcp import FastMCP as _MCP      # mcp v1 fallback
except ImportError:
    sys.exit("mcp package not installed. Run: pip install 'mcp[cli]'")

mcp = _MCP(
    name="cdata-auth-scheme-tester",
    instructions=(
        "Tests every auth scheme of a CData driver — JDBC, ODBC or ADO.NET edition (Python is "
        "turned off for now) — and "
        "reports driver bugs. Workflow:\n"
        "1. DRIVER: ask which edition the user wants if they didn't say (default JDBC). Call "
        "find_driver(product). If that edition isn't installed (or they want a specific build), "
        "call download_driver(product, edition) (downloads + installs; confirm with the user first). "
        "Then load_driver(product=..., edition=...) or load_driver(jar_path).\n"
        "2. CREDENTIALS: ask ONE question — 1Password, or a connection string? For 1Password call "
        "find_1password_items([product]) and fetch_from_1password(titles) to see sections (labels only).\n"
        "3. SCHEMES: if the driver has more than one scheme, ask: all schemes, only the ones with "
        "credentials (schemes='with_credentials'), or a specific list.\n"
        "4. run_tests(...). Then report bug_candidates. For each real bug, offer to file a Jira ticket: "
        "call draft_jira_ticket(job_id, finding_id), show the draft, and create it with the Atlassian "
        "createJiraIssue tool ONLY after the user confirms that ticket.\n"
        "Set ConnectionType and similar routing props from config/drivers/<name>.json scheme_defaults "
        "or the driver's error messages — don't ask the user for them."
    ),
)

# ── helpers ───────────────────────────────────────────────────────────────── #


def _auto_detect(jar_path: str) -> tuple[str, str]:
    """driver_class from META-INF/services/java.sql.Driver; url prefix = package segment
    (cdata.jdbc.workday.WorkdayDriver → workday). Filename heuristic as a fallback."""
    driver_class, _ = read_jar_metadata(jar_path)
    if driver_class:
        parts = driver_class.split(".")
        return driver_class, (parts[2] if len(parts) >= 4 else parts[-2]).lower()
    parts = Path(jar_path).stem.lower().split(".")
    product = parts[2] if len(parts) >= 3 else ""
    if not product:
        raise ValueError("JAR has no META-INF/services/java.sql.Driver and an unrecognised name")
    return f"cdata.jdbc.{product}.{product.capitalize()}Driver", product


def _run_async(coro):
    try:
        return asyncio.run(coro)
    except RuntimeError:
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _loads(name: str, text: str | dict | None) -> dict:
    if isinstance(text, dict):
        return text
    if not text or not str(text).strip():
        return {}
    try:
        val = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"{name} is not valid JSON: {e}")
    if not isinstance(val, dict):
        raise ValueError(f"{name} must be a JSON object")
    return val


# Schemes that cannot work with plain username/password: they need one of these props.
_SCHEME_NEEDS = {
    "kerberos": ("kerberos",), "gssapi": ("kerberos",), "ntlm": ("domain",), "negotiate": ("domain",),
    "oauthjwt": ("jwtcert",), "azureserviceprincipalcert": ("cert",), "privatekey": ("privatekey",),
    "x509": ("cert",), "sslcertificate": ("cert",), "okta": ("sso",), "onelogin": ("sso",),
    "pingfederate": ("sso",), "adfs": ("sso",),
}


def _missing_scheme_specific(scheme: str, creds: dict) -> str:
    needles = _SCHEME_NEEDS.get(op_mapping.norm(scheme))
    if not needles or any(n in op_mapping.norm(k) for k in creds for n in needles):
        return ""
    return (f"needs {scheme}-specific settings (a property containing "
            f"{' or '.join(repr(n) for n in needles)}) — none found in 1Password")


def _parse_connection_strings(text: str, schemes: list[str]) -> dict[str, dict[str, str]]:
    """'AuthScheme=Basic;User=..' or '{"Basic": "User=..;..."}' → {scheme: props}."""
    text = (text or "").strip()
    if not text:
        return {}
    lower = {s.lower(): s for s in schemes}
    if text.startswith("{"):
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"connection_string is not valid JSON: {e}")
        return {lower.get(k.lower(), k): _strip_scheme(op_mapping.parse_connection_string(v))
                for k, v in raw.items()}
    props = op_mapping.parse_connection_string(text)
    named = next((v for k, v in props.items() if k.lower() == "authscheme"), None)
    props = _strip_scheme(props)
    if named:
        return {lower.get(named.lower(), named): props}
    return {s: dict(props) for s in schemes}


def _split_conn_props(d, scheme: str, props: dict[str, str]) -> tuple[dict[str, str], dict[str, str]]:
    """Connection-string props → (credentials to mutate, settings sent unchanged).

    Works for any scheme, including ones with no built-in property list: the driver's
    sys_connection_props says which props are credentials (Authentication/OAuth/SSO…
    category or SENSITIVE/PASSWORD) and which AuthSchemes they apply to. Without that
    metadata every non-structural prop is treated as a credential (previous behaviour)."""
    from src.jar_inspector import is_credential_for
    from src.jdbc_tester import is_secret_prop
    creds, settings = {}, {}
    for k, v in props.items():
        verdict = is_credential_for(d, k, scheme) if d.prop_meta else True
        if verdict is None:             # driver doesn't list it: go by the name
            verdict = is_secret_prop(k)
        (creds if verdict else settings)[k] = v
    return creds, settings


def _strip_scheme(props: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in props.items() if k.lower() != "authscheme"}


def _split_base_props(bp: dict, schemes: list[str]) -> dict[str, dict[str, str]]:
    """Accept either a flat {prop: value} (applies to every scheme) or
    {"*": {...}, "<Scheme>": {...}} with per-scheme overrides."""
    lower = {s.lower(): s for s in schemes}
    out: dict[str, dict[str, str]] = {"*": {}}
    for k, v in bp.items():
        if isinstance(v, dict):
            key = "*" if k == "*" else lower.get(k.lower(), k)
            out.setdefault(key, {}).update({pk: str(pv) for pk, pv in v.items()})
        else:
            out["*"][k] = str(v)
    return out


def _merge_base(defaults: dict[str, dict[str, str]], user: dict[str, dict[str, str]]) -> dict:
    out: dict[str, dict[str, str]] = {}
    for src in (defaults, user):
        for k, v in src.items():
            out.setdefault(k, {}).update(v)
    return out


# ── Helpers for driver installation ─────────────────────────────────────── #

_CDATA_DIR = Path("C:/Program Files/CData")


def _installed_jars() -> set[str]:
    if not _CDATA_DIR.exists():
        return set()
    return {str(j) for j in _CDATA_DIR.glob("*/lib/cdata.jdbc.*.jar")}


def _pick_jar(jars: list[str], product_hint: str) -> str | None:
    if not jars:
        return None
    if product_hint:
        hint = product_hint.lower().replace(" ", "").replace("-", "")
        matching = [j for j in jars if hint in Path(j).stem.lower()
                    or hint in Path(j).parent.parent.name.lower().replace(" ", "")]
        if matching:
            jars = matching
    return max(jars, key=lambda j: Path(j).stat().st_mtime)


def _product_from_filename(filename: str) -> str:
    """'setup.jdbc.quickbase2026.exe' → 'quickbase'"""
    stem = Path(filename).stem.lower()
    skip = {"setup", "cdata", "jdbc", "odbc", "ado", "adonet", "net", "python", "driver",
            "provider", "connector", "install", "installer", "64", "x86", "x64"}
    for token in stem.replace("-", ".").replace("_", ".").split("."):
        cleaned = token.rstrip("0123456789")
        if cleaned and cleaned not in skip:
            return cleaned
    return ""


def _run_elevated(cmd: list[str]):
    """Run an installer elevated via Start-Process -Verb RunAs. Windows shows a UAC prompt
    that the user approves; returns a CompletedProcess-like object or an error string."""
    def ps_quote(x: str) -> str:
        return "'" + x.replace("'", "''") + "'"
    args = ",".join(ps_quote(a) for a in cmd[1:]) or "''"
    script = (f"$p = Start-Process -FilePath {ps_quote(cmd[0])} -ArgumentList {args} "
              "-Verb RunAs -Wait -PassThru; exit $p.ExitCode")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                           capture_output=True, timeout=900)
    except subprocess.TimeoutExpired:
        return "Elevated installer did not finish within 15 minutes (UAC prompt not approved?)."
    if r.returncode and b"canceled by the user" in (r.stderr or b"").lower():
        return "The Windows administrator (UAC) prompt was declined, so the driver was not installed."
    return r


def _install_wheel(path: str) -> str:
    """Python edition: pip-install the connector wheel into this tester's environment."""
    try:
        editions.normalize_edition("python")
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(path).exists():
        return json.dumps({"error": f"Wheel not found: {path}"})
    proc = subprocess.run([sys.executable, "-m", "pip", "install", "--force-reinstall", path],
                          capture_output=True, timeout=600)
    if proc.returncode:
        return json.dumps({"error": "pip install failed",
                           "stderr": proc.stderr.decode(errors="replace")[-400:]})
    mods = editions.installed("python")
    stem = op_mapping.norm(Path(path).name.split("-")[0].replace("cdata", ""))
    module = next((m for k, m in mods.items() if op_mapping.norm(k) == stem), None) or \
        next(iter(mods.values()), None)
    return json.dumps({"installed": True, "edition": "python", "target": module,
                       "next_step": f"Call load_driver(jar_path={module!r})."}, indent=2)


# ── Tool 0a: download_driver ─────────────────────────────────────────────── #

@mcp.tool()
def download_driver(product: str, edition: str = "jdbc", version: str = "", build_type: str = "Full",
                    install: bool = True, source: str = "auto", check_only: bool = False) -> str:
    """
    Download the newest CData build of a product (jdbc, odbc or adonet) and install it
    (install=True). Built in: no other program is needed.

    Only call this when the user asked for that driver/edition (or agreed to download it).
    version    — 4-digit year, e.g. "2026" (default: current year).
    build_type — Full (default), Beta or QA (Beta/QA need source="nightly").
    source     — "public": downloads.cdata.com, no sign-in, recent builds of many products.
                 "nightly": CData's build share, the newest build of every product; needs a
                 one-time Microsoft sign-in in the browser with the user's CData account
                 (remembered afterwards). Tell the user a browser sign-in may open.
                 "auto" (default): nightly if already signed in, otherwise public.
    check_only — just report the build that would be downloaded.
    Installing may show a Windows administrator (UAC) prompt for the user to approve.
    """
    try:
        ed = editions.normalize_edition(edition)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    try:
        got = builds_client.download_latest(product, ed, version=version, build_type=build_type,
                                            source=source, check_only=check_only)
    except builds_client.BuildNotFound as e:
        return json.dumps({"error": str(e)})
    except Exception as e:
        return json.dumps({"error": f"Download failed: {e}"})
    if check_only:
        return json.dumps({"build": got, "edition": ed}, indent=2)
    path = got.get("saved_to") or ""
    out = {"downloaded": got, "edition": ed}
    if not install or not path:
        out["next_step"] = f"install_driver({path!r})" if path else "No file was saved."
        return json.dumps(out, indent=2)
    if ed == "python" and path.lower().endswith(".zip"):
        whl = _wheel_from_zip(path)
        if not whl:
            out["error"] = "The Python package has no wheel for this Python version/platform."
            return json.dumps(out, indent=2)
        path = whl
    out["install"] = json.loads(install_driver(path, product))
    return json.dumps(out, indent=2)


def _wheel_from_zip(zip_path: str) -> str | None:
    """Extract a CData Python connector zip into a fresh folder; pick the wheel for this Python."""
    import zipfile
    dest = Path(tempfile.mkdtemp(prefix="cdata_py_"))
    with zipfile.ZipFile(zip_path) as z:
        z.extractall(dest)
    best = pick_wheel([w.name for w in dest.rglob("*.whl")])
    return str(next(dest.rglob(best))) if best else None


def pick_wheel(names: list[str], py: tuple[int, int] | None = None, plat: str | None = None) -> str | None:
    """Wheel that installs on this interpreter: exact cpXY, stable-ABI cpXY-abi3 with
    XY <= ours, or pure py3-none-any. Exact beats abi3 beats pure."""
    import re as _re
    py = py or (sys.version_info.major, sys.version_info.minor)
    plat = plat if plat is not None else ("win_amd64" if sys.platform == "win32" else "")
    scored = []
    for n in names:
        parts = n[:-4].split("-")
        if len(parts) < 5:
            continue
        pytag, abi, ptag = parts[-3], parts[-2], parts[-1]
        if ptag == "any" and pytag.startswith("py3"):
            scored.append((1, n))
            continue
        if plat and plat not in ptag:
            continue
        m = _re.match(r"cp(\d)(\d+)$", pytag)
        if not m:
            continue
        ver = (int(m.group(1)), int(m.group(2)))
        if ver == py:
            scored.append((3, n))
        elif abi == "abi3" and ver <= py:
            scored.append((2, n))
    return max(scored)[1] if scored else None


# ── Tool 0: install_driver ────────────────────────────────────────────────── #

@mcp.tool()
def install_driver(installer_path: str, product_name: str = "") -> str:
    """
    Install a CData driver silently (JDBC, ODBC or ADO.NET .exe/.msi) and return what
    load_driver() needs.

    installer_path — Local .exe/.msi/.whl path, or an https:// URL on a CData build host
                     (downloaded first). The installer must be signed by CData Software;
                     anything else is refused before it runs.
                     Prefer download_driver(product, edition), which finds and fetches it.
    product_name   — Optional hint to locate the installed driver (auto-detected from filename).
    """
    if installer_path.lower().endswith(".whl") and not installer_path.startswith("http"):
        return _install_wheel(installer_path)
    if sys.platform != "win32":
        return json.dumps({"error": "CData driver installers are Windows .exe/.msi files."})

    local_path = installer_path
    if installer_path.lower().startswith(("http://", "https://")):
        try:
            local_path = installer_trust.download(installer_path)
        except installer_trust.UntrustedInstaller as e:
            return json.dumps({"error": str(e)})
        except Exception as e:
            return json.dumps({"error": f"Download failed: {e}"})

    p = Path(local_path)
    if not p.exists():
        return json.dumps({"error": f"Installer not found: {local_path}"})
    if p.suffix.lower() not in (".exe", ".msi"):
        return json.dumps({"error": f"Expected .exe or .msi, got: {p.suffix}"})

    product_name = product_name or _product_from_filename(p.name)
    # Security: only run installers signed by CData, and run the exact copy that was checked.
    try:
        checked, signature = installer_trust.verified_copy(str(p))
    except installer_trust.UntrustedInstaller as e:
        return json.dumps({"error": str(e)})
    p = Path(checked)
    before = _installed_jars()
    before_other = {ed: set(editions.installed(ed).values()) for ed in ("odbc", "adonet")}

    if p.suffix.lower() == ".msi":
        cmd = ["msiexec", "/i", str(p), "/quiet", "/norestart"]
    else:
        cmd = [str(p), "/VERYSILENT", "/NORESTART", "/CLOSEAPPLICATIONS", "/SUPPRESSMSGBOXES"]

    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=300)
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "Installer timed out after 5 minutes."})
    except OSError as e:
        if getattr(e, "winerror", None) != 740 and not isinstance(e, PermissionError):
            return json.dumps({"error": f"Failed to launch installer: {e}"})
        # Needs elevation: relaunch through Windows' own UAC prompt (the user approves it).
        proc = _run_elevated(cmd)
        if isinstance(proc, str):
            return json.dumps({"error": proc})

    if proc.returncode not in (0, 3010):
        return json.dumps({
            "error": f"Installer exited with code {proc.returncode}.",
            "stderr": (proc.stderr or b"").decode(errors="replace")[:300] or "(no stderr output)",
            "hint": "Run the installer manually to see the error, or re-run as Administrator.",
        })

    time.sleep(3)
    for ed in ("odbc", "adonet"):
        new = sorted(set(editions.installed(ed).values()) - before_other[ed])
        if new:
            target = next((t for t in new if op_mapping.norm(product_name) in op_mapping.norm(t)), new[0])
            return json.dumps({"installed": True, "exit_code": proc.returncode, "edition": ed,
                               "signature": signature, "target": target, "next_step": f"Call load_driver(jar_path={target!r})."},
                              indent=2)
    new_jars = sorted(_installed_jars() - before)
    jar_path = _pick_jar(new_jars, product_name) or _pick_jar(sorted(_installed_jars()), product_name)
    if not jar_path:
        return json.dumps({
            "warning": "Installer completed but the JAR was not found automatically.",
            "hint": "Look in C:\\Program Files\\CData\\ and call load_driver(jar_path=...).",
        })
    return json.dumps({
        "installed": True,
        "exit_code": proc.returncode,
        "signature": signature,
        "jar_path": jar_path,
        "newly_installed_jars": new_jars,
        "next_step": f"Call load_driver(jar_path='{jar_path}').",
    }, indent=2)


# ── Tool 1: load_driver ───────────────────────────────────────────────────── #

@mcp.tool()
def load_driver(jar_path: str = "", driver_class: str = "", url_prefix: str = "",
                edition: str = "", product: str = "", connection_string: str = "") -> str:
    """
    Load a CData driver of any edition and discover its auth schemes.

    jar_path — what to load: a JDBC .jar, an ADO.NET System.Data.CData.<X>.dll, an ODBC
               driver name ("CData ODBC Driver for Salesforce").
               Or leave it empty and pass product + edition.
    edition  — jdbc | odbc | adonet (default: detected from jar_path, else jdbc).
    product  — product name, e.g. "Salesforce": loads the installed driver of that edition.
    connection_string — only needed when a database driver can't report its properties
               without logging in and no JDBC driver of the same product is installed.
    driver_class / url_prefix — JDBC only; read from the JAR when omitted.

    Returns driver_id (needed by run_tests), edition, driver version, schemes, the credential
    properties known per scheme, and any per-scheme defaults from config/drivers/<name>.json.
    """
    try:
        if product and not jar_path:
            ed = editions.normalize_edition(edition or "jdbc")
            jar_path = editions.resolve(product, ed) or ""
            if not jar_path:
                return json.dumps({"error": f"No {ed.upper()} driver for '{product}' is installed.",
                                   "next_step": f"Download and install it with download_driver({product!r}, {ed!r}) "
                                                "(ask the user first)."})
        ed, target = editions.detect(jar_path) if not edition else (editions.normalize_edition(edition), jar_path)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if ed != "jdbc":
        return _load_other_edition(ed, target, connection_string)

    if not Path(jar_path).exists():
        return json.dumps({"error": f"JAR not found: {jar_path}"})

    if not driver_class or not url_prefix:
        try:
            detected_class, detected_prefix = _auto_detect(jar_path)
        except Exception as e:
            return json.dumps({"error": f"Could not detect driver class from '{jar_path}': {e}. "
                                        "Pass driver_class and url_prefix explicitly."})
        driver_class = driver_class or detected_class
        url_prefix = url_prefix or detected_prefix

    try:
        info = _inspector.inspect(jar_path=jar_path, driver_class=driver_class,
                                  jdbc_url_prefix=url_prefix)
    except Exception as e:
        logger.exception("load_driver failed")
        return json.dumps({"error": str(e)})
    _drivers[info.driver_id] = info

    return _driver_summary(info)


def _load_other_edition(edition: str, target: str, connection_string: str) -> str:
    if edition in ("adonet",) and not Path(target).exists():
        return json.dumps({"error": f"DLL not found: {target}"})
    try:
        props = op_mapping.parse_connection_string(connection_string) if connection_string else None
        info = _inspector.inspect_edition(edition, target, connect_props=props)
    except Exception as e:
        logger.exception("load_driver failed")
        return json.dumps({"error": str(e)})
    _drivers[info.driver_id] = info
    return _driver_summary(info)


def _driver_summary(info: DriverInfo) -> str:
    scheme_props = {s: _inspector.get_scheme_props(info, s) for s in info.supported_schemes}
    return json.dumps({
        "driver_id": info.driver_id,
        "edition": info.edition,
        "driver": info.target or info.jar_path,
        "driver_class": info.driver_class if info.edition == "jdbc" else None,
        "driver_version": info.driver_version,
        "metadata_source": info.metadata_source or None,
        "url_prefix": info.jdbc_url_prefix if info.edition == "jdbc" else None,
        "supported_schemes": info.supported_schemes,
        "credential_properties_per_scheme": {
            s: (p if p is not None else "unknown — map from a 1Password section or pass credentials")
            for s, p in scheme_props.items()
        },
        "scheme_defaults": _inspector.get_scheme_defaults(info),
        "next_step": (
            "Ask the user ONE question: provide credentials directly, or fetch from 1Password "
            "(item name)? Also confirm the connection URL/host/tenant if it isn't in the item."
        ),
    }, indent=2)


# ── Tool 2: fetch_from_1password ─────────────────────────────────────────── #

@mcp.tool()
def fetch_from_1password(item_names: list[str]) -> str:
    """
    Fetch 1Password items (one `op` call, one approval prompt, cached for this
    server session) and return their SECTION and FIELD-LABEL layout — never values.

    Use the section names to build run_tests(op_sections=...) when a scheme's
    section isn't obvious from its name, e.g. {"Basic": "(none)", "OAuthISU": "ISU AuthScheme"}.
    """
    if not item_names:
        return json.dumps({"error": "Provide at least one item name."})
    try:
        items = op_mapping.fetch_items(item_names)
    except Exception as e:
        return json.dumps({"error": str(e)})
    return json.dumps({
        "items": op_mapping.describe_items(items),
        "not_found": [n for n in item_names if n not in items],
        "next_step": "Call run_tests with op_item_names (and op_sections if needed).",
    }, indent=2)


# ── Tool 3: run_tests ────────────────────────────────────────────────────── #

@mcp.tool()
def run_tests(
    driver_id: str,
    base_props: str = "{}",
    credentials: str = "{}",
    op_item_names: list[str] | None = None,
    op_sections: str = "{}",
    schemes: str = "all",
    probe_query: str = "",
    timeout_s: int = 90,
    connection_string: str = "",
    interactive: bool = True,
    log_scan: bool = True,
) -> str:
    """
    Run the auth test suite for a loaded driver and export an Excel report.

    Credentials — choose one or combine:
      op_item_names — 1Password item titles. Fields are mapped PER SECTION:
                      op_sections picks the section per scheme ('{"Basic":"(none)"}');
                      otherwise a section whose name contains the scheme name is used;
                      otherwise the whole item, restricted to the scheme's known props.
                      Two different values for one property → that scheme is SKIPPED and
                      the candidates are listed (never guessed).
      credentials   — '{"Basic":{"User":"u","Password":"p"}}'. Overrides 1Password per prop.
      connection_string — "AuthScheme=Basic;User=u;Password=p;URL=..." (applies to its AuthScheme,
                      or to every selected scheme if it has none), or a JSON object
                      '{"Basic":"User=..;Password=..","OAuth":"OAuthClientId=.."}'.

    base_props   — Non-credential props. Flat '{"URL":"..."}' applies to every scheme;
                   '{"*":{...},"OAuth":{"ConnectionType":"WQL"}}' sets per-scheme values.
                   Merged over config/drivers/<name>.json scheme_defaults; beats 1Password.
    schemes      — "all", "with_credentials" (only schemes that end up with credentials;
                   the rest are listed under not_tested), or a comma-separated list.
    probe_query  — Query that must return data (default: auto-discovered from sys_tables
                   on the VALID case, then reused for every mutation).
    timeout_s    — Per-case timeout. Interactive OAuth (browser sign-in) gets 300s.
    interactive  — False skips schemes that need a browser sign-in (listed under not_tested);
                   use for unattended batch runs.
    log_scan     — Run every case with a temporary Logfile (Verbosity=3) and report any
                   secret or token written to it unmasked (SECRET_IN_LOG). The log is
                   deleted after the scan. A Logfile you pass is scanned and kept.

    Verdicts: PASS / FAIL (security finding or valid creds failing) / ERROR (network,
    timeout — no verdict) / INCONCLUSIVE (baseline or control failed) / SKIPPED.
    """
    d = _drivers.get(driver_id)
    if not d:
        return json.dumps({"error": f"Driver '{driver_id}' not loaded. Call load_driver first."})

    only_with_creds = schemes.strip().lower() in ("with_credentials", "available", "with_creds")
    if schemes.strip().lower() == "all" or only_with_creds:
        scheme_list = list(d.supported_schemes)
    else:
        known = {s.lower(): s for s in d.supported_schemes}
        scheme_list = [known.get(s.strip().lower(), s.strip()) for s in schemes.split(",") if s.strip()]

    try:
        user_base = _split_base_props(_loads("base_props", base_props), scheme_list)
        direct = _loads("credentials", credentials)
        sections = _loads("op_sections", op_sections)
        conn_by_scheme = _parse_connection_strings(connection_string, scheme_list)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    conn_trace: dict[str, dict] = {}
    for sch, cprops in conn_by_scheme.items():
        if sch not in scheme_list and schemes.strip().lower() == "all":
            scheme_list.append(sch)
        cred_part, settings = _split_conn_props(d, sch, cprops)
        direct.setdefault(sch, {}).update(cred_part)
        scoped = user_base.setdefault(sch, {})
        for k, v in settings.items():
            scoped.setdefault(k, v)     # explicit base_props win over the connection string
        conn_trace[sch] = {"source": "connection string",
                           "tested (missing/invalid)": [k for k in cred_part
                                                        if not is_structural(k) and not _never_mutated_address(k, sch)],
                           "sent unchanged": sorted(settings) + [k for k in cred_part
                                                                 if is_structural(k) or _never_mutated_address(k, sch)]}
    if conn_by_scheme and schemes.strip().lower() == "all" and not op_item_names:
        # A connection string only covers the schemes it names.
        scheme_list = [sc for sc in scheme_list if sc.lower() in {k.lower() for k in conn_by_scheme}]
    base = _merge_base(_inspector.get_scheme_defaults(d), user_base)
    sections_ci = {k.lower(): v for k, v in sections.items()}
    user_sections = set(sections_ci)
    direct_ci = {k.lower(): v for k, v in direct.items() if isinstance(v, dict)}

    creds_by_scheme: dict[str, dict[str, str]] = {}
    skip_reasons: dict[str, str] = {}
    mapping_trace: dict[str, dict] = {}

    # ── 1Password ── #
    fields: list[op_mapping.OpField] = []
    if op_item_names:
        try:
            items = op_mapping.fetch_items(op_item_names)
        except Exception as e:
            return json.dumps({"error": f"1Password fetch failed: {e}"})
        missing_items = [n for n in op_item_names if n not in items]
        if missing_items:
            return json.dumps({"error": f"1Password items not found: {missing_items}"})
        for flist in items.values():
            fields.extend(flist)
        # Driver config can name the usual 1Password section per scheme (e.g. Workday);
        # used only when the item really has that section and the caller chose none.
        item_sections = sorted({f.section for f in fields if f.section})
        for sc, sec in _inspector.get_op_sections(d).items():
            if sc.lower() not in sections_ci and op_mapping._resolve_section(sec, item_sections) is not None:
                sections_ci[sc.lower()] = sec

    driver_props = [p.name for p in d.all_properties]
    for scheme in scheme_list:
        creds: dict[str, str] = {}
        trace: dict = {}
        if fields and scheme.lower() not in _NO_CREDENTIAL_SCHEMES:
            m = op_mapping.map_for_scheme(
                fields, scheme, sections_ci.get(scheme.lower()), driver_props,
                _inspector.get_scheme_props(d, scheme),
            )
            trace = {"scope": m.scope, "mapped": m.sources}
            if m.error:
                trace["error"] = m.error
            if m.ambiguous:
                trace["ambiguous"] = m.ambiguous
            creds.update(m.creds)
            explicit = direct_ci.get(scheme.lower(), {})
            unresolved = {p: c for p, c in m.ambiguous.items() if p not in explicit}
            if m.error and not explicit:
                skip_reasons[scheme] = m.error
            elif unresolved:
                skip_reasons[scheme] = (
                    "Ambiguous 1Password values — pass op_sections or credentials to choose: "
                    + "; ".join(f"{p}: {', '.join(c)}" for p, c in unresolved.items())
                )
        creds.update({k: str(v) for k, v in direct_ci.get(scheme.lower(), {}).items()})
        # Routing props mapped from 1Password (URL, CallbackURL…) are sent but never mutated.
        creds_by_scheme[scheme] = creds
        if scheme in conn_trace:
            trace = {**trace, **conn_trace[scheme]} if trace else conn_trace[scheme]
        if trace:
            mapping_trace[scheme] = trace

    not_tested: dict[str, str] = {}
    if not interactive:
        for sc in list(scheme_list):
            probe = {**creds_by_scheme.get(sc, {}), **base.get("*", {}), **base.get(sc, {})}
            if sc not in skip_reasons and is_oauth_case(sc, probe) and not is_headless_oauth(sc, probe):
                not_tested[sc] = "needs an interactive browser sign-in (run with interactive=True)"
                scheme_list.remove(sc)
    if only_with_creds:
        for sc in list(scheme_list):
            if sc.lower() in _NO_CREDENTIAL_SCHEMES:
                not_tested[sc] = ("needs no credentials (AzureMSI only works on Azure-hosted machines); "
                                  "name it in schemes to test it")
                scheme_list.remove(sc)
            elif sc in skip_reasons or not [k for k in creds_by_scheme.get(sc, {})
                                            if not is_structural(k) and not op_mapping.is_address(k, sc)]:
                not_tested[sc] = skip_reasons.pop(sc, "no credentials available")
                scheme_list.remove(sc)
            elif _missing_scheme_specific(sc, creds_by_scheme.get(sc, {})):
                not_tested[sc] = _missing_scheme_specific(sc, creds_by_scheme.get(sc, {}))
                scheme_list.remove(sc)
        # Several schemes given the SAME credentials from the same place (e.g. a plain
        # username/password item mapped to Basic, NTLM, Kerberos and Okta) can't all be right:
        # test the driver's default (or the most basic) and list the rest.
        explicit = user_sections | {k.lower() for k in direct_ci}
        groups: dict[tuple, list[str]] = {}
        for sc in scheme_list:
            if sc.lower() in explicit:
                continue
            c = creds_by_scheme.get(sc, {})
            key = (mapping_trace.get(sc, {}).get("scope", ""),
                   tuple(sorted((k, v) for k, v in c.items() if not is_structural(k))))
            groups.setdefault(key, []).append(sc)
        order = [d.default_scheme.lower(), "basic", "password", "token", "apitoken", "apikey", "oauth"]
        for members in groups.values():
            if len(members) < 2:
                continue
            keep = min(members, key=lambda m: order.index(m.lower()) if m.lower() in order else len(order))
            for sc in members:
                if sc != keep:
                    not_tested[sc] = (f"same credentials as {keep}; 1Password has no {sc}-specific "
                                      f"properties — add a '{sc}' section or pass op_sections")
                    scheme_list.remove(sc)
    if not scheme_list:
        return json.dumps({"error": "No scheme left to test.", "not_tested": not_tested,
                           "1password_mapping": mapping_trace or None})

    try:
        cases = _generator.generate(
            driver_info=d,
            credentials_by_scheme=creds_by_scheme,
            base_props_by_scheme=base,
            scheme_names=scheme_list,
            skip_reasons=skip_reasons,
        )
    except Exception as e:
        logger.exception("generate failed")
        return json.dumps({"error": f"Failed to generate test cases: {e}"})

    job = TestJob(job_id=str(uuid.uuid4())[:12], driver_id=driver_id,
                  status=JobStatus.QUEUED, total_cases=len(cases), created_at=_now())
    _jobs[job.job_id] = job

    tester = JdbcTester(timeout_s=timeout_s, probe_query=probe_query or None, log_scan=log_scan)
    try:
        _run_async(tester.run_job(job, d, cases))
    except Exception as e:
        logger.exception("run_job failed")
        return json.dumps({"error": f"Test execution failed: {e}", "job_id": job.job_id})

    findings = bug_detector.analyze(job)
    _findings[job.job_id] = findings
    try:
        excel_path = _reporter.export_excel(job, findings=findings)
    except Exception as e:
        excel_path = f"(export failed: {e})"

    def row(r):
        return {"status": r.test_status.value, "label": r.label, "connected": r.actual_connected,
                "reason": r.reason, "error": r.error_message, "ms": round(r.duration_ms)}

    security = [row(r) for r in job.results if r.test_status == TestStatus.FAIL
                and r.mutation_type in (MutationType.MISSING_PROPERTY, MutationType.INVALID_VALUE)]
    other_fail = [row(r) for r in job.results if r.test_status == TestStatus.FAIL
                  and r.mutation_type not in (MutationType.MISSING_PROPERTY, MutationType.INVALID_VALUE)]
    needs_review = [row(r) for r in job.results
                    if r.test_status in (TestStatus.ERROR, TestStatus.INCONCLUSIVE)]
    probes = {r.auth_scheme: r.probe_query for r in job.results
              if r.mutation_type == MutationType.VALID and r.probe_query}

    return json.dumps({
        "job_id": job.job_id,
        "driver": {"class": d.driver_class, "version": d.driver_version},
        "summary": {
            "total": job.total_cases, "passed": job.passed, "failed": job.failed,
            "errors": job.errors, "inconclusive": job.inconclusive, "skipped": job.skipped,
        },
        "skipped_schemes": skip_reasons,
        "not_tested": not_tested or None,
        "bug_candidates": [
            {"id": f.id, "category": f.category, "severity": f.severity, "scheme": f.scheme,
             "title": f.title, "is_bug": f.is_bug, "cases": f.cases}
            for f in findings
        ],
        "1password_mapping": mapping_trace or None,
        "probe_queries": probes,
        "log_scan": ({"cases_scanned": sum(r.log_scanned for r in job.results),
                      "leaks": [{"label": r.label, "leaked": r.log_leaks} for r in job.results if r.log_leaks]}
                     if log_scan else "off"),
        "security_findings": security,
        "other_failures": other_fail,
        "errors_and_inconclusive": needs_review,
        "excel_report": excel_path,
        "next_step": (
            "Explain each bug candidate. For is_bug=true ones, offer to file Jira tickets "
            "(draft_jira_ticket → user confirms → createJiraIssue)."
            if any(f.is_bug for f in findings) else
            "No driver bugs detected. Explain any ERROR/INCONCLUSIVE rows."
        ),
    }, indent=2)


# ── Discovery tools ─────────────────────────────────────────────────────── #

@mcp.tool()
def find_driver(product: str, edition: str = "") -> str:
    """
    Find installed CData drivers for a product (e.g. "Workday", "Salesforce") in every
    enabled edition (or just `edition`: jdbc, odbc, adonet). If the wanted edition isn't
    installed, call download_driver(product, edition) (after the user agrees).
    """
    others = {}
    for ed in [e for e in editions.ENABLED if e != "jdbc"]:
        if edition and editions.normalize_edition(edition) != ed:
            continue
        t = editions.resolve(product, ed)
        if t:
            others[ed] = {"target": t, "version": editions.file_version(ed, t) or None,
                          "load": f"load_driver(product={product!r}, edition={ed!r})"}
    if edition and editions.normalize_edition(edition) != "jdbc":
        return json.dumps({"product": product, "installed": others,
                           "next_step": "load_driver(...)" if others else
                           f"Not installed: download_driver(product={product!r}, "
                           f"edition={edition!r}) after the user agrees."}, indent=2)
    hint = op_mapping.norm(product)
    found = []
    for jar in sorted(_installed_jars()):
        folder = op_mapping.norm(Path(jar).parent.parent.name)
        stem = op_mapping.norm(Path(jar).stem.replace("cdata.jdbc.", ""))
        if hint and (hint == stem or hint in folder):
            cls, ver = read_jar_metadata(jar)
            found.append({"jar_path": jar, "driver_class": cls, "version": ver,
                          "folder": Path(jar).parent.parent.name})
    found.sort(key=lambda x: x["version"], reverse=True)
    return json.dumps({"product": product, "installed": found, "other_editions": others or None,
                       "next_step": "load_driver(jar_path)" if found else
                       "Not installed: download_driver(product, edition='jdbc') after the user agrees."}, indent=2)


@mcp.tool()
def find_1password_items(products: list[str] | None = None, query: str = "") -> str:
    """
    List 1Password item TITLES (never values). With products, returns the items whose
    title names each product (e.g. ["Workday", "Jira"] → {"Jira": ["Jira - Sandbox"]}),
    plus the products with no item. With query, returns titles containing that text.
    Uses the same one-approval 1Password session as the other tools.
    """
    try:
        items = op_mapping.list_items()
    except Exception as e:
        return json.dumps({"error": str(e)})
    if products:
        matched = op_mapping.match_items(products, items)
        return json.dumps({
            "matches": {p: [f"{i['title']}" for i in its] for p, its in matched.items()},
            "no_item": [p for p in products if p not in matched],
            "total_items_in_vaults": len(items),
        }, indent=2)
    q = query.lower()
    titles = sorted({i["title"] for i in items if not q or q in i["title"].lower()})
    return json.dumps({"count": len(titles), "titles": titles[:500],
                       "truncated": len(titles) > 500}, indent=2)


@mcp.tool()
def wire_check(driver_id: str, schemes: str = "all", url_prop: str = "",
               base_props: str = "{}", timeout_s: int = 60, transport: str = "auto") -> str:
    """
    Check which auth header the driver actually SENDS for each scheme. Driver logs mask the
    whole header (even Basic/Bearer), so this points the driver's host property at a local
    HTTP server and connects with generated DUMMY credentials. No 1Password, no real
    credentials, nothing sent to the data source.

    Reports per scheme: header kind vs the scheme (Basic / Bearer / none for None/Anonymous),
    whether the header carries exactly the supplied credential (catches "Bearer null",
    quoted tokens, altered user names), secrets in the URL, and requests sent although a
    credential was missing (no up-front validation).

    url_prop   — the property holding the host (default: first of URL, BaseURL, ServerURL,
                 InstanceURL, Server, Host the driver has). Server/Host also get Port.
    base_props — extra non-credential props, flat or per scheme ('{"*":{...},"Basic":{...}}').
    transport  — "auto" (default: http, then https for schemes that sent nothing), "http"
                 or "https". https uses a throwaway self-signed certificate and SSLServerCert=*.
    OAuth-family schemes are checked with InitiateOAuth=OFF and a dummy OAuthAccessToken.
    Drivers that call a fixed API host, or reject the certificate, are reported NOT_CHECKABLE
    with the reason.
    """
    d = _drivers.get(driver_id)
    if not d:
        return json.dumps({"error": f"Driver '{driver_id}' not loaded. Call load_driver first."})
    names = {p.name.lower(): p.name for p in d.all_properties}
    host = names.get(url_prop.lower()) if url_prop else next(
        (names[h.lower()] for h in _wire.HOST_PROPS if h.lower() in names), "")
    if not host:
        return json.dumps({"error": "No host property found; pass url_prop (the property that holds "
                                    "the server address)."})
    scheme_list = (list(d.supported_schemes) or [""]) if schemes.strip().lower() == "all" else \
        [s.strip() for s in schemes.split(",") if s.strip()]
    try:
        user_base = _split_base_props(_loads("base_props", base_props), scheme_list)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    base = _merge_base(_inspector.get_scheme_defaults(d), user_base)
    override = _inspector._driver_cfg(d).get("expected_auth_header", {})

    plan, skipped = [], {}
    for sc in scheme_list:
        oauth = bool(sc) and is_oauth_case(sc, {})
        b = {**base.get("*", {}), **base.get(sc, {})}
        b.pop(host, None)
        if oauth:
            creds = {"OAuthAccessToken": _wire.dummy_value("OAuthAccessToken")}
            b["InitiateOAuth"] = "OFF"
        elif sc.lower() in ("none", "anonymous", "noauth"):
            creds = {}
        else:
            props = _inspector.get_scheme_props(d, sc) or []
            creds = {p: _wire.dummy_value(p) for p in props
                     if not is_structural(p) and not _never_mutated_address(p, sc)}
            if not creds:
                skipped[sc] = "credential properties for this scheme are unknown"
                continue
        plan.append({"scheme": sc, "creds": creds, "base": b, "set_authscheme": bool(sc),
                     "expected": _wire.expected_kind(sc, oauth, override)})

    if transport.lower() not in ("auto", "http", "https"):
        return json.dumps({"error": "transport must be auto, http or https"})
    rows = _wire.run(d, plan, host, timeout_s, transport=transport)
    report = {"driver": {"class": d.driver_class, "version": d.driver_version}, "host_property": host,
              "results": rows, "skipped": skipped or None}
    path = ROOT / "results" / f"wire_check_{d.jdbc_url_prefix}_{datetime.datetime.now():%Y%m%d_%H%M%S}.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["summary"] = {r["scheme"]: r["status"] for r in rows}
    report["report_file"] = str(path)
    report["next_step"] = ("Explain each High issue (driver bug) and each NOT_CHECKABLE scheme. "
                           "NO_UPFRONT_VALIDATION is Low: worth a ticket only if the error is unclear.")
    return json.dumps(report, indent=2)


@mcp.tool()
def draft_jira_ticket(job_id: str, finding_id: str, project: str = "DRIVERS") -> str:
    """
    Draft a Jira bug for one bug candidate from run_tests (summary + Markdown description,
    secrets masked). Show it to the user; create it with the Atlassian createJiraIssue tool
    only after they confirm.
    """
    job = _jobs.get(job_id)
    findings = _findings.get(job_id)
    if not job or findings is None:
        return json.dumps({"error": f"Job '{job_id}' not found in this server session."})
    f = next((x for x in findings if x.id == finding_id), None)
    if not f:
        return json.dumps({"error": f"No finding '{finding_id}'. Known: {[x.id for x in findings]}"})
    draft = bug_detector.jira_draft(job, f, project)
    if not f.is_bug:
        draft["warning"] = "Marked 'needs triage': confirm it's a driver bug (not wrong credentials) before filing."
    return json.dumps(draft, indent=2)


# ── Tool 4: get_results ───────────────────────────────────────────────────── #

@mcp.tool()
def get_results(job_id: str, filter_status: str = "all") -> str:
    """
    Full result list for a job. filter_status: all | PASS | FAIL | ERROR | INCONCLUSIVE | SKIPPED
    """
    job = _jobs.get(job_id)
    if not job:
        return json.dumps({"error": f"Job '{job_id}' not found."})
    results = job.results
    if filter_status.upper() != "ALL":
        results = [r for r in results if r.test_status.value == filter_status.upper()]
    return json.dumps({
        "job_id": job_id,
        "filter": filter_status,
        "count": len(results),
        "results": [
            {
                "label": r.label, "scheme": r.auth_scheme, "mutation": r.mutation_type.value,
                "property": r.mutated_property, "connected": r.actual_connected,
                "status": r.test_status.value, "reason": r.reason, "probe_query": r.probe_query,
                "ms": round(r.duration_ms), "error": r.error_message,
            }
            for r in results
        ],
    }, indent=2)


# ── Tool 5: list_jobs ─────────────────────────────────────────────────────── #

@mcp.tool()
def list_jobs() -> str:
    """List test jobs run in this session."""
    return json.dumps({
        "jobs": [
            {
                "job_id": j.job_id, "driver_id": j.driver_id,
                "driver": f"{j.driver_class} {j.driver_version}".strip(),
                "status": j.status.value, "total": j.total_cases,
                "passed": j.passed, "failed": j.failed, "errors": j.errors,
                "inconclusive": j.inconclusive, "skipped": j.skipped,
                "created_at": j.created_at,
            }
            for j in _jobs.values()
        ]
    }, indent=2)


if __name__ == "__main__":
    mcp.run()
