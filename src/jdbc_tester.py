"""
JDBC Tester — runs auth test cases against a real CData JDBC driver.

Each case runs in its own process (src/case_worker.py) so no driver state can
leak between cases, and a hung driver can be killed on timeout.

Per scheme the cases run in this order, and later cases depend on earlier ones:

  VALID    — real credentials. Must authenticate AND run a query that returns
             data; the query that worked becomes the scheme's probe query.
  CONTROL  — (OAuth only) real credentials under the same empty token cache the
             mutations get. Proves the mutations can authenticate at all.
  MISSING / INVALID — one credential removed or corrupted, same probe query.

Verdicts are differential: because VALID ran the same query successfully, a
mutation that fails for a non-infrastructure reason was rejected because of the
mutation. Infrastructure failures (network, timeout, license) are ERROR, never
counted as a security pass. If VALID or CONTROL fails, the scheme's mutation
cases are INCONCLUSIVE instead of being run.
"""
from __future__ import annotations
import asyncio
import datetime
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from itertools import groupby
from pathlib import Path
from typing import Callable

from . import backends, secure_cache
from .models import (
    DriverInfo, ExpectedOutcome, JobStatus, MutationType,
    TestCase, TestJob, TestResult, TestStatus,
)

logger = logging.getLogger(__name__)

_ROOT = Path(__file__).resolve().parent.parent
_WORKER = Path(__file__).resolve().with_name("case_worker.py")
_MARKER = "@@AUTHTEST_RESULT@@"
OAUTH_CACHE_DIR = _ROOT / "oauth_cache"

_SECRET_NAME = re.compile(
    r"(password|secret|token|apikey|api_key|privatekey|private_key|credential|assertion|cert|^pat$|key$)",
    re.IGNORECASE,
)

_OAUTH_SCHEMES = frozenset({
    "oauth", "azuread", "azureadpassword", "azureserviceprincipal",
    "azureserviceprincipalcert", "azureserviceprincipalsecret", "azureserviceprincipalservice",
    "azuremsi", "sharepointoauth", "oauthjwt", "oauthisu", "oauthpassword", "oauthclient",
})
_OAUTH_PROPS = frozenset({"oauthclientid", "oauthrefreshtoken", "oauthjwtcert", "oauthaccesstoken"})
# Schemes/props that obtain a token without a browser, so they can run with
# GETANDREFRESH even when the token cache is empty.
_HEADLESS_HINTS = ("jwt", "serviceprincipal", "client", "password", "msi", "isu", "certificate", "pat")

_TIMEOUT = ("timed out", "timeout")
_INFRA = (
    "unknownhost", "unknown host", "no such host", "name or service not known",
    "nodename nor servname", "connection refused", "connectexception", "connection reset",
    "network is unreachable", "no route to host", "sslhandshake", "handshake_failure",
    "pkix path", "unable to find valid certification path", "bad gateway",
    "service unavailable", "gateway timeout", "license", "classnotfound",
    "noclassdeffound", "outofmemory", "unsatisfiedlink", "worker exited", "jvm",
)
_INFRA_CODES = re.compile(r"\b(502|503|504)\b")
_AUTH = (
    "unauthorized", "forbidden", "invalid_client", "invalid_grant", "unauthorized_client",
    "access denied", "access is denied", "authenticat", "credential", "login", "logon",
    "invalid user", "invalid password", "incorrect", "not authorized", "permission",
    "oauth", "token", "expired", "saml", "sso", "api key", "apikey", "signature",
)
_AUTH_CODES = re.compile(r"\b(401|403)\b")
_CONFIG = (
    "required", "must be", "missing", "not specified", "not set", "cannot be empty",
    "is empty", "invalid value", "not a valid", "unknown property", "please set",
    "please specify", "please provide", "please choose",
)


def classify_error(message: str) -> str:
    """Bucket a driver error: timeout | infra | auth | config | other."""
    m = (message or "").lower()
    if any(k in m for k in _TIMEOUT):
        return "timeout"
    if any(k in m for k in _INFRA) or _INFRA_CODES.search(m):
        return "infra"
    # Config before auth: "X must be provided when using OAuth" is a driver-side
    # validation, not a server auth rejection (both count as rejected).
    if any(k in m for k in _CONFIG) and not _AUTH_CODES.search(m):
        return "config"
    if any(k in m for k in _AUTH) or _AUTH_CODES.search(m):
        return "auth"
    return "other"


def _is_file_reference(prop: str, value: str) -> bool:
    """Key/cert props take a file path or the key itself; echoing a path is not a leak."""
    p = prop.lower()
    if not any(w in p for w in ("privatekey", "cert", "keyfile", "keystore", "truststore", "file")):
        return False
    return "BEGIN" not in value and "\n" not in value and len(value) < 100


def is_secret_prop(name: str) -> bool:
    return bool(_SECRET_NAME.search(name))


# Secrets the driver obtains itself (tokens) never appear in the connection props, so the
# log is also searched for them by shape: an auth header or a token/secret field whose value
# is long and not masked. 12+ chars keeps short enum values and "****" out.
_LOG_SECRET_SHAPES = [
    ("Authorization header", re.compile(
        r"(authorization\"?\s*[:=]\s*\"?(?:(?:bearer|basic|token|oauth|sharedkey|ssws)\s+)?)([^\s\"',;]{12,})",
        re.IGNORECASE)),
    ("API key header", re.compile(
        r"((?:x-api-key|api-key|apikey|private-token|x-auth-token)\"?\s*[:=]\s*\"?)([^\s\"',;&]{12,})",
        re.IGNORECASE)),
    ("token or secret field", re.compile(
        r"((?<![\w-])(?:access_token|refresh_token|id_token|client_secret|auth_token|password)\"?\s*[:=]\s*\"?)"
        r"([^\s\"',;&}<]{12,})",
        re.IGNORECASE)),
]
_MASKED = re.compile(r"^(\*+|x{4,}|\[?(hidden|redacted|masked|removed)\]?|<[^>]*>|\$\{.*\}|null|true|false)$",
                     re.IGNORECASE)


def scan_log(text: str, secrets: dict[str, str]) -> tuple[list[str], list[str]]:
    """Find secrets written to a driver log. secrets: {prop name: value} supplied for the case
    (values of 6+ chars). Returns (what leaked, evidence lines with every secret masked)."""
    secrets = {k: str(v) for k, v in secrets.items() if v and len(str(v)) >= 6}
    found: dict[str, str] = {}
    for n, line in enumerate(text.splitlines(), 1):
        hits = [k for k, v in secrets.items() if v in line]
        shape_vals: list[str] = []
        for label, rx in _LOG_SECRET_SHAPES:
            for m in rx.finditer(line):
                val = m.group(2)
                if not _MASKED.match(val) and "***" not in val and not any(val in v for v in secrets.values()):
                    hits.append(label)
                    shape_vals.append(val)
        for h in hits:
            if h not in found:
                masked = line
                for v in list(secrets.values()) + shape_vals:
                    masked = masked.replace(v, "****")
                found[h] = f"line {n}: {masked.strip()[:240]}"
    return sorted(found), [found[k] for k in sorted(found)]


def is_oauth_case(scheme: str, props: dict[str, str]) -> bool:
    s = scheme.lower()
    return "oauth" in s or s in _OAUTH_SCHEMES or any(k.lower() in _OAUTH_PROPS for k in props)


def is_headless_oauth(scheme: str, props: dict[str, str]) -> bool:
    keys = {k.lower() for k in props}
    if keys & {"oauthrefreshtoken", "oauthaccesstoken", "oauthjwtcert"}:
        return True
    grant = str(props.get("OAuthGrantType", "")).upper()
    if grant and grant not in ("CODE", "AUTHORIZATION_CODE"):
        return True
    return any(h in scheme.lower() for h in _HEADLESS_HINTS)


def sanitize(message: str | None, props: dict[str, str]) -> str | None:
    if not message:
        return message
    for k, v in props.items():
        if v and len(str(v)) >= 4 and is_secret_prop(k):
            message = message.replace(str(v), "****")
    return re.sub(
        r"((?:secret|password|token|key)\w*\s*[=:]\s*)[^\s;,\"']+",
        r"\1****", message, flags=re.IGNORECASE,
    )


def sanitized_url(url_prefix: str, props: dict[str, str], driver_info: DriverInfo | None = None) -> str:
    """Connection string for the report, secrets masked, in the edition's own syntax."""
    secret = set(driver_info.secret_props if driver_info else [])
    masked = {k: ("****" if (is_secret_prop(k) or k in secret) else v) for k, v in props.items()}
    if driver_info is None or driver_info.edition == "jdbc":
        return backends.display_string("jdbc", {"url_prefix": url_prefix}, masked)
    return backends.display_string(driver_info.edition, driver_spec(driver_info), masked)


def driver_spec(d: DriverInfo) -> dict:
    """Fields the worker needs to open a connection with this driver."""
    return {"edition": d.edition or "jdbc", "jar_path": d.jar_path, "driver_class": d.driver_class,
            "url_prefix": d.jdbc_url_prefix, "target": d.target}


@dataclass
class _SchemeState:
    baseline_ok: bool | None = None
    baseline_reason: str = ""
    probe_query: str = ""
    control_ok: bool | None = None
    control_reason: str = ""
    refresh_token: str = ""        # captured after an interactive VALID; memory only
    access_token: str = ""         # same, for providers that issue no refresh token
    capture_error: str = ""


class JdbcTester:
    def __init__(
        self,
        max_workers: int = 1,
        timeout_s: int = 90,
        interactive_timeout_s: int = 300,
        probe_query: str | None = None,
        log_scan: bool = True,
        log_verbosity: int = 3,
    ):
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self.timeout_s = timeout_s
        self.interactive_timeout_s = interactive_timeout_s
        self.probe_query = probe_query
        self.log_scan = log_scan              # log every case and scan it for unmasked secrets
        self.log_verbosity = log_verbosity    # 3 = HTTP headers and bodies

    async def run_job(
        self,
        job: TestJob,
        driver_info: DriverInfo,
        cases: list[TestCase],
        progress_callback: Callable[[TestJob], None] | None = None,
    ) -> TestJob:
        job.status = JobStatus.RUNNING
        job.started_at = _now()
        job.total_cases = len(cases)
        job.driver_class = driver_info.driver_class
        job.driver_version = driver_info.driver_version
        job.jar_path = driver_info.jar_path or driver_info.target
        job.edition = driver_info.edition

        loop = asyncio.get_running_loop()
        secure_cache.protect_all(OAUTH_CACHE_DIR)      # reseal anything an interrupted run left plain
        group_key = lambda c: (c.auth_scheme, c.catalog, c.schema)  # noqa: E731
        for _, group in groupby(cases, key=group_key):
            state = _SchemeState()
            for case in group:
                result = await loop.run_in_executor(
                    self._executor, self._run_case, case, driver_info, state,
                )
                job.results.append(result)
                job.completed_cases += 1
                _count(job, result.test_status)
                if progress_callback:
                    progress_callback(job)

        secure_cache.protect_all(OAUTH_CACHE_DIR)
        job.status = JobStatus.COMPLETED
        job.completed_at = _now()
        logger.info(
            f"Job {job.job_id}: {job.passed} PASS, {job.failed} FAIL, {job.errors} ERROR, "
            f"{job.inconclusive} INCONCLUSIVE, {job.skipped} SKIPPED"
        )
        return job

    # ------------------------------------------------------------------ #

    def _run_case(self, case: TestCase, driver_info: DriverInfo, st: _SchemeState) -> TestResult:
        props = dict(case.connection_props)
        url = sanitized_url(driver_info.jdbc_url_prefix, props, driver_info)

        if case.skip_reason:
            return _result(case, TestStatus.SKIPPED, False, case.skip_reason, url=url)

        mutation = case.mutation_type in (MutationType.MISSING_PROPERTY, MutationType.INVALID_VALUE)
        if case.mutation_type != MutationType.VALID and st.baseline_ok is not True:
            return _result(
                case, TestStatus.INCONCLUSIVE, False,
                "Not run: the VALID baseline for this scheme did not authenticate "
                f"({st.baseline_reason or 'no baseline'}), so a failure here would prove nothing.",
                url=url,
            )
        if mutation and st.control_ok is False:
            return _result(case, TestStatus.INCONCLUSIVE, False, "Not run: " + st.control_reason, url=url)

        oauth = is_oauth_case(case.auth_scheme, props)
        headless = is_headless_oauth(case.auth_scheme, props)
        user_set_initiate = "InitiateOAuth" in props
        temp_cache: str | None = None
        timeout = self.timeout_s
        token_given = False      # a token from the VALID sign-in was injected

        if oauth:
            if case.mutation_type == MutationType.VALID:
                if not headless:
                    timeout = self.interactive_timeout_s  # may wait for a browser sign-in
                    # Plain-text token cache so the refresh token can be read back for the
                    # headless CONTROL/mutation cases. Set before the cache path is derived:
                    # the file name hashes the props, so an older encrypted cache is never reused.
                    props["Other"] = _with_other(props.get("Other", ""), "EncryptOAuthSettings", "false")
                if "OAuthSettingsLocation" not in props:
                    props["OAuthSettingsLocation"] = self._valid_cache_path(driver_info, case, props)
                    secure_cache.unprotect(props["OAuthSettingsLocation"])   # warm cache, decrypted for this case only
                props.setdefault("InitiateOAuth", "GETANDREFRESH")
            else:
                # Empty-but-existing cache: the driver must authenticate from the
                # supplied properties alone and cannot reuse the VALID token.
                fd, temp_cache = tempfile.mkstemp(suffix=".json", prefix="oauth_cache_")
                os.write(fd, b"{}")
                os.close(fd)
                props["OAuthSettingsLocation"] = temp_cache
                if mutation and case.mutated_property == "OAuthAccessToken" and not headless_creds(case):
                    # The signed-in token replaced by a bad one: no refresh token and no
                    # sign-in, so the driver has to use the token exactly as given.
                    props.pop("OAuthRefreshToken", None)
                    props["InitiateOAuth"] = "OFF"
                else:
                    captured = bool(st.refresh_token) and "OAuthRefreshToken" not in props
                    access = (not captured and bool(st.access_token)
                              and "OAuthAccessToken" not in props)
                    if captured:
                        # Interactive flow: use the refresh token captured after VALID, so the
                        # driver must exchange client id/secret + token at the token endpoint.
                        props["OAuthRefreshToken"] = st.refresh_token
                    elif access:
                        # No refresh token (e.g. Mailchimp tokens never expire): reuse the
                        # access token from the VALID sign-in instead of signing in again.
                        props["OAuthAccessToken"] = st.access_token
                    token_given = captured or access
                    if not user_set_initiate:
                        # Never pop a browser per mutation; headless grants can still fetch a token.
                        props["InitiateOAuth"] = ("OFF" if access else
                                                  "REFRESH" if (captured or not headless) else "GETANDREFRESH")

        # Driver log for the secret-masking check. Added after the cache path is derived, so
        # it never changes the VALID cache file name. A log the caller set is scanned but kept.
        log_path, own_log, log_keys = "", False, []
        if self.log_scan:
            log_path = next((str(v) for k, v in props.items() if k.lower() == "logfile" and v), "")
            if not log_path:
                fd, log_path = tempfile.mkstemp(suffix=".log", prefix="authtest_log_")
                os.close(fd)
                own_log = True
                props["Logfile"] = log_path
                log_keys.append("Logfile")
            if not any(k.lower() == "verbosity" for k in props):
                # The default (1) logs almost nothing; 3 includes HTTP headers and bodies.
                props["Verbosity"] = str(self.log_verbosity)
                log_keys.append("Verbosity")

        spec = {
            **driver_spec(driver_info),
            "props": props,
            "probe_query": self.probe_query or (st.probe_query if case.mutation_type != MutationType.VALID else ""),
            "discover": True,
        }
        start = time.monotonic()
        log_leaks: list[str] = []
        log_evidence: list[str] = []
        log_scanned = False
        try:
            out = _run_worker(spec, timeout)
        finally:
            if log_path:
                # Scan before the VALID token cache is re-encrypted, so tokens the driver
                # obtained can be searched for by value too.
                secrets = {k: v for k, v in props.items()
                           if (is_secret_prop(k) or k in driver_info.secret_props)
                           and not _is_file_reference(k, str(v))}
                secrets.update(_read_cache_tokens(props.get("OAuthSettingsLocation", "")))
                try:
                    text = Path(log_path).read_text(encoding="utf-8", errors="replace")
                    log_scanned = bool(text.strip())
                    log_leaks, log_evidence = scan_log(text, secrets)
                except OSError as e:
                    logger.warning(f"Could not read driver log for {case.label}: {e}")
                if own_log:
                    try:
                        os.unlink(log_path)        # it may hold secrets
                    except OSError:
                        pass
            for k in log_keys:
                props.pop(k, None)                 # later workers (token capture) must not log here
            if temp_cache:
                try:
                    os.unlink(temp_cache)
                except OSError:
                    pass
        elapsed = (time.monotonic() - start) * 1000

        connected = bool(out.get("connected"))
        raw_error = out.get("error") or ""
        leaked = sorted(k for k, v in props.items()
                        # A driver that echoes a supplied secret (even a deliberately
                        # invalid one) would echo a real one too.
                        if (is_secret_prop(k) or k in driver_info.secret_props)
                        and v and len(str(v)) >= 6 and str(v) in raw_error
                        and not _is_file_reference(k, str(v)))
        error = sanitize(out.get("error"), props)
        kind = "timeout" if out.get("timed_out") else (classify_error(error) if error else "")
        probe = out.get("probe_query") or spec["probe_query"]
        infra = kind in ("timeout", "infra")

        if case.mutation_type == MutationType.VALID:
            if oauth and not headless:
                case.connection_props = {**case.connection_props, "Other": props["Other"]}
            st.baseline_ok = connected
            if connected:
                st.probe_query = probe
                status, reason = TestStatus.PASS, f"Authenticated and ran: {probe}"
                if oauth and not headless and "OAuthRefreshToken" not in props:
                    reason += " " + self._keep_signin_token(driver_info, props, st)
            else:
                st.baseline_reason = f"{kind} error"
                status = TestStatus.ERROR if infra else TestStatus.FAIL
                reason = f"Valid credentials did not authenticate ({kind} error)."
            cache = props.get("OAuthSettingsLocation", "")
            if oauth and cache and Path(cache).parent == OAUTH_CACHE_DIR:
                try:
                    secure_cache.protect(cache)      # token read (if needed); re-encrypt at rest now
                except Exception as e:               # noqa: BLE001
                    logger.warning(f"Could not encrypt token cache {Path(cache).name}: {e}")

        elif case.mutation_type == MutationType.CONTROL:
            st.control_ok = connected
            if connected:
                status = TestStatus.PASS
                reason = ("Valid credentials authenticate with an empty token cache, so mutation "
                          "results below are caused by the mutated value.")
            else:
                st.control_reason = (
                    "valid credentials could not authenticate without a cached token "
                    f"({kind} error) — this OAuth flow needs an interactive sign-in. A rejected "
                    "mutation would only show the token was missing, not that the bad value was "
                    "refused. Supply OAuthRefreshToken (or a headless grant) to test it."
                    + (f" Refresh-token capture failed: {st.capture_error}" if st.capture_error else "")
                )
                status = TestStatus.ERROR if infra else TestStatus.INCONCLUSIVE
                reason = "Control failed: " + st.control_reason

        else:  # MISSING / INVALID
            what = f"{'missing' if case.mutation_type == MutationType.MISSING_PROPERTY else 'invalid'} {case.mutated_property}"
            if connected:
                if (oauth and case.mutated_property in ("OAuthClientId", "OAuthClientSecret")
                        and ("OAuthRefreshToken" in props or token_given)):
                    status = TestStatus.PASS
                    reason = ("Accepted, but expected: with a token from the sign-in present the "
                              "driver does not re-validate client credentials (not a security bug).")
                else:
                    status = TestStatus.FAIL
                    reason = f"SECURITY: authenticated with {what} and ran: {probe}"
            elif infra:
                status = TestStatus.ERROR
                reason = (f"Failed for an infrastructure reason ({kind}); this does not show "
                          f"that {what} was rejected.")
            else:
                status = TestStatus.PASS
                reason = f"Rejected {what} ({kind} error)."
                if kind == "other":
                    reason += (" The error isn't a recognised auth/config message, but the same "
                               "query succeeds with valid credentials — review the message.")

        if log_leaks:
            reason += f" LOG: {', '.join(log_leaks)} written to the driver log unmasked."
        result = _result(
            case, status, connected, reason, error=error, url=url,
            duration_ms=elapsed, probe=probe,
        )
        result.error_kind = kind
        result.error_classes = [c.get("class", "") for c in out.get("error_chain") or []]
        result.leaked_props = leaked
        result.log_leaks, result.log_evidence, result.log_scanned = log_leaks, log_evidence, log_scanned
        logger.info(f"  [{status.value}] {case.label} ({elapsed:.0f}ms) — {reason}")
        return result

    def _keep_signin_token(self, driver_info: DriverInfo, props: dict[str, str],
                               st: _SchemeState) -> str:
        """Keep the token from the VALID sign-in (memory only) for the CONTROL/mutation
        cases. Never opens the browser again: one sign-in per run. Returns a note."""
        cache = props.get("OAuthSettingsLocation", "")
        token = _read_refresh_token(cache)
        if token:
            st.refresh_token = token
            return ("Read the refresh token from the VALID token cache (EncryptOAuthSettings=false); "
                    "CONTROL and mutation cases run headlessly with it and an empty token cache.")
        token = _read_access_token(cache)
        if token:
            st.access_token = token
            return ("No refresh token was issued; CONTROL and mutation cases reuse the access "
                    "token from the VALID sign-in (InitiateOAuth=OFF) with an empty token cache.")
        st.capture_error = ("the VALID token cache holds no refresh or access token, and the "
                            "tester does not open the browser a second time")
        return f"Could not reuse the sign-in token ({st.capture_error})."

    def _valid_cache_path(self, driver_info: DriverInfo, case: TestCase,
                          props: dict[str, str] | None = None) -> str:
        """Persistent per-credential-set token cache, kept out of the user's default cache."""
        ident = {k: v for k, v in (props if props is not None else case.connection_props).items()
                 if k not in ("InitiateOAuth", "OAuthSettingsLocation")}
        digest = hashlib.sha256(json.dumps(ident, sort_keys=True).encode()).hexdigest()[:12]
        OAUTH_CACHE_DIR.mkdir(exist_ok=True)
        path = OAUTH_CACHE_DIR / _cache_file_name(driver_info.jdbc_url_prefix, case.auth_scheme, digest)
        if not path.exists():
            # Must exist: CData drivers ignore a missing OAuthSettingsLocation and fall back
            # to their default cache, which would mix in tokens from other credentials.
            path.write_text("{}", encoding="utf-8")
        return str(path)


def _cache_file_name(url_prefix: str, scheme: str, digest: str) -> str:
    """Token-cache file name that is valid on Windows.

    URL prefixes such as "cdata:mailchimp" contain ':' — on NTFS "cdata:mailchimp_x.json" is an
    alternate data stream of a file named "cdata", not a file, so the cache could not be read back.
    Safe prefixes ("msteams", "googlespanner") keep their existing names, so warm caches still match.
    """
    safe = lambda s: re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", s).strip(" ._") or "driver"
    return f"{safe(url_prefix)}_{safe(scheme)}_{digest}.json"


def _with_other(other: str, key: str, value: str) -> str:
    """Set key=value inside the semicolon-separated Other property."""
    parts = [p for p in (other or "").split(";") if p.strip()
             and p.split("=", 1)[0].strip().lower() != key.lower()]
    return ";".join(parts + [f"{key}={value}"])


def _cache_values(path: str, names: tuple[str, ...]) -> dict[str, str]:
    """Values of the named keys (normalized: lower case, no '_persist_' or '_') from an
    unencrypted CData OAuth settings file. {} if absent or encrypted."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig", errors="replace").strip() if path else ""
    except OSError:
        return {}
    if not text or text.lower().startswith("encrypted:"):
        return {}

    def norm(key) -> str:
        return str(key).strip().strip('"').lower().replace("_persist_", "").replace("_", "")

    out: dict[str, str] = {}
    try:
        def walk(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    if norm(k) in names and v and not isinstance(v, (dict, list)):
                        out.setdefault(norm(k), str(v))
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
        walk(json.loads(text))
    except ValueError:
        # key=value / key: value lines; CData writes e.g. _persist_oauthrefreshtoken=<value>
        for line in text.splitlines():
            for sep in ("=", ":"):
                if sep in line:
                    key, _, val = line.partition(sep)
                    if norm(key) in names and val.strip():
                        out.setdefault(norm(key), val.strip().strip('",;'))
                    break
    return out


def _read_refresh_token(path: str) -> str:
    """Refresh token from an unencrypted CData OAuth settings file ('' if absent/encrypted)."""
    vals = _cache_values(path, ("oauthrefreshtoken", "refreshtoken"))
    return vals.get("oauthrefreshtoken") or vals.get("refreshtoken", "")


def _read_access_token(path: str) -> str:
    """Access token from an unencrypted CData OAuth settings file ('' if absent/encrypted)."""
    vals = _cache_values(path, ("oauthaccesstoken", "accesstoken"))
    return vals.get("oauthaccesstoken") or vals.get("accesstoken", "")


def headless_creds(case: TestCase) -> bool:
    """The user supplied a token or headless grant themselves (not one from a sign-in)."""
    props = {k: v for k, v in case.connection_props.items()
             if not (k == case.mutated_property == "OAuthAccessToken")}
    return is_headless_oauth(case.auth_scheme, props)


def _read_cache_tokens(path: str) -> dict[str, str]:
    """Tokens the driver cached, labelled for the log scan ({} if absent/encrypted)."""
    vals = _cache_values(path, ("oauthrefreshtoken", "refreshtoken", "oauthaccesstoken", "accesstoken"))
    return {("cached refresh token" if "refresh" in k else "cached access token"): v for k, v in vals.items()}


def _run_worker(spec: dict, timeout: int) -> dict:
    kwargs = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    try:
        proc = subprocess.run(
            [sys.executable, str(_WORKER)],
            input=json.dumps(spec).encode("utf-8"),
            capture_output=True, timeout=timeout, cwd=str(_ROOT), **kwargs,
        )
    except subprocess.TimeoutExpired:
        return {"connected": False, "timed_out": True,
                "error": f"Timed out after {timeout}s (driver hung or waited for interactive sign-in)."}
    for line in reversed(proc.stdout.decode("utf-8", errors="replace").splitlines()):
        if line.startswith(_MARKER):
            return json.loads(line[len(_MARKER):])
    tail = proc.stderr.decode("utf-8", errors="replace")[-400:]
    return {"connected": False, "error": f"Worker exited with code {proc.returncode} without a result: {tail}"}


def _result(case: TestCase, status: TestStatus, connected: bool, reason: str, *,
            error: str | None = None, url: str = "", duration_ms: float = 0.0,
            probe: str = "") -> TestResult:
    return TestResult(
        case_id=case.case_id, label=case.label, auth_scheme=case.auth_scheme,
        catalog=case.catalog, schema=case.schema, mutation_type=case.mutation_type,
        mutated_property=case.mutated_property, expected_outcome=case.expected_outcome,
        actual_connected=connected, test_status=status, error_message=error,
        duration_ms=round(duration_ms, 2), timestamp=_now(), jdbc_url=url,
        reason=reason, probe_query=probe,
    )


def _count(job: TestJob, status: TestStatus) -> None:
    if status == TestStatus.PASS:
        job.passed += 1
    elif status == TestStatus.FAIL:
        job.failed += 1
    elif status == TestStatus.ERROR:
        job.errors += 1
    elif status == TestStatus.INCONCLUSIVE:
        job.inconclusive += 1
    else:
        job.skipped += 1


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
