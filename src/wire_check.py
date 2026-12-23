"""
Wire check: which auth header does the driver actually send?

CData drivers mask the whole Authorization value in their logs ("Authorization: ******"),
including the Basic/Bearer word, so the header kind can't be checked from a log. This
check points the driver's host property at a local HTTP server, connects with generated
DUMMY credentials, and records the requests the server receives. No real credentials are
used and nothing is sent to the data source.

Per scheme it runs:
  DUMMY    — every credential set. Checks the header kind against the scheme and that the
             header carries exactly the supplied credential.
  MISSING  — one credential removed. A request still reaching the server means the
             driver did not validate the connection before sending it.

Findings
  AUTH_HEADER_ON_NO_AUTH   High  None/Anonymous scheme sent an Authorization header
  WRONG_AUTH_HEADER        High  Header kind doesn't fit the scheme (Basic for a token scheme…)
  CREDENTIAL_ALTERED       High  Header holds the credential, but changed (quoted, suffix added…)
  CREDENTIAL_NOT_SENT      High  Header present but holds none of the supplied credentials ("Bearer null")
  SECRET_IN_URL            High  A supplied secret appears in the request URL
  NO_UPFRONT_VALIDATION    Low   An authenticated request was sent although a credential was missing
  NOT_CHECKABLE (status)         Nothing reached the server, or no request carried a credential
"""
from __future__ import annotations

import base64
import http.server
import re
import secrets as _rand
import threading
from dataclasses import dataclass, field

SEVERITY = {
    "AUTH_HEADER_ON_NO_AUTH": "High",
    "WRONG_AUTH_HEADER": "High",
    "CREDENTIAL_ALTERED": "High",
    "CREDENTIAL_NOT_SENT": "High",
    "SECRET_IN_URL": "High",
    "NO_UPFRONT_VALIDATION": "Low",
}

_NO_AUTH = {"none", "anonymous", "noauth"}
_BASIC = {"basic"}
_BEARER = {"pat", "personalaccesstoken", "bearer", "token", "accesstoken", "privateapptoken"}
_KEY_HEADERS = ("x-api-key", "api-key", "apikey", "private-token", "x-auth-token")
_USER_PROPS = {"user", "username", "email", "login", "userid"}
# Host properties tried in order when the caller doesn't name one.
HOST_PROPS = ("URL", "BaseURL", "ServerURL", "InstanceURL", "Url", "Server", "Host")


def _n(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


@dataclass
class Capture:
    method: str
    path: str
    auth: str | None                                    # raw Authorization value (memory only)
    key_headers: dict[str, str] = field(default_factory=dict)


class CaptureServer:
    """Local HTTP server that records every request and answers 401."""

    def __init__(self):
        self.captures: list[Capture] = []
        owner = self

        class _H(http.server.BaseHTTPRequestHandler):
            def _any(self):
                owner.captures.append(Capture(
                    self.command, self.path, self.headers.get("Authorization"),
                    {k.lower(): v for k, v in self.headers.items() if k.lower() in _KEY_HEADERS}))
                body = b'{"error":"unauthorized","message":"wire check"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _any

            def log_message(self, *a):
                pass

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.port = self._srv.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()


def expected_kind(scheme: str, oauth: bool, override: dict[str, str] | None = None) -> str | None:
    """'none' | 'basic' | 'bearer' | None (no general rule: record only)."""
    for k, v in (override or {}).items():
        if _n(k) == _n(scheme):
            return v.lower()
    s = _n(scheme)
    if s in _NO_AUTH:
        return "none"
    if s in _BASIC:
        return "basic"
    if s in _BEARER or oauth:
        return "bearer"
    return None


def dummy_value(prop: str) -> str:
    if _n(prop) in _USER_PROPS:
        return "wirecheck.user@example.test"
    return f"wc-{_n(prop)[:12]}-{_rand.token_hex(6)}"


def host_props(prop: str, url: str, port: int) -> dict[str, str]:
    """Point the driver at the capture server through its host property."""
    if _n(prop) in ("server", "host"):
        return {prop: "127.0.0.1", "Port": str(port)}
    return {prop: url}


def describe_auth(auth: str | None) -> str:
    """Kind and length only, never the value: 'Basic <62 chars>'."""
    if not auth:
        return "none"
    kind, _, rest = auth.partition(" ")
    return f"{kind} <{len(rest)} chars>" if rest else f"(raw) <{len(auth)} chars>"


def judge(scheme: str, expected: str | None, creds: dict[str, str], captures: list[Capture]) -> list[dict]:
    """Issues for the DUMMY case: [{category, detail}]. Values are never included."""
    issues: list[dict] = []
    secrets = {k: v for k, v in creds.items() if _n(k) not in _USER_PROPS and len(v) >= 6}
    user = next((v for k, v in creds.items() if _n(k) in _USER_PROPS), "")

    def add(cat, detail):
        if not any(i["category"] == cat for i in issues):
            issues.append({"category": cat, "detail": detail})

    for c in captures:
        for k, v in secrets.items():
            if v in c.path:
                add("SECRET_IN_URL", f"{k} appears in the request URL ({c.method} {c.path.split('?')[0][:60]})")
        if not c.auth:
            continue
        kind, _, rest = c.auth.partition(" ")
        kind_l = kind.lower() if rest else "(raw)"
        if expected == "none":
            add("AUTH_HEADER_ON_NO_AUTH",
                f"AuthScheme={scheme} needs no credentials but the driver sent {describe_auth(c.auth)}")
            continue
        if expected in ("basic", "bearer") and kind_l != expected:
            add("WRONG_AUTH_HEADER",
                f"AuthScheme={scheme} should send a {expected.title()} header; the driver sent {describe_auth(c.auth)}")
        if kind_l == "basic":
            try:
                decoded = base64.b64decode(rest + "=" * (-len(rest) % 4)).decode("utf-8", "replace")
            except Exception:                    # noqa: BLE001
                decoded = ""
            u, _, p = decoded.partition(":")
            exact = any(p == v for v in secrets.values()) and (not user or u == user)
            if not exact:
                if any(v in decoded for v in list(secrets.values()) + ([user] if user else [])):
                    add("CREDENTIAL_ALTERED",
                        "The Basic header holds the supplied credential but changed "
                        f"({'user name differs' if user and u != user else 'password differs'}).")
                else:
                    add("CREDENTIAL_NOT_SENT", "The Basic header holds none of the supplied credentials.")
        else:
            token = rest if rest else kind
            if token in secrets.values():
                continue
            if any(v in token for v in secrets.values()):
                add("CREDENTIAL_ALTERED",
                    f"The {kind if rest else 'Authorization'} header holds the supplied credential but "
                    "changed (extra characters such as quotes around it).")
            elif expected != "none":
                add("CREDENTIAL_NOT_SENT",
                    f"The driver sent {describe_auth(c.auth)} that holds none of the supplied "
                    f"credentials{' (value ' + repr(token) + ')' if token.lower() in ('null', 'undefined', '') else ''}.")
    return issues


def run(driver_info, plan: list[dict], host_prop: str, timeout_s: int = 60, run_case=None) -> list[dict]:
    """plan: [{"scheme", "creds", "base", "expected"}]. Each case runs in its own worker
    process (src/case_worker.py) against one shared capture server."""
    from .jdbc_tester import _run_worker, driver_spec, sanitize
    run_case = run_case or (lambda props: _run_worker(
        {**driver_spec(driver_info), "props": props, "discover": True}, timeout_s))
    out: list[dict] = []
    with CaptureServer() as srv:
        target = host_props(host_prop, srv.url, srv.port)
        for p in plan:
            scheme, creds, expected = p["scheme"], p["creds"], p["expected"]
            auth = {"AuthScheme": scheme} if p.get("set_authscheme", True) else {}
            row: dict = {"scheme": scheme, "expected_header": expected or "no general rule (recorded only)"}

            srv.captures.clear()
            res = run_case({**p.get("base", {}), **creds, **auth, **target})
            caps = list(srv.captures)
            row["dummy"] = {**summarize(caps), "driver_error": (sanitize(res.get("error"), creds) or "")[:200]}
            if not caps:
                row["status"] = "NOT_CHECKABLE"
                row["note"] = ("The driver sent nothing to the local server: it may need https, use a "
                               "fixed API host, or fail before connecting. Header not checked.")
                row["issues"] = []
                out.append(row)
                continue
            carried = any(c.auth or c.key_headers for c in caps) or any(
                v in c.path for c in caps for v in creds.values() if len(v) >= 6)
            if expected != "none" and not carried:
                row["status"] = "NOT_CHECKABLE"
                row["note"] = ("The driver stopped before sending any credential (only unauthenticated "
                               "requests reached the server). Set the props it asks for via base_props. "
                               f"Driver said: {row['dummy']['driver_error'][:160]}")
                row["issues"] = []
                out.append(row)
                continue
            issues = judge(scheme, expected, creds, caps)

            missing = []
            for prop in [k for k in creds if _n(k) not in ("initiateoauth",)]:
                srv.captures.clear()
                less = {k: v for k, v in creds.items() if k != prop}
                res = run_case({**p.get("base", {}), **less, **auth, **target})
                caps = list(srv.captures)
                missing.append({"missing": prop, **summarize(caps),
                                "driver_error": (sanitize(res.get("error"), creds) or "")[:200]})
                # Unauthenticated probes (server info, tenant discovery) are normal; a request
                # that carries auth although a credential is missing is not.
                authed = [c for c in caps if c.auth or c.key_headers]
                if authed:
                    issues.append({"category": "NO_UPFRONT_VALIDATION",
                                   "detail": f"With {prop} missing the driver still sent {len(authed)} "
                                             f"authenticated request(s) (auth: {describe_auth(authed[0].auth)}) "
                                             "instead of failing with an error naming the missing property."})
            row["missing"] = missing
            row["issues"] = [{**i, "severity": SEVERITY[i["category"]]} for i in issues]
            row["status"] = "FAIL" if any(i["severity"] == "High" for i in row["issues"]) else (
                "WARN" if row["issues"] else "PASS")
            out.append(row)
    return out


def summarize(captures: list[Capture]) -> dict:
    return {
        "requests": len(captures),
        "first": [f"{c.method} {c.path.split('?')[0][:60]} — auth: {describe_auth(c.auth)}"
                  + (f", key headers: {sorted(c.key_headers)}" if c.key_headers else "")
                  for c in captures[:3]],
    }
