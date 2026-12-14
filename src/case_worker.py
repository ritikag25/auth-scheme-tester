"""
Runs ONE auth test case in a fresh process (and therefore a fresh JVM / CLR / ODBC env).

Why a process per case: CData drivers keep sessions and tokens in statics (Java
statics, .NET statics, the ODBC driver's process memory). Only a new process
guarantees that a MISSING/INVALID case cannot reuse state from the VALID case.
It also lets the parent kill a hung driver on timeout.

Protocol: a JSON spec on stdin, one result line on stdout prefixed with MARKER.
The driver may print to stdout itself, so the parent looks for the marker rather
than parsing the whole stream. Secrets travel over stdin, never argv.

Spec:
  edition + driver fields (see src/backends.py), props{}
  mode             — "case" (default) or "inspect" (read sys_connection_props, no auth)
  probe_query      — run exactly this to prove authentication (mutation cases)
  discover         — when no probe_query: find a table that returns data (VALID case)
  max_candidates   — how many tables to try while discovering
  capture_refresh_token — interactive OAuth: run GetOAuthAccessToken and return the token
Result:
  connected (bool), probe_query, error, error_chain[], phase, driver_version
  inspect mode: properties[] (PropertyName, Values, Default, Required, Sensitivity…)
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import backends  # noqa: E402

MARKER = "@@AUTHTEST_RESULT@@"

# Used only to stop table discovery early; verdicts are decided by the parent.
_AUTH_HINTS = (
    "unauthorized", "401", "403", "forbidden", "invalid_client", "invalid_grant",
    "access denied", "authenticat", "credential", "login failed", "not authorized",
    "oauth", "password", "token",
)


def _emit(result):
    sys.stdout.write("\n" + MARKER + json.dumps(result) + "\n")
    sys.stdout.flush()


_describe = backends.describe


def _q(name):
    return "[" + str(name).replace("]", "]]") + "]"


def _candidate_tables(conn):
    cols, rows = conn.query("SELECT * FROM sys_tables", fetch_all=True)
    idx = {c.lower(): i for i, c in enumerate(cols)}
    tables, views = [], []
    for r in rows:
        def col(n):
            i = idx.get(n)
            return None if i is None else r[i]
        name = col("tablename")
        if not name or name.lower().startswith(("sys_", "information_schema")):
            continue
        if (col("schemaname") or "").lower() in ("sys", "information_schema"):
            continue
        parts = [p for p in (col("catalogname"), col("schemaname")) if p]
        qualified = ".".join(_q(p) for p in parts + [name])
        (views if (col("tabletype") or "").upper() == "VIEW" else tables).append(qualified)
    return tables + views


def _inspect(conn):
    for table in ("sys_connection_props", "sys_connectionprops"):
        try:
            cols, rows = conn.query(f"SELECT * FROM {table}", fetch_all=True)
            return [dict(zip(cols, r)) for r in rows]
        except Exception:
            continue
    raise RuntimeError("Driver has no sys_connection_props table")


def _capture(conn):
    # Interactive OAuth: get a refresh token via the driver's own procedure (opens the
    # browser once) so CONTROL/mutation cases can run headlessly. The token goes back
    # to the parent over the pipe only — never logged.
    cols, rows = conn.query("EXEC GetOAuthAccessToken AuthMode = 'APP'")
    idx = {c.lower(): i for i, c in enumerate(cols)}
    token = rows[0][idx["oauthrefreshtoken"]] if rows and "oauthrefreshtoken" in idx else None
    if not token:
        raise RuntimeError(f"GetOAuthAccessToken returned no OAuthRefreshToken (columns: {sorted(idx)})")
    return str(token)


def _discover(conn, spec, result):
    candidates = _candidate_tables(conn)
    if not candidates:
        # Lazy-auth drivers can return an empty catalogue instead of raising. Querying
        # a non-existent table forces the schema fetch, which surfaces the real auth error.
        detail = ""
        try:
            conn.query("SELECT * FROM [__auth_probe__] LIMIT 1")
        except Exception as e:
            detail = " Driver said: " + _describe(e)[0]
        raise RuntimeError("sys_tables listed no tables, so authentication could not be "
                           "proven. Pass probe_query with a query that returns data." + detail)
    first_err = None
    for tbl in candidates[: int(spec.get("max_candidates", 15))]:
        queries = [f"SELECT * FROM {tbl} LIMIT 1"]
        for query in queries:
            try:
                conn.query(query)
                result["connected"] = True
                result["probe_query"] = query
                return
            except Exception as e:
                text, _ = _describe(e)
                # A database driver may pass SQL through verbatim: retry with ANSI quoting.
                if "syntax" in text.lower() and "[" in tbl and len(queries) == 1:
                    ansi = ".".join(f'"{x}"' for x in re.findall(r"\[([^\]]*)\]", tbl)[-2:])
                    queries.append(f"SELECT * FROM {ansi} LIMIT 1")
                if first_err is None:
                    first_err = e
                if any(h in text.lower() for h in _AUTH_HINTS):
                    raise first_err
    raise first_err


def main():
    result = {"connected": False, "probe_query": "", "error": None,
              "error_chain": [], "phase": "start", "driver_version": ""}
    try:
        spec = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
        result["probe_query"] = spec.get("probe_query") or ""
        result["phase"] = "connect"
        conn = backends.connect(spec, spec.get("props", {}))
        try:
            result["driver_version"] = conn.version()
            if spec.get("mode") == "inspect":
                result["phase"] = "inspect"
                result["properties"] = _inspect(conn)
                result["connected"] = True
            elif spec.get("capture_refresh_token"):
                result["phase"] = "capture"
                result["captured_refresh_token"] = _capture(conn)
                result["connected"] = True
            elif spec.get("probe_query"):
                result["phase"] = "probe"
                conn.query(spec["probe_query"])
                result["connected"] = True
            elif spec.get("discover", True):
                result["phase"] = "discover"
                _discover(conn, spec, result)
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except BaseException as e:  # noqa: BLE001 — every failure must be reported, not crash silently
        text, chain = _describe(e)
        result["error"] = text
        result["error_chain"] = chain
    _emit(result)


if __name__ == "__main__":
    main()
