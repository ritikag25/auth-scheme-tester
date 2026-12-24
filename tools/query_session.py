"""Long-lived JDBC query session: one 1Password fetch, one connection, many queries.

Start it once in the background, then drop work files into the session folder:
  <name>.sql  -> runs the query, writes <name>.json (columns, types, rows; SQL NULL = null)
  <name>.py   -> runs the snippet with `conn` (java.sql.Connection) and `out` (list to
                 append results to) in scope, writes <name>.json
  stop        -> closes the connection and exits

Example:
  python tools/query_session.py --jar "...\\cdata.jdbc.sageintacct.jar" ^
      --driver-class cdata.jdbc.sageintacct.SageIntacctDriver --url-prefix sageintacct ^
      --props "{\\"AuthScheme\\":\\"Basic\\",\\"Schema\\":\\"SageIntacct\\"}" ^
      --op-item "Sage Intacct" ^
      --op-map "{\\"User\\":\\">username\\",\\"Password\\":\\">password\\",\\"CompanyID\\":\\">Company ID\\"}" ^
      --dir C:\\temp\\session

--op-map values are "<section>><field label>" (empty section = fields outside any section;
keys from the item's notes count as fields). A list of refs (`{"APIKey": [">API Key",
">API Key 2"]}`) opens one connection per value and runs every query on each; results are
then keyed by the ref ("by_conn"). A `.py` snippet gets `conns` ({ref: connection}) too.
--props / --op-map accept @file (use it for JSON holding Windows paths). With several
connections a Logfile gets the connection number before its extension.
Credential values are never printed or written to result files.
"""
import argparse
import json
import os
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _refs(mapping: dict) -> dict[str, list[str]]:
    out = {}
    for prop, ref in mapping.items():
        refs = ref if isinstance(ref, list) else [ref]
        if not refs or not all(isinstance(r, str) and ">" in r for r in refs):
            raise ValueError(f"--op-map {prop}: expected '<section>><label>' or a list of them")
        out[prop] = refs
    return out


def op_props(item: str, mapping: dict) -> list[tuple[str, dict]]:
    """[(label, props)] — one entry per combination of candidate refs."""
    import itertools
    from src import op_mapping
    fields = op_mapping.fetch_items([item])[item]
    refs = _refs(mapping)

    def value(prop, ref):
        section, _, label = ref.partition(">")
        hits = [f.value for f in fields if f.section == section and f.label.lower() == label.lower()]
        if len(hits) != 1:
            raise RuntimeError(f"{prop}: expected one field '{ref}' in '{item}', found {len(hits)}")
        return hits[0]

    props = list(refs)
    combos, seen = [], set()
    for choice in itertools.product(*(refs[p] for p in props)):
        vals = {p: value(p, r) for p, r in zip(props, choice)}
        key = tuple(sorted(vals.items()))
        if key in seen:                      # two refs with the same value: one connection
            continue
        seen.add(key)
        label = " + ".join(r.partition(">")[2] for p, r in zip(props, choice) if len(refs[p]) > 1)
        combos.append((label or "default", vals))
    return combos


def _json_arg(text: str):
    if text.startswith("@"):
        with open(text[1:], encoding="utf-8-sig") as f:
            return json.load(f)
    return json.loads(text)


def run_sql(conn, sql: str, max_rows: int) -> dict:
    st = conn.createStatement()
    try:
        if not st.execute(sql):
            return {"update_count": int(st.getUpdateCount())}
        rs = st.getResultSet()
        md = rs.getMetaData()
        n = md.getColumnCount()
        cols = [{"name": str(md.getColumnLabel(i)), "type": str(md.getColumnTypeName(i)),
                 "java_type": int(md.getColumnType(i))} for i in range(1, n + 1)]
        rows = []
        while rs.next() and len(rows) < max_rows:
            rows.append([None if rs.getString(i) is None else str(rs.getString(i)) for i in range(1, n + 1)])
        return {"columns": cols, "rows": rows}
    finally:
        st.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jar", required=True)
    ap.add_argument("--driver-class", required=True)
    ap.add_argument("--url-prefix", required=True)
    ap.add_argument("--props", default="{}", help="non-secret connection properties (JSON)")
    ap.add_argument("--op-item", default="")
    ap.add_argument("--op-map", default="{}", help='{"Prop": "<section>><label>"}')
    ap.add_argument("--access-token-from", default="",
                    help="plain CData OAuth cache file: send its access token as OAuthAccessToken "
                         "with InitiateOAuth=OFF (memory only; no sign-in, no client id/secret)")
    ap.add_argument("--dir", required=True)
    ap.add_argument("--max-rows", type=int, default=500)
    ap.add_argument("--dry-run", action="store_true", help="skip 1Password and connecting")
    a = ap.parse_args()

    os.makedirs(a.dir, exist_ok=True)
    status = os.path.join(a.dir, "_status.json")

    def set_status(**kw):
        with open(status, "w") as f:
            json.dump(kw, f)

    props = _json_arg(a.props)
    op_map = _json_arg(a.op_map)
    _refs(op_map)                            # validate before any 1Password call
    if a.access_token_from:
        from src.jdbc_tester import _read_access_token
        token = _read_access_token(a.access_token_from)
        if not token:
            raise SystemExit(f"No access token in {a.access_token_from} (missing or encrypted)")
        props.update({"OAuthAccessToken": token, "InitiateOAuth": "OFF"})
        props.pop("OAuthSettingsLocation", None)
        del token
    if a.dry_run:
        set_status(state="dry-run ok")
        print("dry-run ok")
        return
    combos = op_props(a.op_item, op_map) if a.op_item else [("default", {})]

    import jpype
    jpype.startJVM(classpath=[a.jar], convertStrings=True)
    conns, failed = {}, {}
    for i, (label, creds) in enumerate(combos, 1):
        jp = jpype.JClass("java.util.Properties")()
        for k, v in {**props, **creds}.items():
            if k.lower() == "logfile" and len(combos) > 1:
                root, ext = os.path.splitext(str(v))
                v = f"{root}_{i}{ext}"
            jp.setProperty(str(k), str(v))
        try:
            conns[label] = jpype.JClass(a.driver_class)().connect(
                "jdbc:" + a.url_prefix.rstrip(":") + ":", jp)
        except Exception as e:               # noqa: BLE001
            failed[label] = str(e)[:300]
        del jp
    del props, combos
    if not conns:
        set_status(state="failed", errors=failed)
        print("failed", failed, flush=True)
        return
    conn = next(iter(conns.values()))
    set_status(state="ready", pid=os.getpid(), connections=list(conns), failed=failed)
    print("ready", list(conns), flush=True)

    while True:
        names = sorted(os.listdir(a.dir))
        if "stop" in names:
            for c in conns.values():
                c.close()
            os.remove(os.path.join(a.dir, "stop"))
            set_status(state="stopped")
            print("stopped", flush=True)
            return
        for name in names:
            base, ext = os.path.splitext(name)
            if ext not in (".sql", ".py"):
                continue
            path = os.path.join(a.dir, name)
            with open(path) as f:
                body = f.read()
            os.remove(path)
            t0 = time.time()
            def one(c):
                try:
                    if ext == ".sql":
                        return run_sql(c, body, a.max_rows)
                    out: list = []
                    exec(body, {"conn": c, "conns": conns, "out": out})
                    return {"out": out}
                except Exception:
                    return {"error": traceback.format_exc()[-1500:]}
            if len(conns) == 1 or ext == ".py":
                res = one(conn)
            else:
                res = {"by_conn": {label: one(c) for label, c in conns.items()}}
            res["ms"] = int((time.time() - t0) * 1000)
            tmp = os.path.join(a.dir, base + ".json.tmp")
            with open(tmp, "w") as f:
                json.dump(res, f, indent=1, default=str)
            os.replace(tmp, os.path.join(a.dir, base + ".json"))
            print(f"done {name} ({res['ms']} ms)", flush=True)
        time.sleep(0.3)


if __name__ == "__main__":
    main()
