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

--op-map values are "<section>><field label>" (empty section = fields outside any section).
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


def op_props(item: str, mapping: dict) -> dict:
    from src import op_mapping
    fields = op_mapping.fetch_items([item])[item]
    props = {}
    for prop, ref in mapping.items():
        section, _, label = ref.partition(">")
        hits = [f.value for f in fields if f.section == section and f.label.lower() == label.lower()]
        if len(hits) != 1:
            raise RuntimeError(f"{prop}: expected one field '{ref}' in '{item}', found {len(hits)}")
        props[prop] = hits[0]
    return props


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
    ap.add_argument("--dir", required=True)
    ap.add_argument("--max-rows", type=int, default=500)
    ap.add_argument("--dry-run", action="store_true", help="skip 1Password and connecting")
    a = ap.parse_args()

    os.makedirs(a.dir, exist_ok=True)
    status = os.path.join(a.dir, "_status.json")

    def set_status(**kw):
        with open(status, "w") as f:
            json.dump(kw, f)

    props = json.loads(a.props)
    if a.dry_run:
        set_status(state="dry-run ok")
        print("dry-run ok")
        return
    if a.op_item:
        props.update(op_props(a.op_item, json.loads(a.op_map)))

    import jpype
    jpype.startJVM(classpath=[a.jar], convertStrings=True)
    jp = jpype.JClass("java.util.Properties")()
    for k, v in props.items():
        jp.setProperty(str(k), str(v))
    conn = jpype.JClass(a.driver_class)().connect("jdbc:" + a.url_prefix.rstrip(":") + ":", jp)
    del props, jp
    set_status(state="ready", pid=os.getpid())
    print("ready", flush=True)

    while True:
        names = sorted(os.listdir(a.dir))
        if "stop" in names:
            conn.close()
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
            try:
                if ext == ".sql":
                    res = run_sql(conn, body, a.max_rows)
                else:
                    out: list = []
                    exec(body, {"conn": conn, "out": out})
                    res = {"out": out}
            except Exception:
                res = {"error": traceback.format_exc()[-1500:]}
            res["ms"] = int((time.time() - t0) * 1000)
            tmp = os.path.join(a.dir, base + ".json.tmp")
            with open(tmp, "w") as f:
                json.dump(res, f, indent=1, default=str)
            os.replace(tmp, os.path.join(a.dir, base + ".json"))
            print(f"done {name} ({res['ms']} ms)", flush=True)
        time.sleep(0.3)


if __name__ == "__main__":
    main()
