"""
Connection backends for every CData edition: JDBC, ODBC, ADO.NET and Python.

CData drivers share one engine across editions: the same connection property names,
the same SQL dialect and the same sys_ tables. So the tester only needs a thin layer
that opens a connection and runs a query; mapping, test generation, verdicts and bug
detection are edition-independent.

Used inside the per-case worker process (src/case_worker.py). Each case gets a fresh
process, so a JVM / CLR / ODBC driver never carries a token from one case to the next.

Driver spec fields:
  edition      jdbc | odbc | adonet | python
  jdbc:        jar_path, driver_class, url_prefix
  odbc:        target = ODBC driver name, e.g. "CData ODBC Driver for Salesforce"
  adonet:      target = path to System.Data.CData.<Product>.dll
  python:      target = module name, e.g. "cdata.salesforce"
"""
from __future__ import annotations

EDITIONS = ("jdbc", "odbc", "adonet", "python")


# ------------------------------------------------------------------ #
# Connection strings
# ------------------------------------------------------------------ #

def odbc_conn_string(driver_name: str, props: dict) -> str:
    """ODBC: every value in {braces} (a '}' is doubled), so ';' and '=' are safe."""
    parts = ["DRIVER={" + driver_name.replace("}", "}}") + "}"]
    for k, v in props.items():
        if v is None or v == "":
            continue
        parts.append(f"{k}={{{str(v).replace('}', '}}')}}}")
    return ";".join(parts) + ";"


def ado_conn_string(props: dict) -> str:
    """ADO.NET-style (also used by the Python connectors): quote when needed, "" escapes "."""
    parts = []
    for k, v in props.items():
        if v is None or v == "":
            continue
        s = str(v)
        if any(c in s for c in ';="\'') or s != s.strip():
            s = '"' + s.replace('"', '""') + '"'
        parts.append(f"{k}={s}")
    return ";".join(parts)


# ------------------------------------------------------------------ #
# Errors: Java cause chain, .NET InnerException chain, Python __cause__
# ------------------------------------------------------------------ #

def describe(exc) -> tuple[str, list[dict]]:
    chain, cur, seen = [], exc, 0
    while cur is not None and seen < 6:
        seen += 1
        cls, msg, nxt = _one(cur)
        if msg.strip().lower() in ("none", "null"):
            msg = ""
        chain.append({"class": cls, "message": msg})
        if nxt is None or nxt is cur:
            break
        cur = nxt
    text = " | caused by: ".join(
        f"{c['class']}: {c['message']}" if c["message"] else c["class"] for c in chain)
    return text, chain


def _one(e):
    # Java (JPype)
    try:
        cls = str(e.getClass().getName())
        m = e.getMessage()
        return cls, "" if m is None else str(m), e.getCause()
    except Exception:
        pass
    # .NET (pythonnet)
    try:
        cls = str(e.GetType().FullName)
        return cls, str(e.Message or ""), e.InnerException
    except Exception:
        pass
    # pyodbc / Python
    cls = f"{type(e).__module__}.{type(e).__name__}".replace("builtins.", "")
    if type(e).__module__ == "pyodbc" and len(getattr(e, "args", ())) >= 2:
        msg = str(e.args[1])
    else:
        msg = str(e)
    return cls, msg, e.__cause__ or e.__context__


# ------------------------------------------------------------------ #
# Connections
# ------------------------------------------------------------------ #

class Conn:
    def query(self, sql: str, fetch_all: bool = False) -> tuple[list[str], list[tuple]]:
        """Run sql; return (column names, rows). Reads at least one row so drivers that
        defer the API call until the first fetch still surface their errors."""
        raise NotImplementedError

    def version(self) -> str:
        return ""

    def close(self) -> None:
        pass


class JdbcConn(Conn):
    def __init__(self, spec: dict, props: dict):
        import jpype
        jpype.startJVM(classpath=[spec["jar_path"]], convertStrings=True)
        Properties = jpype.JClass("java.util.Properties")
        driver = jpype.JClass(spec["driver_class"])()
        # Properties, not a URL: values with ';' or '=' can't break or inject.
        jp = Properties()
        for k, v in props.items():
            if v is not None and v != "":
                jp.setProperty(str(k), str(v))
        url = "jdbc:" + spec["url_prefix"].rstrip(":") + ":"
        self.c = driver.connect(url, jp)
        if self.c is None:
            raise RuntimeError(f"Driver rejected URL prefix '{url}'")

    def query(self, sql, fetch_all=False):
        stmt = self.c.createStatement()
        try:
            if not stmt.execute(sql):
                return [], []
            rs = stmt.getResultSet()
            md = rs.getMetaData()
            n = md.getColumnCount()
            cols = [str(md.getColumnLabel(i + 1)) for i in range(n)]
            rows = []
            while rs.next():
                rows.append(tuple(None if rs.getString(i + 1) is None else str(rs.getString(i + 1))
                                  for i in range(n)))
                if not fetch_all:
                    break
            rs.close()
            return cols, rows
        finally:
            stmt.close()

    def version(self):
        try:
            return str(self.c.getMetaData().getDriverVersion())
        except Exception:
            return ""

    def close(self):
        self.c.close()


class OdbcConn(Conn):
    def __init__(self, spec: dict, props: dict):
        import pyodbc
        self.pyodbc = pyodbc
        self.c = pyodbc.connect(odbc_conn_string(spec["target"], props), autocommit=True)

    def query(self, sql, fetch_all=False):
        cur = self.c.cursor()
        try:
            cur.execute(sql)
            if cur.description is None:
                return [], []
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall() if fetch_all else [r for r in [cur.fetchone()] if r is not None]
            return cols, [tuple(None if x is None else str(x) for x in r) for r in rows]
        finally:
            cur.close()

    def version(self):
        try:
            return str(self.c.getinfo(self.pyodbc.SQL_DRIVER_VER))
        except Exception:
            return ""

    def close(self):
        self.c.close()


class AdoNetConn(Conn):
    def __init__(self, spec: dict, props: dict):
        import clr  # noqa: F401  (pythonnet: loads the .NET runtime)
        import System
        from System.Reflection import Assembly
        self.asm = Assembly.LoadFrom(spec["target"])
        base = System.Data.Common.DbConnection
        types = [t for t in self.asm.GetExportedTypes()
                 if t.Name.endswith("Connection") and t.IsSubclassOf(base)]
        if not types:
            raise RuntimeError(f"No DbConnection type in {spec['target']}")
        self.c = System.Activator.CreateInstance(types[0], System.String(ado_conn_string(props)))
        self.c.Open()

    def query(self, sql, fetch_all=False):
        cmd = self.c.CreateCommand()
        cmd.CommandText = sql
        reader = cmd.ExecuteReader()
        try:
            cols = [str(reader.GetName(i)) for i in range(reader.FieldCount)]
            rows = []
            while reader.Read():
                rows.append(tuple(None if reader.IsDBNull(i) else str(reader.GetValue(i))
                                  for i in range(len(cols))))
                if not fetch_all:
                    break
            return cols, rows
        finally:
            reader.Close()

    def version(self):
        try:
            from System.Diagnostics import FileVersionInfo
            return str(FileVersionInfo.GetVersionInfo(self.asm.Location).FileVersion)
        except Exception:
            return str(self.asm.GetName().Version)

    def close(self):
        self.c.Close()


class PythonConn(Conn):
    def __init__(self, spec: dict, props: dict):
        import importlib
        self.mod = importlib.import_module(spec["target"])
        self.c = self.mod.connect(ado_conn_string(props))

    def query(self, sql, fetch_all=False):
        cur = self.c.cursor()
        try:
            cur.execute(sql)
            if not cur.description:
                return [], []
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall() if fetch_all else [r for r in [cur.fetchone()] if r is not None]
            return cols, [tuple(None if x is None else str(x) for x in r) for r in rows]
        finally:
            try:
                cur.close()
            except Exception:
                pass

    def version(self):
        return str(getattr(self.mod, "__version__", "") or "")

    def close(self):
        self.c.close()


_BACKENDS = {"jdbc": JdbcConn, "odbc": OdbcConn, "adonet": AdoNetConn, "python": PythonConn}


def connect(spec: dict, props: dict) -> Conn:
    edition = (spec.get("edition") or "jdbc").lower()
    if edition not in _BACKENDS:
        raise ValueError(f"Unknown edition '{edition}'. Use one of {EDITIONS}.")
    return _BACKENDS[edition](spec, props)


def display_string(edition: str, spec: dict, props: dict) -> str:
    """Human-readable connection string (caller masks secrets first)."""
    edition = (edition or "jdbc").lower()
    if edition == "jdbc":
        body = ";".join(f"{k}={v}" for k, v in props.items() if v not in (None, ""))
        return f"jdbc:{spec.get('url_prefix', '').rstrip(':')}:{body};"
    if edition == "odbc":
        return odbc_conn_string(spec.get("target", ""), props)
    return ado_conn_string(props)
