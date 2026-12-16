"""
JAR Inspector — extracts auth schemes and connection properties from a CData JDBC driver JAR.

Strategy (in order of preference):
  1. Connect with a test/minimal URL and query sys_connectionprops system table
  2. Use Driver.getPropertyInfo() via JPype without a real connection
  3. Fall back to the bundled config/auth_schemes.json for well-known drivers

The sys_connectionprops approach is the most complete because CData drivers expose
all valid AuthScheme values and property metadata through that table.
"""
from __future__ import annotations
import json
import logging
import os
import re
import uuid
from pathlib import Path
from typing import Any

from .models import AuthSchemeInfo, ConnectionProperty, DriverInfo

logger = logging.getLogger(__name__)

# Properties we NEVER include in mutation tests — these are infrastructure/logging only
EXCLUDED_FROM_MUTATIONS = frozenset({
    "LogFile", "Verbosity", "LogModules", "LogMaxFileSize", "LogMaxFiles",
    "ProxyServer", "ProxyPort", "ProxyUser", "ProxyPassword", "ProxySSLType",
    "ProxyExceptions", "ProxyAutoDetect",
    "SSLServerCert", "SSLClientCert", "SSLClientCertType", "SSLClientCertPassword",
    "SSLClientCertSubject", "UseSystemTrustStore",
    "ConnectTimeout", "Timeout", "MaxRows", "BatchSize",
    "RTK", "LicenseKey", "OEMKEY",
    "Other", "CacheLocation", "CacheTolerance",
    "TypeDetectionScheme", "ReportMetadataExceptions",
})

# Properties always required regardless of scheme (structural, not auth)
ALWAYS_INCLUDE = {"InitiateOAuth", "AuthScheme"}

# sys_connection_props categories that hold credentials (Authentication, OAuth, SSO,
# JWT OAuth, Kerberos, AWS Authentication, Azure Authentication…) — and ones that don't,
# even though they contain passwords (a proxy password tests the proxy, not the source).
_AUTH_CATEGORY = re.compile(r"auth|sso|jwt|kerberos|credential|token|saml", re.I)
_NON_AUTH_CATEGORY = re.compile(r"proxy|firewall|ssl|logging|caching", re.I)


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def apply_prop_meta(driver_info: DriverInfo, rows: list[dict]) -> None:
    """Record category, sensitivity and the AuthSchemes each property applies to
    (Hierarchy 'AuthScheme=Basic,Okta') from sys_connection_props rows."""
    for row in rows:
        r = {str(k).lower(): ("" if v is None else str(v)) for k, v in row.items()}
        name = r.get("propertyname") or r.get("name", "")
        if not name:
            continue
        schemes: list[str] = []
        for part in re.split(r"[;|]", r.get("hierarchy", "")):
            key, _, vals = part.partition("=")
            if key.strip().lower() == "authscheme":
                schemes += [v.strip() for v in vals.split(",") if v.strip()]
        sens = r.get("sensitivity", "").upper()
        driver_info.prop_meta[_norm(name)] = {
            "name": name, "category": r.get("category", ""), "sensitivity": sens, "schemes": schemes,
            "type": r.get("type", "").lower(),
        }
        if sens in ("SENSITIVE", "PASSWORD") and name not in driver_info.secret_props:
            driver_info.secret_props.append(name)


def is_credential_for(driver_info: DriverInfo, prop: str, scheme: str) -> bool | None:
    """Whether the driver's own metadata marks `prop` as a credential of `scheme`.
    None when the driver gave no metadata for it (caller falls back to name rules)."""
    m = driver_info.prop_meta.get(_norm(prop))
    if m is None:
        return None
    if m["schemes"] and scheme.lower() not in {s.lower() for s in m["schemes"]}:
        return False
    cat = m["category"] or ""
    if _NON_AUTH_CATEGORY.search(cat) or m.get("type") in ("bool", "boolean"):
        return False            # on/off switches (UseSSO…) are settings, not credentials
    return bool(_AUTH_CATEGORY.search(cat)) or m["sensitivity"] in ("SENSITIVE", "PASSWORD")


def read_jar_metadata(jar_path: str) -> tuple[str, str]:
    """(driver_class, version) from META-INF/services/java.sql.Driver and the manifest.

    Every CData JDBC JAR declares both, so this works for any driver without
    guessing class names from the file name.
    """
    import zipfile
    driver_class, version = "", ""
    with zipfile.ZipFile(jar_path) as z:
        names = set(z.namelist())
        if "META-INF/services/java.sql.Driver" in names:
            lines = z.read("META-INF/services/java.sql.Driver").decode("utf-8", "replace").splitlines()
            driver_class = next((l.strip() for l in lines if l.strip() and not l.startswith("#")), "")
        if "META-INF/MANIFEST.MF" in names:
            for line in z.read("META-INF/MANIFEST.MF").decode("utf-8", "replace").splitlines():
                if line.startswith("Implementation-Version:"):
                    version = line.split(":", 1)[1].strip()
                    break
    return driver_class, version


class JarInspector:
    def __init__(self, config_dir: str | Path = "config"):
        self.config_dir = Path(config_dir)
        self._jpype_started = False
        self._bundled_schemes: dict[str, Any] = {}
        self._load_bundled_config()

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def inspect(
        self,
        jar_path: str,
        driver_class: str,
        jdbc_url_prefix: str,
        test_connection_props: dict[str, str] | None = None,
    ) -> DriverInfo:
        """
        Primary entry point. Returns a DriverInfo with:
        - supported_schemes: list of AuthScheme names
        - all_properties: full ConnectionProperty list
        - catalogs / schemas: if discoverable with test_connection_props

        test_connection_props: optional minimal creds for connecting to query sys tables.
        If None, falls back to getPropertyInfo() or bundled config.
        """
        jar_path = str(Path(jar_path).resolve())
        driver_id = str(uuid.uuid4())[:8]

        driver_info = DriverInfo(
            driver_class=driver_class,
            jdbc_url_prefix=jdbc_url_prefix.rstrip(":"),
            jar_path=jar_path,
            driver_id=driver_id,
            driver_version=read_jar_metadata(jar_path)[1],
        )

        # Try sys_connectionprops query first (most complete)
        if test_connection_props:
            try:
                self._inspect_via_sys_tables(driver_info, test_connection_props)
                logger.info(
                    f"Inspected via sys_connectionprops: "
                    f"{len(driver_info.supported_schemes)} schemes found"
                )
                self._apply_driver_override(driver_info)
                return driver_info
            except Exception as e:
                logger.warning(f"sys_connectionprops inspection failed: {e}, trying JPype")

        # Try JPype getPropertyInfo()
        try:
            self._inspect_via_jpype(driver_info)
            logger.info(
                f"Inspected via JPype getPropertyInfo: "
                f"{len(driver_info.supported_schemes)} schemes found"
            )
            self._apply_driver_override(driver_info)
            return driver_info
        except Exception as e:
            logger.warning(f"JPype inspection failed: {e}, using bundled config")

        # Fall back to bundled config
        self._inspect_via_bundled_config(driver_info)
        logger.info(
            f"Used bundled config: {len(driver_info.supported_schemes)} schemes found"
        )
        self._apply_driver_override(driver_info)
        return driver_info

    def inspect_edition(self, edition: str, target: str, timeout_s: int = 120,
                        connect_props: dict[str, str] | None = None) -> DriverInfo:
        """ODBC / ADO.NET / Python: read sys_connection_props in a worker process.

        Sources, in order: the driver itself without credentials (OAuth not started);
        the same product's JDBC driver if installed (same engine, same property names);
        the driver with connect_props (needed by database drivers that log in on connect)."""
        from . import editions
        from .jdbc_tester import _run_worker

        edition = editions.normalize_edition(edition)
        name = editions.slug(edition, target)
        driver_info = DriverInfo(
            driver_class=f"cdata.{edition}.{name}.{name}",
            jdbc_url_prefix=f"{edition}-{name}",
            jar_path="",
            driver_id=str(uuid.uuid4())[:8],
            edition=edition,
            target=target,
        )
        spec = {"edition": edition, "target": target, "mode": "inspect", "props": {"InitiateOAuth": "OFF"}}
        out = _run_worker(spec, timeout_s)
        if not out.get("properties") and "keyword not supported" in (out.get("error") or "").lower():
            out = _run_worker({**spec, "props": {}}, timeout_s)     # ADO.NET: driver has no OAuth
        first_error = out.get("error") or "no properties returned"
        if not out.get("properties") and connect_props:
            out = _run_worker({**spec, "props": dict(connect_props)}, timeout_s)
        if out.get("properties"):
            driver_info.driver_version = out.get("driver_version", "") or editions.file_version(edition, target)
            driver_info.metadata_source = f"{edition} driver (sys_connection_props)"
            self._apply_connection_props(driver_info, out["properties"])
        else:
            jar = editions.resolve(editions.product_name(edition, target), "jdbc")
            if not jar:
                raise RuntimeError(
                    f"Could not read driver metadata without credentials ({first_error}). "
                    "Install the same product's JDBC driver, or pass a connection string so the "
                    "driver can be inspected while connected.")
            ref = self.inspect(jar_path=jar, driver_class=read_jar_metadata(jar)[0],
                               jdbc_url_prefix=read_jar_metadata(jar)[0].split(".")[2])
            driver_info.all_properties = ref.all_properties
            driver_info.supported_schemes = ref.supported_schemes
            driver_info.default_scheme = ref.default_scheme
            driver_info.metadata_source = f"JDBC driver {Path(jar).parent.parent.name} (same engine)"
            # Version of the edition under test: ask the driver (needs no login for most).
            driver_info.driver_version = editions.file_version(edition, target)
            return driver_info     # override already applied by inspect()
        self._apply_driver_override(driver_info)
        return driver_info

    @staticmethod
    def _apply_connection_props(driver_info: DriverInfo, rows: list[dict]) -> None:
        """Fill properties, schemes, default scheme and secret props from sys_connection_props rows."""
        apply_prop_meta(driver_info, rows)
        props: list[ConnectionProperty] = []
        for row in rows:
            r = {str(k).lower(): ("" if v is None else str(v)) for k, v in row.items()}
            name = r.get("propertyname") or r.get("name", "")
            if not name:
                continue
            values = [v.strip() for v in r.get("values", "").split(",") if v.strip()]
            if name.lower() == "authscheme":
                driver_info.supported_schemes = values
                driver_info.default_scheme = r.get("default", "")
            if r.get("sensitivity", "").upper() in ("SENSITIVE", "PASSWORD"):
                driver_info.secret_props.append(name)
            if name in EXCLUDED_FROM_MUTATIONS:
                continue
            if r.get("visible", "").lower() == "false":
                continue        # hidden legacy alias (e.g. Username for User); JDBC doesn't list these
            props.append(ConnectionProperty(
                name=name,
                description=r.get("shortdescription", ""),
                data_type=r.get("type", "string"),
                required=r.get("required", "").lower() in ("true", "1", "yes"),
                default_value=r.get("default") or None,
                valid_values=values,
            ))
        driver_info.all_properties = props
        if not driver_info.supported_schemes:
            driver_info.supported_schemes = ["Default"]     # driver has no AuthScheme property

    def get_required_properties(
        self, driver_info: DriverInfo, scheme: str
    ) -> list[str]:
        """Return required property names for a given auth scheme, excluding infra fields."""
        required = []
        for prop in driver_info.all_properties:
            if prop.name in EXCLUDED_FROM_MUTATIONS:
                continue
            if prop.required:
                if not prop.applies_to_schemes or scheme in prop.applies_to_schemes:
                    required.append(prop.name)
        return required

    def get_scheme_props(self, driver_info: DriverInfo, scheme: str) -> list[str] | None:
        """Credential props known to belong to a scheme, or None when unknown.

        Sources, most specific first: config/drivers/<driver>.json (per-scheme
        annotations), then config/auth_schemes.json. getPropertyInfo() is not
        used: it flags the same props as required for every scheme.
        """
        configured = self._driver_cfg(driver_info).get("scheme_props", {})
        for name, props in configured.items():
            if name.lower() == scheme.lower():
                return list(props)
        annotated = [p for p in driver_info.all_properties if p.applies_to_schemes]
        if annotated:
            names = [p.name for p in annotated if scheme in p.applies_to_schemes]
            if names:
                return names
        generic = generic_scheme_props(scheme, [p.name for p in driver_info.all_properties])
        if generic is not None:
            return generic
        for name, data in self._bundled_schemes.get("schemes", {}).items():
            if name.lower() == scheme.lower():
                return data.get("required_properties", []) + data.get("optional_properties", [])
        return None

    def _driver_cfg(self, driver_info: DriverInfo) -> dict:
        path = self.config_dir / "drivers" / f"{_driver_name(driver_info)}.json"
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def get_op_sections(self, driver_info: DriverInfo) -> dict[str, str]:
        """Default 1Password sections per scheme from config/drivers/<driver>.json "op_sections"."""
        path = self.config_dir / "drivers" / f"{_driver_name(driver_info)}.json"
        try:
            with open(path, encoding="utf-8") as f:
                return dict(json.load(f).get("op_sections", {}))
        except Exception:
            return {}

    def get_scheme_defaults(self, driver_info: DriverInfo) -> dict[str, dict[str, str]]:
        """Per-scheme non-credential props from config/drivers/<driver>.json
        "scheme_defaults" (e.g. Workday: Basic → ConnectionType=SOAP).
        Returned in base_props_by_scheme shape: {"*": {...}, scheme: {...}}."""
        path = self.config_dir / "drivers" / f"{_driver_name(driver_info)}.json"
        if not path.exists():
            return {}
        try:
            with open(path, encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception as e:
            logger.warning(f"Could not read {path}: {e}")
            return {}
        return {k: dict(v) for k, v in cfg.get("scheme_defaults", {}).items() if isinstance(v, dict)}

    def get_optional_properties(
        self, driver_info: DriverInfo, scheme: str
    ) -> list[str]:
        """Return optional (non-required) property names for a scheme."""
        optional = []
        for prop in driver_info.all_properties:
            if prop.name in EXCLUDED_FROM_MUTATIONS:
                continue
            if not prop.required:
                if not prop.applies_to_schemes or scheme in prop.applies_to_schemes:
                    optional.append(prop.name)
        return optional

    # ------------------------------------------------------------------ #
    # Inspection strategies
    # ------------------------------------------------------------------ #

    def _inspect_via_sys_tables(
        self, driver_info: DriverInfo, test_props: dict[str, str]
    ) -> None:
        """Connect and query sys_connectionprops to get full property metadata."""
        import jpype
        import jpype.imports

        self._start_jvm(driver_info.jar_path)
        from java.util import Properties

        java_props = Properties()
        for k, v in test_props.items():
            java_props.setProperty(k, v)

        driver = self._load_driver(driver_info)
        conn = driver.connect(f"jdbc:{driver_info.jdbc_url_prefix}:", java_props)
        if conn is None:
            raise RuntimeError(f"Driver rejected URL prefix 'jdbc:{driver_info.jdbc_url_prefix}:'")
        try:
            self._query_sys_connectionprops(conn, driver_info)
            self._query_catalogs_schemas(conn, driver_info)
        finally:
            conn.close()

    def _query_sys_connectionprops(self, conn, driver_info: DriverInfo) -> None:
        stmt = conn.createStatement()
        rs = stmt.executeQuery("SELECT * FROM sys_connectionprops")
        md = rs.getMetaData()
        cols = [md.getColumnName(i + 1).lower() for i in range(md.getColumnCount())]

        schemes_seen: set[str] = set()
        props: list[ConnectionProperty] = []

        while rs.next():
            row = {cols[i]: str(rs.getString(i + 1) or "") for i in range(len(cols))}
            prop_name = row.get("propertyname", row.get("name", ""))
            if not prop_name or prop_name in EXCLUDED_FROM_MUTATIONS:
                continue

            # Track AuthScheme valid values
            if prop_name.lower() == "authscheme":
                valid_vals = [
                    v.strip()
                    for v in row.get("propertytype", "").split(",")
                    if v.strip()
                ]
                schemes_seen.update(valid_vals)

            prop = ConnectionProperty(
                name=prop_name,
                description=row.get("description", ""),
                data_type=row.get("datatype", "string"),
                required=row.get("required", "false").lower() in ("true", "1", "yes"),
                default_value=row.get("default", None) or None,
                valid_values=[
                    v.strip()
                    for v in row.get("propertytype", "").split(",")
                    if v.strip()
                ],
            )
            props.append(prop)

        rs.close()
        stmt.close()

        driver_info.all_properties = props
        if schemes_seen:
            driver_info.supported_schemes = sorted(schemes_seen)

    def _query_catalogs_schemas(self, conn, driver_info: DriverInfo) -> None:
        try:
            dmd = conn.getMetaData()
            rs = dmd.getCatalogs()
            while rs.next():
                cat = str(rs.getString(1) or "")
                if cat:
                    driver_info.catalogs.append(cat)
            rs.close()
        except Exception as e:
            logger.debug(f"Could not retrieve catalogs: {e}")

        try:
            dmd = conn.getMetaData()
            rs = dmd.getSchemas()
            while rs.next():
                sch = str(rs.getString(1) or "")
                if sch:
                    driver_info.schemas.append(sch)
            rs.close()
        except Exception as e:
            logger.debug(f"Could not retrieve schemas: {e}")

    def _inspect_via_jpype(self, driver_info: DriverInfo) -> None:
        """Use Driver.getPropertyInfo() without a real connection."""
        import jpype
        import jpype.imports

        self._start_jvm(driver_info.jar_path)
        from java.util import Properties

        driver = self._load_driver(driver_info)
        empty_url = f"jdbc:{driver_info.jdbc_url_prefix}:"
        empty_props = Properties()
        info_arr = driver.getPropertyInfo(empty_url, empty_props)

        props: list[ConnectionProperty] = []
        schemes_seen: set[str] = set()

        for pi in info_arr:
            name = str(pi.name).strip()
            if name in EXCLUDED_FROM_MUTATIONS:
                continue
            choices = [str(c) for c in (pi.choices or [])]
            default = str(pi.value) if pi.value is not None and str(pi.value) != "" else None
            prop = ConnectionProperty(
                name=name,
                description=str(pi.description or ""),
                required=bool(pi.required),
                default_value=default,
                valid_values=choices,
            )
            props.append(prop)
            if name.lower() == "authscheme":
                schemes_seen.update(choices)
                driver_info.default_scheme = default or ""

        driver_info.all_properties = props
        if schemes_seen:
            driver_info.supported_schemes = sorted(schemes_seen)

        # Category / sensitivity / per-scheme hierarchy: getPropertyInfo() doesn't report
        # them, but sys_connection_props does and needs no login (nothing is sent until
        # a query touches the data source).
        try:
            no_oauth = Properties()
            no_oauth.setProperty("InitiateOAuth", "OFF")
            try:
                conn = driver.connect(empty_url, no_oauth)
            except Exception:
                conn = driver.connect(empty_url, Properties())     # driver has no InitiateOAuth
            try:
                st = conn.createStatement()
                rs = st.executeQuery(
                    "SELECT PropertyName, Category, Sensitivity, Hierarchy, Type FROM sys_connection_props")
                rows = []
                while rs.next():
                    rows.append({"PropertyName": rs.getString(1), "Category": rs.getString(2),
                                 "Sensitivity": rs.getString(3), "Hierarchy": rs.getString(4),
                                 "Type": rs.getString(5)})
                st.close()
                apply_prop_meta(driver_info, rows)
            finally:
                conn.close()
        except Exception as e:
            logger.info(f"sys_connection_props not readable without login: {e}")

    def _apply_driver_override(self, driver_info: DriverInfo) -> None:
        """
        If config/drivers/<name>.json exists, replace all_properties with per-scheme
        definitions so the test generator produces the correct required-prop sets.

        The driver name is the middle segment of the driver class:
          cdata.jdbc.jira.JIRADriver  →  jira
          cdata.jdbc.sharepoint.SharePointDriver  →  sharepoint
        """
        override_path = self.config_dir / "drivers" / f"{_driver_name(driver_info)}.json"
        if not override_path.exists():
            return

        with open(override_path, encoding="utf-8") as f:
            cfg = json.load(f)

        scheme_defs = cfg.get("schemes", {})
        if not scheme_defs:
            return

        # Keep schemes that exist in both the inspected list and the override,
        # plus any override-only schemes (driver may support them even if
        # getPropertyInfo didn't enumerate them explicitly).
        inspected = set(driver_info.supported_schemes)
        override_schemes = list(scheme_defs.keys())
        # Preserve order: inspected first, then any override-only additions
        merged_schemes = [s for s in driver_info.supported_schemes if s in scheme_defs]
        merged_schemes += [s for s in override_schemes if s not in inspected]
        driver_info.supported_schemes = merged_schemes

        props: list[ConnectionProperty] = []
        seen: set[str] = set()
        for scheme_name, scheme_data in scheme_defs.items():
            for prop_name in scheme_data.get("required_properties", []):
                key = (prop_name, True)
                if key not in seen and prop_name not in EXCLUDED_FROM_MUTATIONS:
                    # Check if a prop already exists with broader scheme scope
                    existing = next((p for p in props if p.name == prop_name and prop_name in p.applies_to_schemes), None)
                    if existing:
                        existing.applies_to_schemes.append(scheme_name)
                    else:
                        props.append(ConnectionProperty(
                            name=prop_name, required=True,
                            applies_to_schemes=[scheme_name],
                        ))
                    seen.add(key)
                elif (prop_name, True) in seen:
                    # Extend existing entry's scheme list
                    for p in props:
                        if p.name == prop_name and p.required:
                            if scheme_name not in p.applies_to_schemes:
                                p.applies_to_schemes.append(scheme_name)
                            break
            for prop_name in scheme_data.get("optional_properties", []):
                key = (prop_name, False)
                if prop_name not in EXCLUDED_FROM_MUTATIONS:
                    existing = next((p for p in props if p.name == prop_name and not p.required), None)
                    if existing:
                        if scheme_name not in existing.applies_to_schemes:
                            existing.applies_to_schemes.append(scheme_name)
                    else:
                        props.append(ConnectionProperty(
                            name=prop_name, required=False,
                            applies_to_schemes=[scheme_name],
                        ))

        annotated = {p.name.lower() for p in props}
        for p in driver_info.all_properties:
            if p.name.lower() not in annotated:
                p.required = False          # per-scheme requirements come from the override
                p.applies_to_schemes = []
                props.append(p)
        driver_info.all_properties = props
        logger.info(
            f"Applied driver override from {override_path.name}: "
            f"{len(merged_schemes)} schemes, {len(props)} props"
        )

    def _inspect_via_bundled_config(self, driver_info: DriverInfo) -> None:
        """Fall back to the bundled auth_schemes.json for known drivers."""
        all_schemes = self._bundled_schemes.get("schemes", {})
        driver_info.supported_schemes = list(all_schemes.keys())

        # Build synthetic ConnectionProperty list from bundled data
        props: list[ConnectionProperty] = []
        seen_props: set[str] = set()
        for scheme_name, scheme_data in all_schemes.items():
            for prop_name in scheme_data.get("required_properties", []):
                if prop_name not in seen_props and prop_name not in EXCLUDED_FROM_MUTATIONS:
                    props.append(ConnectionProperty(
                        name=prop_name, required=True,
                        applies_to_schemes=[scheme_name]
                    ))
                    seen_props.add(prop_name)
            for prop_name in scheme_data.get("optional_properties", []):
                if prop_name not in seen_props and prop_name not in EXCLUDED_FROM_MUTATIONS:
                    props.append(ConnectionProperty(
                        name=prop_name, required=False,
                        applies_to_schemes=[scheme_name]
                    ))
                    seen_props.add(prop_name)

        driver_info.all_properties = props

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    def _start_jvm(self, jar_path: str) -> None:
        """Start the inspection JVM with NO driver on the classpath.

        Each driver is then loaded through its own URLClassLoader, so several
        drivers (or versions of one driver) can be inspected in one session.
        Tests never run in this JVM — each runs in a fresh process.
        """
        if self._jpype_started:
            return
        try:
            import jpype
            if not jpype.isJVMStarted():
                jpype.startJVM(convertStrings=True)
            self._jpype_started = True
        except ImportError:
            raise RuntimeError(
                "JPype1 is not installed. Run: pip install JPype1\n"
                "Also ensure JAVA_HOME is set to a JDK installation."
            )

    def _load_driver(self, driver_info: DriverInfo):
        import jpype
        File = jpype.JClass("java.io.File")
        URLArray = jpype.JArray(jpype.JClass("java.net.URL"))
        loader = jpype.JClass("java.net.URLClassLoader")(
            URLArray([File(driver_info.jar_path).toURI().toURL()]),
            jpype.JClass("java.lang.ClassLoader").getSystemClassLoader(),
        )
        return loader.loadClass(driver_info.driver_class).getDeclaredConstructor().newInstance()

    def _load_bundled_config(self) -> None:
        config_file = self.config_dir / "auth_schemes.json"
        if config_file.exists():
            with open(config_file) as f:
                self._bundled_schemes = json.load(f)
        else:
            self._bundled_schemes = {"schemes": {}}


_PW = ["User", "Password"]
_KERB = ["KerberosSPN", "KerberosRealm", "KerberosKDC", "KerberosKeytabFile", "User", "Password"]
_KEYS = ["AccessKey", "SecretKey", "AWSAccessKey", "AWSSecretKey"]
# Credential props of scheme names shared across CData drivers (normalised name → props).
# Filtered to the props the driver actually has; driver config files still win.
GENERIC_SCHEME_PROPS: dict[str, list[str]] = {
    **{k: _PW for k in ("basic", "password", "usridpwd", "eusridpwd", "plain", "scramsha1",
                        "scramsha256", "mongodbcr", "ldap", "crowd", "digest", "forms",
                        "userpassword", "database")},
    "oauthpassword": _PW + ["OAuthClientId", "OAuthClientSecret"],
    "kerberos": _KERB, "gssapi": _KERB,
    "ntlm": ["Domain", "User", "Password"], "negotiate": ["Domain", "User", "Password"],
    "accesskey": _KEYS, "awsrootkeys": _KEYS, "iamsecretkey": _KEYS,
    "hmac": _KEYS + ["HMACAccessKey", "HMACSecret"],
    "personalaccesstoken": ["PersonalAccessToken", "PAT", "Token", "AccessToken"],
    "pat": ["PAT", "PersonalAccessToken", "Token"],
    "apitoken": ["User", "APIToken", "Token"],
    "apikey": ["APIKey", "APISecret", "APIKeySecret", "Key"],
    "token": ["Token", "APIToken", "APIKey", "UserToken", "ApplicationToken", "AccessToken"],
    "accesstoken": ["AccessToken", "OAuthAccessToken", "Token"],
    "privatekey": ["User", "PrivateKey", "PrivateKeyPassword", "PrivateKeyType"],
    "oauthjwt": ["OAuthJWTCert", "OAuthJWTCertType", "OAuthJWTCertPassword", "OAuthJWTCertSubject",
                 "OAuthJWTIssuer", "OAuthJWTSubject", "OAuthClientId"],
}


def generic_scheme_props(scheme: str, driver_props: list[str]) -> list[str] | None:
    """Known credential props for a common scheme name, or None. A driver prop named
    exactly like the scheme (e.g. PrivateAppToken) is the credential itself."""
    import re as _re
    n = lambda x: _re.sub(r"[^a-z0-9]", "", x.lower())
    have = {n(p): p for p in driver_props}
    wanted = list(GENERIC_SCHEME_PROPS.get(n(scheme), []))
    if n(scheme) in have and not wanted:
        wanted = [have[n(scheme)]]
    found = [have[n(p)] for p in wanted if n(p) in have]
    if not [p for p in found if n(p) != "user"]:
        return None
    return list(dict.fromkeys(found))


def _driver_name(driver_info: DriverInfo) -> str:
    """cdata.jdbc.workday.WorkdayDriver → workday"""
    parts = driver_info.driver_class.lower().split(".")
    return parts[2] if len(parts) >= 3 else ""
