import unittest
from pathlib import Path

from src import backends, editions
from src.jar_inspector import JarInspector
from src.models import DriverInfo


class ConnStringTests(unittest.TestCase):
    def test_odbc_braces_protect_separators(self):
        s = backends.odbc_conn_string("CData ODBC Driver for X", {"User": "u", "Password": "a;b=c}d", "Empty": ""})
        self.assertEqual(s, "DRIVER={CData ODBC Driver for X};User={u};Password={a;b=c}}d};")

    def test_ado_quotes_only_when_needed(self):
        s = backends.ado_conn_string({"User": "u", "Password": 'p;"q'})
        self.assertEqual(s, 'User=u;Password="p;""q"')


class EditionDetectTests(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(editions.detect(r"C:\x\cdata.jdbc.jira.jar")[0], "jdbc")
        self.assertEqual(editions.detect(r"C:\x\System.Data.CData.Jira.dll")[0], "adonet")
        self.assertEqual(editions.detect("CData ODBC Driver for Jira")[0], "odbc")
        with self.assertRaises(ValueError):            # Python edition is turned off
            editions.detect("cdata.jira")
        with self.assertRaises(ValueError):
            editions.detect("Jira")

    def test_slug_matches_jdbc_config_name(self):
        self.assertEqual(editions.slug("odbc", "CData ODBC Driver for Sage Intacct"), "sageintacct")
        self.assertEqual(editions.slug("adonet", r"C:\p\System.Data.CData.SageIntacct.dll"), "sageintacct")
        self.assertEqual(editions.slug("python", "cdata.sageintacct"), "sageintacct")

    def test_edition_aliases(self):
        self.assertEqual(editions.normalize_edition("ADO.NET"), "adonet")
        with self.assertRaises(ValueError):
            editions.normalize_edition("Python")


class ConnectionPropsTests(unittest.TestCase):
    def test_schemes_secrets_and_hidden_aliases(self):
        d = DriverInfo(driver_class="cdata.odbc.x.x", jdbc_url_prefix="odbc-x", jar_path="")
        JarInspector._apply_connection_props(d, [
            {"PropertyName": "AuthScheme", "Values": "Basic,OAuth", "Default": "Basic", "Visible": "True"},
            {"PropertyName": "User", "Visible": "True"},
            {"PropertyName": "Username", "Visible": "False"},
            {"PropertyName": "Password", "Sensitivity": "PASSWORD", "Visible": "True"},
        ])
        self.assertEqual(d.supported_schemes, ["Basic", "OAuth"])
        self.assertEqual(d.default_scheme, "Basic")
        self.assertIn("Password", d.secret_props)
        self.assertNotIn("Username", [p.name for p in d.all_properties])

    def test_no_authscheme_gives_default_scheme(self):
        d = DriverInfo(driver_class="cdata.odbc.x.x", jdbc_url_prefix="odbc-x", jar_path="")
        JarInspector._apply_connection_props(d, [{"PropertyName": "User"}])
        self.assertEqual(d.supported_schemes, ["Default"])


class WheelPickTests(unittest.TestCase):
    def test_abi3_and_exact(self):
        import mcp_server
        names = ["c-26.0-cp310-abi3-win_amd64.whl", "c-26.0-cp312-cp312-win_amd64.whl",
                 "c-26.0-cp310-abi3-macosx_11_0_arm64.whl"]
        self.assertEqual(mcp_server.pick_wheel(names, (3, 13), "win_amd64"), names[0])
        self.assertEqual(mcp_server.pick_wheel(names, (3, 12), "win_amd64"), names[1])
        self.assertIsNone(mcp_server.pick_wheel(["c-1-cp314-abi3-win_amd64.whl"], (3, 13), "win_amd64"))


class ErrorChainTests(unittest.TestCase):
    def test_python_cause_chain(self):
        try:
            try:
                raise ValueError("inner")
            except ValueError as e:
                raise RuntimeError("outer") from e
        except RuntimeError as e:
            text, chain = backends.describe(e)
        self.assertEqual([c["message"] for c in chain], ["outer", "inner"])
        self.assertIn("caused by", text)




class SecureCacheTests(unittest.TestCase):
    def test_roundtrip_and_blank(self):
        import tempfile
        from pathlib import Path
        from src import secure_cache
        if not secure_cache.available():
            self.skipTest("Windows only")
        d = Path(tempfile.mkdtemp())
        f = d / "x.json"
        f.write_bytes(b"_persist_oauthrefreshtoken=SECRET123")
        secure_cache.protect(f)
        self.assertEqual(f.read_bytes(), b"{}")
        self.assertNotIn(b"SECRET123", (d / "x.json.dpapi").read_bytes())
        secure_cache.unprotect(f)
        self.assertEqual(f.read_bytes(), b"_persist_oauthrefreshtoken=SECRET123")
        secure_cache.protect_all(d)
        self.assertEqual(f.read_bytes(), b"{}")


class ApiNoSecretsTests(unittest.TestCase):
    def test_op_fetch_returns_labels_not_values(self):
        from unittest import mock
        from fastapi.testclient import TestClient
        from src import api, op_mapping
        fake = {"Item": [op_mapping.OpField("Item", "", "password", "S3cr3t-value"),
                         op_mapping.OpField("Item", "Sec", "client id", "cid-123")]}
        with mock.patch.object(op_mapping, "fetch_items", return_value=fake):
            r = TestClient(api.app).get("/api/op/fetch", params={"item": "Item"})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("S3cr3t-value", r.text)
        self.assertNotIn("cid-123", r.text)
        self.assertEqual(r.json()["labels"], ["client id", "password"])


class InstallerTrustTests(unittest.TestCase):
    """Security finding 2: only CData-signed installers from CData hosts may run."""
    SIGNED = Path.home() / "Downloads" / "QuickbaseJDBCDriver.exe"   # a real CData installer

    def test_hosts(self):
        from src import installer_trust as t
        self.assertTrue(t.host_allowed("https://downloads.cdata.com/cdatabuilds/support/X_9800.exe"))
        self.assertTrue(t.host_allowed("https://www.cdata.com/x.exe"))
        for bad in ("http://downloads.cdata.com/x.exe", "https://evil.com/x.exe",
                    "https://downloads.cdata.com.evil.com/x.exe", "https://evilcdata.com/x.exe",
                    "https://unconfigured.file.core.windows.net/x.exe", "file:///C:/x.exe"):
            self.assertFalse(t.host_allowed(bad), bad)

    def test_signer_match(self):
        from src import installer_trust as t
        ok1 = "CN=CData Software INC, O=CData Software INC, L=Chapel Hill, S=North Carolina, C=US"
        ok2 = 'CN="CData Software, Inc.", O="CData Software, Inc.", L=Chapel Hill, C=US'
        self.assertTrue(t.is_trusted_signature({"status": "Valid", "subject": ok1}))
        self.assertTrue(t.is_trusted_signature({"status": "Valid", "subject": ok2}))
        self.assertFalse(t.is_trusted_signature({"status": "HashMismatch", "subject": ok1}))
        self.assertFalse(t.is_trusted_signature({"status": "Valid", "subject": "CN=Evil, O=CData Software INC"}))
        self.assertFalse(t.is_trusted_signature({"status": "Valid", "subject": "CN=CData Software INC Fake, O=X"}))
        self.assertFalse(t.is_trusted_signature({"status": "NotSigned", "subject": None}))

    def test_unsigned_file_refused_by_install_driver(self):
        import json, os, tempfile
        from unittest import mock
        import mcp_server
        fake = Path(tempfile.mkdtemp()) / "setup.exe"
        fake.write_bytes(b"not a real program")
        env = {k: v for k, v in os.environ.items() if k != "AUTHTESTER_ALLOW_UNSIGNED_INSTALLERS"}
        with mock.patch.dict(os.environ, env, clear=True),              mock.patch("subprocess.run", wraps=__import__("subprocess").run) as run:
            out = json.loads(mcp_server.install_driver(str(fake), "x"))
        self.assertIn("not signed by CData", out.get("error", ""))
        launched = [c.args[0] for c in run.call_args_list if c.args and str(fake.name) in " ".join(map(str, c.args[0]))]
        self.assertEqual(launched, [], "installer must not be launched")

    def test_non_cdata_url_refused(self):
        import json, mcp_server
        out = json.loads(mcp_server.install_driver("https://example.com/setup.exe"))
        self.assertIn("Refusing to download", out["error"])

    def test_escape_hatch_needs_user_env(self):
        import os, tempfile
        from unittest import mock
        from src import installer_trust as t
        f = Path(tempfile.mkdtemp()) / "a.exe"; f.write_bytes(b"x")
        with mock.patch.object(t, "signature", return_value={"status": "NotSigned"}):
            with mock.patch.dict(os.environ, {t.ALLOW_UNSIGNED_ENV: "1"}):
                copy, info = t.verified_copy(str(f))
            self.assertIn("warning", info)
            self.assertNotEqual(Path(copy).resolve(), f.resolve())   # runs a private copy
            with mock.patch.dict(os.environ, {t.ALLOW_UNSIGNED_ENV: "0"}):
                with self.assertRaises(t.UntrustedInstaller):
                    t.verified_copy(str(f))

    @unittest.skipUnless(SIGNED.exists(), "no local CData installer to check")
    def test_real_cdata_installer_accepted(self):
        from src import installer_trust as t
        copy, info = t.verified_copy(str(self.SIGNED))
        self.assertEqual(info["status"], "Valid")
        self.assertIn("CData", info["signer"])
        Path(copy).unlink()



class BuildsClientTests(unittest.TestCase):
    """Native driver downloads (no cdata-mcp.exe)."""
    def test_product_codes(self):
        from src import builds_client as b
        self.assertEqual(b.product_code("Sage Intacct")[0], "CT")
        self.assertEqual(b.product_code("Jira")[0], "BJ")
        self.assertEqual(b.product_code("Microsoft Teams")[0], "GS")     # parenthetical alias
        self.assertEqual(b.product_code("TigerGraph")[0], "JY")
        self.assertEqual(b.product_code("CData JDBC Driver for Workday")[0], "JW")
        self.assertEqual(b.product_code("Sage")[0], "GT")    # exact name wins over "Sage Intacct" etc.
        with self.assertRaises(b.BuildNotFound):
            b.product_code("Zoho")                    # only partial matches, several codes: ambiguous
        with self.assertRaises(b.BuildNotFound):
            b.product_code("Definitely Not A Product")

    def test_sku_and_build_numbers(self):
        import datetime as dt
        from src import builds_client as b
        self.assertEqual(b.sku("CT", "jdbc", 2026), "CTRN-V")
        self.assertEqual(b.sku("CT", "adonet", 2026), "CTRN-A")
        self.assertEqual(b.sku("CT", "odbc", 2025, dash=False), "CTDMA")
        self.assertEqual(b.build_number(dt.date(2026, 7, 14)), 9691)      # anchors from the Builds guide
        self.assertEqual(b.build_number(dt.date(2026, 1, 31)), 9527)
        self.assertEqual(b.build_date(9844), "2026-12-14")
        with self.assertRaises(b.BuildNotFound):
            b.sku("CT", "python", 2026)

    def test_public_urls_pass_installer_host_check(self):
        from src import builds_client as b, installer_trust as t
        self.assertTrue(t.host_allowed(b.PUBLIC_BASE + "CTRNV_9841.exe"))
        if b.NIGHTLY_BASE:                      # only when a nightly share is configured locally
            self.assertTrue(t.host_allowed(b.NIGHTLY_BASE + "full/CTRN-V/setup.exe"))

    def test_nightly_needs_configured_address(self):
        from unittest import mock
        from src import builds_client as b
        with mock.patch.object(b, "NIGHTLY_BASE", ""):
            self.assertFalse(b.signed_in())
            with self.assertRaises(b.BuildNotFound):
                b.find_nightly("CTRN-V", interactive=False)

    def test_no_external_program(self):
        src = (Path(__file__).resolve().parent.parent / "src" / "builds_client.py").read_text(encoding="utf-8")
        self.assertNotIn("cdata-mcp", src.split('"""', 2)[2])           # code, not the docstring
        self.assertNotIn("subprocess", src)

    def test_token_cache_sealed(self):
        from src import secure_cache
        blob = secure_cache.seal(b'{"AccessToken": {"x": 1}}')
        self.assertNotIn(b"AccessToken", blob)
        self.assertEqual(secure_cache.unseal(blob), b'{"AccessToken": {"x": 1}}')


if __name__ == "__main__":
    unittest.main()
