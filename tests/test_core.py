"""Unit tests for the pure-Python core (no JVM, no 1Password).

Run:  .venv\\Scripts\\python -m unittest discover -s tests -v
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.jdbc_tester import classify_error, is_headless_oauth, is_oauth_case, sanitize
from src.models import ConnectionProperty, DriverInfo, MutationType, TestStatus
from src.op_mapping import NO_SECTION, OpField, map_for_scheme, parse_connection_string
from src.test_generator import TestGenerator, is_structural


def F(section, label, value):
    return OpField(item="Workday", section=section, label=label, value=value)


# Workday-shaped item with DUMMY values: same labels in several sections.
WORKDAY = [
    F("", "username", "top-user"),
    F("", "credential", "top-pass"),
    F("", "tenant", "acme_tenant"),
    F("Driver OAuth Configuration", "client id", "oauth-cid"),
    F("Driver OAuth Configuration", "client secret", "oauth-secret"),
    F("Driver OAuth Configuration", "host / Base URL", "https://wd.example.test"),
    F("Driver OAuth Configuration", "tenant", "acme_tenant"),
    F("Driver OAuth Configuration", "Callback URL", "http://localhost:33333"),
    F("Secondary Users", "username", "second-user"),
    F("Secondary Users", "password", "second-pass"),
    F("ISU AuthScheme", "ClientID", "isu-cid"),
    F("ISU AuthScheme", "Client Secret", "isu-secret"),
    F("ISU AuthScheme", "Refresh Token", "isu-refresh"),
    F("Connect Cloud Sync", "Client ID", "sync-cid"),
    F("Connect Cloud Sync", "Client Secret", "sync-secret"),
]
DRIVER_PROPS = ["AuthScheme", "User", "Password", "Tenant", "BaseURL", "OAuthClientId",
                "OAuthClientSecret", "OAuthRefreshToken", "CallbackURL", "ConnectionType"]


class ClassifyErrorTests(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(classify_error("Read timed out"), "timeout")
        self.assertEqual(classify_error("java.net.UnknownHostException: wd.example.test"), "infra")
        self.assertEqual(classify_error("HTTP 401 Unauthorized"), "auth")
        self.assertEqual(classify_error("invalid_client: Invalid client secret"), "auth")
        self.assertEqual(classify_error(""), "other")


class StructuralTests(unittest.TestCase):
    def test_structural(self):
        for p in ("URL", "BaseURL", "CallbackURL", "ProxyServer", "SSLServerCert", "ConnectionType",
                  "AuthScheme", "InitiateOAuth", "OAuthSettingsLocation", "Timeout"):
            self.assertTrue(is_structural(p), p)
        for p in ("User", "Password", "OAuthClientId", "OAuthClientSecret", "APIToken", "Tenant"):
            self.assertFalse(is_structural(p), p)


class ConnectionStringTests(unittest.TestCase):
    def test_quoted(self):
        got = parse_connection_string('AuthScheme=OAuth;BaseURL="https://x;y";Tenant=t1; User = bob ')
        self.assertEqual(got.get("BaseURL"), "https://x;y")
        self.assertEqual(got.get("Tenant"), "t1")
        self.assertEqual(got.get("User"), "bob")


class MappingTests(unittest.TestCase):
    def test_auto_section_for_oauth(self):
        m = map_for_scheme(WORKDAY, "OAuth", None, DRIVER_PROPS, ["OAuthClientId", "OAuthClientSecret"])
        self.assertIsNone(m.error)
        self.assertIn("Driver OAuth Configuration", m.scope)
        self.assertEqual(m.creds["OAuthClientId"], "oauth-cid")        # not Connect Cloud's
        self.assertEqual(m.creds["OAuthClientSecret"], "oauth-secret")
        self.assertEqual(m.creds.get("BaseURL"), "https://wd.example.test")

    def test_explicit_unsectioned_for_basic(self):
        m = map_for_scheme(WORKDAY, "Basic", NO_SECTION, DRIVER_PROPS, ["User", "Password"])
        self.assertIsNone(m.error)
        self.assertEqual(m.creds["User"], "top-user")
        self.assertEqual(m.creds["Password"], "top-pass")              # "credential" alias
        self.assertNotIn("second-pass", m.creds.values())
        # Routing prop pulled from the one section that has it
        self.assertEqual(m.creds.get("BaseURL"), "https://wd.example.test")

    def test_whole_item_is_ambiguous_not_guessed(self):
        m = map_for_scheme(WORKDAY, "OAuthJWT", None, DRIVER_PROPS, ["OAuthClientId"])
        self.assertNotIn("OAuthClientId", m.creds)
        self.assertIn("OAuthClientId", m.ambiguous)
        self.assertGreaterEqual(len(m.ambiguous["OAuthClientId"]), 2)

    def test_unknown_scheme_props_without_section_is_error(self):
        m = map_for_scheme(WORKDAY, "Mystery", None, DRIVER_PROPS, None)
        self.assertIsNotNone(m.error)

    def test_bad_section_is_error(self):
        m = map_for_scheme(WORKDAY, "OAuth", "No Such Section", DRIVER_PROPS, None)
        self.assertIsNotNone(m.error)


def _driver(schemes):
    return DriverInfo(
        driver_class="cdata.jdbc.workday.WorkdayDriver", jdbc_url_prefix="workday",
        jar_path="x.jar", supported_schemes=schemes, driver_id="d1",
        all_properties=[ConnectionProperty(name=n) for n in DRIVER_PROPS],
    )


class ItemMatchingAndWebsiteTests(unittest.TestCase):
    def test_most_specific_product_wins(self):
        from src.op_mapping import match_items
        items = [{"title": "SSAS (SQL Server Analysis Services)"}, {"title": "SQL Server"}]
        got = match_items(["SQL Server", "SQL Server Analysis Services"], items)
        self.assertEqual([i["title"] for i in got["SQL Server"]], ["SQL Server"])
        self.assertEqual(len(got["SQL Server Analysis Services"]), 1)

    def test_website_fills_url_or_server(self):
        G = lambda l, v: OpField("I", "", l, v)
        m = map_for_scheme([G("username", "u"), G("password", "p"), G("website", "https://x.example.test")],
                           "Basic", None, ["User", "Password", "URL"], ["User", "Password"])
        self.assertEqual(m.creds["URL"], "https://x.example.test")
        m = map_for_scheme([G("username", "u"), G("password", "p"), G("website", "db.example.test:3306")],
                           "Basic", None, ["User", "Password", "Server", "Port"], ["User", "Password"])
        self.assertEqual((m.creds["Server"], m.creds["Port"]), ("db.example.test", "3306"))
        # An explicit address field wins over the website.
        m = map_for_scheme([G("username", "u"), G("password", "p"), G("url", "https://a.test"),
                            G("website", "https://b.test")], "Basic", None, ["User", "Password", "URL"],
                           ["User", "Password"])
        self.assertEqual(m.creds["URL"], "https://a.test")


class GenericSchemeTests(unittest.TestCase):
    def test_generic_scheme_props(self):
        from src.jar_inspector import generic_scheme_props
        props = ["User", "Password", "Server", "APIToken", "PrivateAppToken", "KerberosSPN"]
        self.assertEqual(generic_scheme_props("Password", props), ["User", "Password"])
        self.assertEqual(generic_scheme_props("APIToken", props), ["User", "APIToken"])
        self.assertEqual(generic_scheme_props("PrivateAppToken", props), ["PrivateAppToken"])
        self.assertIsNone(generic_scheme_props("Mystery", props))
        self.assertIsNone(generic_scheme_props("AccessKey", props))   # driver has no key props

    def test_kerberos_needs_kerberos_props(self):
        import mcp_server
        self.assertTrue(mcp_server._missing_scheme_specific("Kerberos", {"User": "u", "Password": "p"}))
        self.assertFalse(mcp_server._missing_scheme_specific("Kerberos", {"KerberosSPN": "x"}))
        self.assertFalse(mcp_server._missing_scheme_specific("Password", {"User": "u"}))

    def test_driver_section_beats_website_login_only(self):
        F = lambda s, l, v: OpField("I", s, l, v)
        fields = [F("", "username", "web"), F("", "password", "webpw"),
                  F("Driver Configuration", "User", "drv"), F("Driver Configuration", "Password", "drvpw")]
        m = map_for_scheme(fields, "Basic", None, ["User", "Password"], ["User", "Password"])
        self.assertEqual((m.creds["User"], m.creds["Password"]), ("drv", "drvpw"))

    def test_callback_url_is_not_an_address(self):
        F = lambda l, v: OpField("I", "", l, v)
        m = map_for_scheme([F("username", "u"), F("password", "p"), F("RedirectURI", "http://localhost"),
                            F("website", "https://z.example.test")], "Basic", None,
                           ["User", "Password", "URL", "CallbackURL"], ["User", "Password"])
        self.assertEqual(m.creds["URL"], "https://z.example.test")

    def test_file_path_echo_is_not_a_leak(self):
        from src.jdbc_tester import _is_file_reference
        self.assertTrue(_is_file_reference("PrivateKey", "C:/keys/rsa_key.p8"))
        self.assertFalse(_is_file_reference("PrivateKey", "-----BEGIN PRIVATE KEY-----" + chr(10) + "abc"))
        self.assertFalse(_is_file_reference("Password", "C:/x"))


class AddressPropTests(unittest.TestCase):
    def test_address_props_not_mutated(self):
        from src.test_generator import is_address
        for p in ("RoleId", "Domain", "AccountId", "Server", "URL", "AzureTenant", "TenantId"):
            self.assertTrue(is_address(p), p)
        for p in ("User", "Password", "ApplicationToken", "APIToken"):
            self.assertFalse(is_address(p), p)

    def test_tenant_depends_on_scheme(self):
        # Delegated AzureAD infers the tenant from the signed-in user, so it only routes;
        # app-only schemes have no user and require it.
        from src.test_generator import is_address
        self.assertTrue(is_address("AzureTenant", "AzureAD"))
        for sc in ("AzureServicePrincipal", "AzureServicePrincipalCert", "AzureMSI"):
            self.assertFalse(is_address("AzureTenant", sc), sc)
        self.assertTrue(is_address("Server", "AzureServicePrincipal"))

    def test_generator_mutates_tenant_only_for_app_only(self):
        d = _driver(["AzureAD", "AzureServicePrincipal"])
        cases = TestGenerator().generate(d, {
            "AzureAD": {"AzureTenant": "t"},
            "AzureServicePrincipal": {"AzureTenant": "t", "OAuthClientId": "c", "OAuthClientSecret": "s"},
        })
        mutated = {}
        for c in cases:
            if c.mutated_property:
                mutated.setdefault(c.auth_scheme, set()).add(c.mutated_property)
        # Delegated sign-in: the tenant is never mutated; only the signed-in token is.
        self.assertEqual(mutated["AzureAD"], {"OAuthAccessToken"})
        self.assertEqual(mutated["AzureServicePrincipal"], {"AzureTenant", "OAuthClientId", "OAuthClientSecret"})


class GeneratorTests(unittest.TestCase):
    def test_cases_and_precedence(self):
        d = _driver(["Basic", "OAuth", "AzureAD"])
        cases = TestGenerator().generate(
            driver_info=d,
            credentials_by_scheme={
                "Basic": {"User": "u", "Password": "p", "BaseURL": "https://from-1p"},
                "OAuth": {"OAuthClientId": "c", "OAuthClientSecret": "s"},
            },
            base_props_by_scheme={"*": {"BaseURL": "https://explicit"},
                                  "Basic": {"ConnectionType": "SOAP"}},
        )
        by = {}
        for c in cases:
            by.setdefault(c.auth_scheme, []).append(c)

        basic = by["Basic"]
        valid = basic[0]
        self.assertEqual(valid.mutation_type, MutationType.VALID)
        self.assertEqual(valid.connection_props["BaseURL"], "https://explicit")  # base beats 1P
        self.assertEqual(valid.connection_props["ConnectionType"], "SOAP")
        self.assertEqual(valid.connection_props["AuthScheme"], "Basic")
        mutated = {c.mutated_property for c in basic if c.mutated_property}
        self.assertEqual(mutated, {"User", "Password"})                         # BaseURL not mutated

        oauth_types = [c.mutation_type for c in by["OAuth"]]
        self.assertEqual(oauth_types[:2], [MutationType.VALID, MutationType.CONTROL])
        self.assertNotIn("ConnectionType", by["OAuth"][0].connection_props)

        azure = by["AzureAD"]
        self.assertEqual(len(azure), 1)
        self.assertIsNotNone(azure[0].skip_reason)

    def test_skip_reason_passthrough(self):
        d = _driver(["OAuth"])
        cases = TestGenerator().generate(
            driver_info=d, credentials_by_scheme={"OAuth": {"OAuthClientId": "c"}},
            skip_reasons={"OAuth": "ambiguous"})
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0].skip_reason, "ambiguous")


class OAuthHelpersTests(unittest.TestCase):
    def test_oauth_detection(self):
        self.assertTrue(is_oauth_case("OAuth", {"OAuthClientId": "x"}))
        self.assertFalse(is_oauth_case("Basic", {"User": "u"}))
        self.assertTrue(is_headless_oauth("OAuthJWT", {}))
        self.assertTrue(is_headless_oauth("OAuthISU", {"OAuthRefreshToken": "r"}))
        self.assertFalse(is_headless_oauth("OAuth", {"OAuthClientId": "x"}))

    def test_sanitize(self):
        msg = sanitize("login failed for s3cr3t-value", {"Password": "s3cr3t-value", "User": "bob"})
        self.assertNotIn("s3cr3t-value", msg)


class TokenCacheTests(unittest.TestCase):
    def test_read_refresh_token_formats(self):
        from src.jdbc_tester import _read_refresh_token, _with_other
        cases = {
            "_persist_oauthrefreshtoken=R0\n_persist_oauthaccesstoken=A\n": "R0",
            '{"OAuthRefreshToken": "R1"}': "R1",
            "OAuthRefreshToken=R2\n": "R2",
            "encrypted:abc": "",
        }
        for body, want in cases.items():
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                f.write(body)
            try:
                self.assertEqual(_read_refresh_token(f.name), want, body)
            finally:
                Path(f.name).unlink()
        self.assertEqual(_with_other("A=1;EncryptOAuthSettings=true", "EncryptOAuthSettings", "false"),
                         "A=1;EncryptOAuthSettings=false")


class ReporterTests(unittest.TestCase):
    def test_excel_export(self):
        from src.models import ExpectedOutcome, JobStatus, TestJob, TestResult
        from src.reporter import Reporter
        job = TestJob(job_id="j1", driver_id="d1", status=JobStatus.COMPLETED,
                      driver_version="26.0.1")
        for i, (mt, st) in enumerate([(MutationType.VALID, TestStatus.PASS),
                                      (MutationType.CONTROL, TestStatus.INCONCLUSIVE),
                                      (MutationType.INVALID_VALUE, TestStatus.FAIL),
                                      (MutationType.MISSING_PROPERTY, TestStatus.ERROR),
                                      (MutationType.VALID, TestStatus.SKIPPED)]):
            job.results.append(TestResult(
                case_id=str(i), label=f"OAuth | case {i}", auth_scheme="OAuth", catalog=None,
                schema=None, mutation_type=mt, mutated_property="OAuthClientId",
                expected_outcome=ExpectedOutcome.FAIL, actual_connected=False, test_status=st,
                error_message=None, duration_ms=1.0, timestamp="2026-12-11T00:00:00",
                jdbc_url="jdbc:workday:", reason="r"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Reporter(results_dir=tmp).export_excel(job)
            self.assertTrue(Path(path).exists())
            Reporter(results_dir=tmp).export_csv(job)


if __name__ == "__main__":
    unittest.main()
