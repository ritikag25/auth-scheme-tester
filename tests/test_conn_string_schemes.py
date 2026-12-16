"""Connection strings for ANY auth scheme: the driver's sys_connection_props decides
which props are credentials (mutated) and which are settings (sent unchanged)."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.jar_inspector import apply_prop_meta, is_credential_for
from src.models import DriverInfo

ROWS = [  # trimmed from the Sage Intacct driver's sys_connection_props
    {"PropertyName": "AuthScheme", "Category": "Authentication", "Sensitivity": "", "Hierarchy": ""},
    {"PropertyName": "User", "Category": "Authentication", "Sensitivity": "",
     "Hierarchy": "AuthScheme=BasicReadOnly,Basic,Okta,OneLogin,OAuthClient"},
    {"PropertyName": "Password", "Category": "Authentication", "Sensitivity": "PASSWORD",
     "Hierarchy": "AuthScheme=BasicReadOnly,Basic,Okta,OneLogin"},
    {"PropertyName": "URL", "Category": "Authentication", "Sensitivity": "", "Hierarchy": ""},
    {"PropertyName": "OAuthClientId", "Category": "OAuth", "Sensitivity": "", "Hierarchy": ""},
    {"PropertyName": "OAuthClientSecret", "Category": "OAuth", "Sensitivity": "SENSITIVE",
     "Hierarchy": "AuthScheme=AzureAD,OneLogin,OAuth,OAuthClient"},
    {"PropertyName": "SSOProperties", "Category": "SSO", "Sensitivity": "", "Hierarchy": "AuthScheme=Okta,ADFS"},
    {"PropertyName": "ProxyPassword", "Category": "Proxy", "Sensitivity": "PASSWORD", "Hierarchy": ""},
    {"PropertyName": "PageSize", "Category": "", "Sensitivity": "", "Hierarchy": ""},
    {"PropertyName": "UseSSO", "Category": "SSO", "Sensitivity": "", "Hierarchy": "", "Type": "bool"},
    {"PropertyName": "IncludeDetailAggregate", "Category": "", "Sensitivity": "", "Hierarchy": ""},
]


def driver(with_meta=True):
    d = DriverInfo(driver_class="cdata.jdbc.acme.AcmeDriver", jdbc_url_prefix="acme", jar_path="")
    if with_meta:
        apply_prop_meta(d, ROWS)
    return d


class PropMetaTests(unittest.TestCase):
    def test_hierarchy_limits_credentials_to_their_schemes(self):
        d = driver()
        self.assertTrue(is_credential_for(d, "Password", "Basic"))
        self.assertFalse(is_credential_for(d, "Password", "OAuthClient"))   # not in its hierarchy
        self.assertTrue(is_credential_for(d, "User", "OAuthClient"))
        self.assertTrue(is_credential_for(d, "OAuthClientSecret", "OAuthClient"))
        self.assertTrue(is_credential_for(d, "SSOProperties", "Okta"))

    def test_settings_and_proxy_are_not_credentials(self):
        d = driver()
        self.assertFalse(is_credential_for(d, "PageSize", "Basic"))
        self.assertFalse(is_credential_for(d, "ProxyPassword", "Basic"))
        self.assertIsNone(is_credential_for(d, "NotADriverProp", "Basic"))
        self.assertFalse(is_credential_for(d, "UseSSO", "Okta"))

    def test_sensitive_props_are_masked(self):
        self.assertIn("Password", driver().secret_props)
        self.assertIn("OAuthClientSecret", driver().secret_props)

    def test_name_normalization(self):
        d = driver()
        self.assertTrue(is_credential_for(d, "oauth_client_secret", "OAuth"))


class SplitConnectionStringTests(unittest.TestCase):
    def split(self, d, scheme, props):
        import mcp_server as m
        return m._split_conn_props(d, scheme, props)

    def test_scheme_without_builtin_list(self):
        # OAuthClient has no built-in property list; the driver metadata still sorts it out.
        creds, settings = self.split(driver(), "OAuthClient", {
            "User": "u", "OAuthClientId": "c", "OAuthClientSecret": "s", "URL": "https://x",
            "PageSize": "100", "ProxyPassword": "pp", "IncludeDetailAggregate": "true"})
        self.assertEqual(set(creds), {"User", "OAuthClientId", "OAuthClientSecret", "URL"})
        self.assertEqual(set(settings), {"PageSize", "ProxyPassword", "IncludeDetailAggregate"})

    def test_unknown_prop_goes_by_name(self):
        creds, settings = self.split(driver(), "Basic", {"MyApiSecret": "x", "Flavor": "y"})
        self.assertEqual((set(creds), set(settings)), ({"MyApiSecret"}, {"Flavor"}))

    def test_no_metadata_keeps_old_behaviour(self):
        creds, settings = self.split(driver(False), "Whatever", {"User": "u", "PageSize": "1"})
        self.assertEqual((set(creds), settings), ({"User", "PageSize"}, {}))

    def test_generated_cases(self):
        """Only credentials get Missing/Invalid cases; URL and settings ride along unchanged."""
        from src.test_generator import TestGenerator
        d = driver()
        d.supported_schemes = ["Basic", "OAuthClient"]
        creds, settings = self.split(d, "OAuthClient", {
            "User": "u", "OAuthClientSecret": "s", "URL": "https://x", "PageSize": "100"})
        cases = TestGenerator().generate(d, {"OAuthClient": creds}, {"*": {}, "OAuthClient": settings},
                                         scheme_names=["OAuthClient"])
        mutated = {c.mutated_property for c in cases if c.mutated_property}
        self.assertEqual(mutated, {"User", "OAuthClientSecret"})
        valid = next(c for c in cases if c.mutation_type.value.upper() == "VALID")
        self.assertEqual(valid.connection_props["PageSize"], "100")
        self.assertEqual(valid.connection_props["URL"], "https://x")
        self.assertEqual(valid.connection_props["AuthScheme"], "OAuthClient")


JAR = r"C:\Program Files\CData\CData JDBC Driver for Sage Intacct 2026\lib\cdata.jdbc.sageintacct.jar"


@unittest.skipUnless(os.path.exists(JAR), "Sage Intacct JDBC driver not installed")
class RealDriverMetadataTests(unittest.TestCase):
    def test_jdbc_inspection_reads_categories_without_login(self):
        from src.jar_inspector import JarInspector, read_jar_metadata
        cls = read_jar_metadata(JAR)[0]
        d = JarInspector().inspect(jar_path=JAR, driver_class=cls, jdbc_url_prefix=cls.split(".")[2])
        self.assertTrue(d.prop_meta, "no sys_connection_props metadata")
        self.assertTrue(is_credential_for(d, "SenderPassword", "Basic"))
        self.assertTrue(is_credential_for(d, "OAuthClientSecret", "OAuthClient"))
        self.assertFalse(is_credential_for(d, "Password", "OAuth"))
        self.assertFalse(is_credential_for(d, "ProxyPassword", "Basic"))


if __name__ == "__main__":
    unittest.main()
