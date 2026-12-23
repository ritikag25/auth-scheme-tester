"""Unit tests for the wire check (no JVM; a plain HTTP client stands in for the driver)."""
import base64
import sys
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.wire_check import Capture, describe_auth, expected_kind, host_props, judge, run  # noqa: E402

USER, PW, TOK = "wirecheck.user@example.test", "wc-password-aaaaaaaaaaaa", "wc-pat-bbbbbbbbbbbb"


def basic(u, p):
    return "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()


def cats(issues):
    return {i["category"] for i in issues}


class ExpectedKindTests(unittest.TestCase):
    def test_rules(self):
        self.assertEqual(expected_kind("Basic", False), "basic")
        self.assertEqual(expected_kind("PAT", False), "bearer")
        self.assertEqual(expected_kind("AzureAD", True), "bearer")
        self.assertEqual(expected_kind("None", False), "none")
        self.assertEqual(expected_kind("Anonymous", False), "none")
        self.assertIsNone(expected_kind("APIToken", False))          # Jira: Basic email:token is right
        self.assertEqual(expected_kind("APIToken", False, {"apitoken": "Basic"}), "basic")

    def test_host_props(self):
        self.assertEqual(host_props("URL", "http://127.0.0.1:5", 5), {"URL": "http://127.0.0.1:5"})
        self.assertEqual(host_props("Server", "http://127.0.0.1:5", 5), {"Server": "127.0.0.1", "Port": "5"})


class JudgeTests(unittest.TestCase):
    def test_correct_basic_and_bearer(self):
        self.assertEqual(judge("Basic", "basic", {"User": USER, "Password": PW},
                               [Capture("GET", "/a", basic(USER, PW))]), [])
        self.assertEqual(judge("PAT", "bearer", {"PAT": TOK}, [Capture("GET", "/a", f"Bearer {TOK}")]), [])

    def test_wrong_kind(self):
        # TigerGraph-style: token scheme sends Basic
        issues = judge("PAT", "bearer", {"PAT": TOK}, [Capture("GET", "/a", basic("u", TOK))])
        self.assertIn("WRONG_AUTH_HEADER", cats(issues))

    def test_header_on_no_auth_scheme(self):
        issues = judge("None", "none", {}, [Capture("GET", "/a", basic("elastic", "x"))])
        self.assertEqual(cats(issues), {"AUTH_HEADER_ON_NO_AUTH"})
        self.assertEqual(judge("None", "none", {}, [Capture("GET", "/a", None)]), [])

    def test_bearer_null_and_quoted_token(self):
        self.assertIn("CREDENTIAL_NOT_SENT",
                      cats(judge("PAT", "bearer", {"PAT": TOK}, [Capture("GET", "/a", "Bearer null")])))
        self.assertIn("CREDENTIAL_ALTERED",
                      cats(judge("PAT", "bearer", {"PAT": TOK}, [Capture("GET", "/a", f'Bearer "{TOK}"')])))

    def test_user_suffix_appended(self):
        # MySQL-style: "@server" appended to the user name
        issues = judge("Basic", "basic", {"User": USER, "Password": PW},
                       [Capture("GET", "/a", basic(USER + "@myserver", PW))])
        self.assertEqual(cats(issues), {"CREDENTIAL_ALTERED"})
        self.assertIn("user name differs", issues[0]["detail"])

    def test_secret_in_url(self):
        issues = judge("APIKey", None, {"APIKey": TOK}, [Capture("GET", f"/a?api_key={TOK}", None)])
        self.assertEqual(cats(issues), {"SECRET_IN_URL"})
        self.assertNotIn(TOK, issues[0]["detail"])

    def test_describe_never_shows_value(self):
        self.assertEqual(describe_auth(f"Bearer {TOK}"), f"Bearer <{len(TOK)} chars>")
        self.assertEqual(describe_auth(None), "none")


class RunTests(unittest.TestCase):
    def test_run_against_capture_server(self):
        """Fake driver: sends Basic user:password if both set; with Password missing it still
        sends a request (no up-front validation); with User missing it fails locally."""
        def fake_driver(props):
            u, p = props.get("User"), props.get("Password")
            if not u:
                return {"connected": False, "error": "User is required"}
            req = urllib.request.Request(props["URL"] + "/rest/api/2/myself",
                                         headers={"Authorization": basic(u, p or "null")})
            try:
                urllib.request.urlopen(req, timeout=5)
            except Exception as e:  # noqa: BLE001 — 401 expected
                return {"connected": False, "error": str(e)}
            return {"connected": True}

        d = SimpleNamespace()
        rows = run(d, [{"scheme": "Basic", "creds": {"User": USER, "Password": PW}, "base": {},
                        "expected": "basic"}], "URL", run_case=fake_driver)
        row = rows[0]
        self.assertEqual(row["dummy"]["requests"], 1)
        self.assertIn("Basic <", row["dummy"]["first"][0])
        self.assertEqual({m["missing"]: m["requests"] for m in row["missing"]}, {"User": 0, "Password": 1})
        self.assertEqual(cats(row["issues"]), {"NO_UPFRONT_VALIDATION"})
        self.assertEqual(row["status"], "WARN")

    def test_unauthenticated_probes_are_not_issues(self):
        """Jira-style: with a credential missing, only an unauthenticated tenant probe is sent."""
        def fake_driver(props):
            hdr = {"Authorization": basic(props["User"], props["Password"])} if props.get("User") and props.get("Password") else {}
            for path in ("/_edge/tenant_info",) if not hdr else ("/rest/api/2/myself",):
                try:
                    urllib.request.urlopen(urllib.request.Request(props["URL"] + path, headers=hdr), timeout=5)
                except Exception:  # noqa: BLE001
                    pass
            return {"connected": False, "error": "401"}

        row = run(SimpleNamespace(), [{"scheme": "Basic", "creds": {"User": USER, "Password": PW},
                                       "base": {}, "expected": "basic"}], "URL", run_case=fake_driver)[0]
        self.assertEqual((row["status"], row["issues"]), ("PASS", []))

    def test_stops_before_auth_is_not_checkable(self):
        """Crowd-style: config error, only unauthenticated requests reach the server."""
        def fake_driver(props):
            try:
                urllib.request.urlopen(props["URL"] + "/serverInfo", timeout=5)
            except Exception:  # noqa: BLE001
                pass
            return {"connected": False, "error": "AppName is required in SSOProperties"}

        row = run(SimpleNamespace(), [{"scheme": "Crowd", "creds": {"User": USER, "Password": PW},
                                       "base": {}, "expected": None}], "URL", run_case=fake_driver)[0]
        self.assertEqual(row["status"], "NOT_CHECKABLE")
        self.assertIn("AppName is required", row["note"])


def https_only_driver(trust_any: bool):
    """Fake driver that always speaks TLS. trust_any mimics SSLServerCert=* being honoured."""
    import ssl
    import time

    def drive(props):
        url = props["URL"].replace("http://", "https://")
        ctx = ssl.create_default_context()
        if trust_any and props.get("SSLServerCert") == "*":
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        req = urllib.request.Request(url + "/api/me", headers={"Authorization": f"Bearer {props.get('PAT', 'null')}"})
        try:
            urllib.request.urlopen(req, timeout=5, context=ctx)
        except Exception as e:  # noqa: BLE001
            time.sleep(0.3)        # let the server thread record the aborted handshake
            return {"connected": False, "error": str(e)[:120]}
        return {"connected": True}
    return drive


class HttpsTests(unittest.TestCase):
    PLAN = [{"scheme": "PAT", "creds": {"PAT": TOK}, "base": {}, "expected": "bearer"}]

    def test_falls_back_to_https(self):
        row = run(SimpleNamespace(), self.PLAN, "URL", run_case=https_only_driver(True))[0]
        self.assertEqual((row["transport"], row["status"]), ("https", "WARN"))   # WARN: see last assert
        self.assertIn("Bearer <", row["dummy"]["first"][0])
        self.assertEqual(row["missing"][0]["requests"], 1)     # https reused for the MISSING case
        self.assertEqual(row["issues"][0]["category"], "NO_UPFRONT_VALIDATION")   # sent "Bearer null"

    def test_rejected_certificate_is_explained(self):
        row = run(SimpleNamespace(), self.PLAN, "URL", run_case=https_only_driver(False))[0]
        self.assertEqual((row["status"], row["transport"]), ("NOT_CHECKABLE", "http then https"))
        self.assertIn("needs https", row["note"])
        self.assertIn("rejected the self-signed certificate", row["note"])

    def test_https_only_transport_and_cleanup(self):
        from src.wire_check import CaptureServer
        with CaptureServer(tls=True) as srv:
            tmp = Path(srv._tmp.name)
            self.assertTrue((tmp / "key.pem").exists())
            self.assertTrue(srv.url.startswith("https://127.0.0.1:"))
        self.assertFalse(tmp.exists())                          # key + cert removed with the server
        row = run(SimpleNamespace(), self.PLAN, "URL", run_case=https_only_driver(True), transport="https")[0]
        self.assertEqual(row["transport"], "https")


if __name__ == "__main__":
    unittest.main()
