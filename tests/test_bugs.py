import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.bug_detector import analyze, jira_draft
from src.models import ExpectedOutcome, JobStatus, MutationType, TestJob, TestResult, TestStatus


def R(label, mt, st, *, prop=None, connected=False, err=None, kind="", classes=(), leaked=(), ms=1000.0):
    r = TestResult(case_id=label, label=f"Basic | {label}", auth_scheme="Basic", catalog=None, schema=None,
                   mutation_type=mt, mutated_property=prop, expected_outcome=ExpectedOutcome.FAIL,
                   actual_connected=connected, test_status=st, error_message=err, duration_ms=ms)
    r.error_kind, r.error_classes, r.leaked_props = kind, list(classes), list(leaked)
    return r


def job(*results):
    j = TestJob(job_id="j1", driver_id="d", status=JobStatus.COMPLETED,
                driver_class="cdata.jdbc.acme.AcmeDriver", driver_version="26.0.1")
    j.results = list(results)
    return j


V = R("All Valid", MutationType.VALID, TestStatus.PASS, connected=True, ms=4000)


class BugDetectorTests(unittest.TestCase):
    def cats(self, j):
        return {f.category for f in analyze(j)}

    def test_clean_run_has_no_findings(self):
        j = job(V, R("Invalid Password", MutationType.INVALID_VALUE, TestStatus.PASS, prop="Password",
                     err="HTTP 401: invalid username or password", kind="auth"))
        self.assertEqual(analyze(j), [])

    def test_bypass(self):
        j = job(V, R("Missing Password", MutationType.MISSING_PROPERTY, TestStatus.FAIL, prop="Password",
                     connected=True))
        f = analyze(j)[0]
        self.assertEqual((f.category, f.severity, f.is_bug), ("AUTH_BYPASS", "Critical", True))

    def test_leak_crash_hang_unclear(self):
        j = job(V,
                R("Invalid Password", MutationType.INVALID_VALUE, TestStatus.PASS, prop="Password",
                  err="login failed for ****", kind="auth", leaked=["Password"]),
                R("Missing User", MutationType.MISSING_PROPERTY, TestStatus.PASS, prop="User",
                  err="java.lang.NullPointerException", classes=["java.lang.NullPointerException"]),
                R("Invalid User", MutationType.INVALID_VALUE, TestStatus.ERROR, prop="User",
                  err="Timed out after 90s", kind="timeout", ms=90000),
                R("Missing Tenant", MutationType.MISSING_PROPERTY, TestStatus.PASS, prop="Tenant",
                  err="java.sql.SQLException: null"))
        self.assertEqual(self.cats(j), {"SECRET_IN_ERROR", "DRIVER_CRASH", "HANG_ON_BAD_CREDS", "UNCLEAR_ERROR"})

    def test_secret_in_log(self):
        v = R("All Valid", MutationType.VALID, TestStatus.PASS, connected=True, ms=4000)
        v.log_leaks = ["Password"]
        v.log_evidence = ["line 3: POST /login password=****"]
        f = analyze(job(v))[0]
        self.assertEqual((f.category, f.severity, f.is_bug), ("SECRET_IN_LOG", "High", True))
        self.assertIn("line 3", f.evidence[0])
        self.assertIn("Verbosity=3", jira_draft(job(v), f)["description"])

    def test_valid_rejected_is_triage(self):
        j = job(R("All Valid", MutationType.VALID, TestStatus.FAIL, err="401", kind="auth"))
        f = analyze(j)[0]
        self.assertEqual(f.category, "VALID_REJECTED")
        self.assertFalse(f.is_bug)

    def test_jira_draft(self):
        j = job(V, R("Missing Password", MutationType.MISSING_PROPERTY, TestStatus.FAIL, prop="Password",
                     connected=True))
        d = jira_draft(j, analyze(j)[0])
        self.assertIn("[Acme JDBC 26.0.1]", d["summary"])
        self.assertIn("## Steps to reproduce", d["description"])
        self.assertEqual(d["issue_type"], "Bug")


class ConnectionStringTests(unittest.TestCase):
    def test_parse(self):
        import mcp_server as m
        one = m._parse_connection_strings("AuthScheme=Basic;User=u;Password=p", ["Basic", "OAuth"])
        self.assertEqual(one, {"Basic": {"User": "u", "Password": "p"}})
        every = m._parse_connection_strings("User=u;Password=p", ["Basic", "OAuth"])
        self.assertEqual(set(every), {"Basic", "OAuth"})
        js = m._parse_connection_strings('{"oauth": "OAuthClientId=c"}', ["Basic", "OAuth"])
        self.assertEqual(js, {"OAuth": {"OAuthClientId": "c"}})


if __name__ == "__main__":
    unittest.main()
