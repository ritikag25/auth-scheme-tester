"""Interactive OAuth without a refresh token (e.g. Mailchimp): one sign-in per run.

The driver is faked: no JVM, no browser. DUMMY values only.
"""
import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import jdbc_tester
from src.models import ConnectionProperty, DriverInfo, MutationType, TestJob, TestStatus
from src.test_generator import TestGenerator

TOKEN = "tok-signed-in-123456"


def driver() -> DriverInfo:
    names = ["AuthScheme", "OAuthClientId", "OAuthClientSecret", "OAuthAccessToken",
             "InitiateOAuth", "OAuthSettingsLocation", "CallbackURL"]
    return DriverInfo(driver_class="x.MailChimpDriver", jdbc_url_prefix="mailchimp", jar_path="x.jar",
                      supported_schemes=["APIKey", "OAuth"], driver_id="d1",
                      all_properties=[ConnectionProperty(name=n) for n in names])


class OneSignIn(unittest.TestCase):
    def run_job(self, cache_body: str):
        calls = []

        def fake_worker(spec, timeout):
            p = dict(spec["props"])
            calls.append(p)
            if p.get("InitiateOAuth") == "GETANDREFRESH" and "OAuthAccessToken" not in p:
                Path(p["OAuthSettingsLocation"]).write_text(cache_body, encoding="utf-8")
                return {"connected": True, "probe_query": "SELECT 1"}       # the one sign-in
            if p.get("OAuthAccessToken") == TOKEN and p.get("InitiateOAuth") == "OFF":
                return {"connected": True, "probe_query": "SELECT 1"}
            return {"connected": False, "error": "OAUTH 401 Unauthorized: invalid access token"}

        info = driver()
        cases = TestGenerator().generate(
            info, {"OAuth": {"OAuthClientId": "cid-dummy", "OAuthClientSecret": "sec-dummy",
                             "CallbackURL": "http://localhost:33333"}}, scheme_names=["OAuth"])
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(jdbc_tester, "OAUTH_CACHE_DIR", Path(d)), \
                mock.patch.object(jdbc_tester, "_run_worker", side_effect=fake_worker), \
                mock.patch.object(jdbc_tester.secure_cache, "protect"), \
                mock.patch.object(jdbc_tester.secure_cache, "protect_all"), \
                mock.patch.object(jdbc_tester.secure_cache, "unprotect"):
            tester = jdbc_tester.JdbcTester(log_scan=False)
            job = asyncio.run(tester.run_job(TestJob(job_id="j", driver_id="d1"), info, cases))
        return job, calls, cases

    def test_reuses_access_token_without_second_sign_in(self):
        job, calls, cases = self.run_job(f"_persist_oauthaccesstoken={TOKEN}\n")
        self.assertEqual(len(calls), len(cases), "one worker per case, no extra sign-in call")
        signins = [c for c in calls if c.get("InitiateOAuth") == "GETANDREFRESH"]
        self.assertEqual(len(signins), 1)
        by_label = {r.label.split(" | ", 1)[1]: r for r in job.results}
        self.assertEqual(by_label["Control (valid, empty token cache)"].test_status, TestStatus.PASS)
        self.assertTrue(all(r.test_status == TestStatus.PASS for r in job.results),
                        [(r.label, r.test_status, r.reason) for r in job.results])
        self.assertIn("not re-validate", by_label["Invalid OAuthClientId"].reason)

    def test_invalid_access_token_case_runs_without_refresh_or_sign_in(self):
        job, calls, cases = self.run_job(f"_persist_oauthaccesstoken={TOKEN}\n")
        bad = next(c for c in cases if c.mutated_property == "OAuthAccessToken")
        self.assertEqual(bad.mutation_type, MutationType.INVALID_VALUE)
        sent = calls[cases.index(bad)]
        self.assertEqual(sent["InitiateOAuth"], "OFF")
        self.assertNotEqual(sent["OAuthAccessToken"], TOKEN)
        self.assertNotIn("OAuthRefreshToken", sent)
        r = next(r for r in job.results if r.case_id == bad.case_id)
        self.assertEqual(r.test_status, TestStatus.PASS)

    def test_no_token_in_cache_never_opens_browser_again(self):
        job, calls, cases = self.run_job("{}")
        self.assertEqual(len(calls), 2)          # VALID + CONTROL only; mutations not run
        ctrl = next(r for r in job.results if r.mutation_type == MutationType.CONTROL)
        self.assertEqual(ctrl.test_status, TestStatus.INCONCLUSIVE)
        self.assertIn("does not open the browser a second time", ctrl.reason)


if __name__ == "__main__":
    unittest.main()
