"""Unit tests for the driver-log secret scan (no JVM)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.jdbc_tester import _read_cache_tokens, _read_refresh_token, scan_log

# Dummy values only.
SECRET = "s3cr3t-VALUE-123"
TOKEN = "eyJhbGciOiJSUzI1NiJ9.payload.sig"


class ScanLogTests(unittest.TestCase):
    def test_supplied_secret_found_and_masked(self):
        log = f"2026-12-23 INFO connecting\n2026-12-23 DEBUG client_secret={SECRET}&grant_type=x\n"
        leaks, ev = scan_log(log, {"OAuthClientSecret": SECRET})
        self.assertEqual(leaks, ["OAuthClientSecret"])
        self.assertTrue(ev[0].startswith("line 2:"))
        self.assertNotIn(SECRET, ev[0])

    def test_raw_authorization_value(self):
        leaks, _ = scan_log(f"Authorization: {TOKEN}\n", {})
        self.assertEqual(leaks, ["Authorization header"])

    def test_masked_values_are_clean(self):
        # Shapes as the MS Teams driver writes them at Verbosity=3.
        log = ("Authorization: ******\n"
               "Connection Property: oauthclientsecret = *****\n"
               "scope=x%2F.default&client_secret: ******\n"
               '{"token_type":"Bearer","expires_in":3599,"access_token": "******"}\n'
               "Authorization: Bearer ****\n"
               "OAuthClientSecret=[HIDDEN]\n"
               '{"access_token":"********","refresh_token":"<redacted>"}\n'
               "password=****;user=bob\n")
        self.assertEqual(scan_log(log, {"OAuthClientSecret": SECRET}), ([], []))

    def test_tokens_found_by_shape(self):
        log = (f"Authorization: Bearer {TOKEN}\n"
               f'{{"access_token":"{TOKEN}x","expires_in":3599}}\n'
               "PRIVATE-TOKEN: fake-private-token-value\n")
        leaks, ev = scan_log(log, {})
        self.assertEqual(leaks, ["API key header", "Authorization header", "token or secret field"])
        self.assertFalse(any(TOKEN in e for e in ev))
        self.assertFalse(any("fake-private-token-value" in e for e in ev))

    def test_short_values_and_lookalike_names_ignored(self):
        log = "client_secret_expires_at=0\npassword=abc\nAuthScheme=AzureServicePrincipal\n"
        self.assertEqual(scan_log(log, {"Password": "abc"}), ([], []))

    def test_supplied_secret_reported_once_under_its_name(self):
        log = f"Authorization: Basic {SECRET}\n"
        leaks, _ = scan_log(log, {"APIToken": SECRET})
        self.assertEqual(leaks, ["APIToken"])


class CacheTokenTests(unittest.TestCase):
    def _file(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        f.write(text)
        f.close()
        self.addCleanup(Path(f.name).unlink)
        return f.name

    def test_key_value_cache(self):
        p = self._file(f"_persist_oauthaccesstoken={TOKEN}\n_persist_oauthrefreshtoken=r-{SECRET}\n")
        self.assertEqual(_read_cache_tokens(p), {"cached access token": TOKEN,
                                                 "cached refresh token": f"r-{SECRET}"})
        self.assertEqual(_read_refresh_token(p), f"r-{SECRET}")

    def test_json_and_encrypted_cache(self):
        p = self._file(json.dumps({"x": {"OAuthRefreshToken": "r-tok-123456"}}))
        self.assertEqual(_read_refresh_token(p), "r-tok-123456")
        self.assertEqual(_read_cache_tokens(self._file("encrypted:abcdef")), {})
        self.assertEqual(_read_cache_tokens(""), {})


if __name__ == "__main__":
    unittest.main()
