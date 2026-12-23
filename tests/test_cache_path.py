"""Unit tests for the OAuth token-cache file name (no JVM)."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.jdbc_tester import _cache_file_name


class CacheFileNameTests(unittest.TestCase):
    def test_colon_prefix_is_a_real_file(self):
        # "cdata:mailchimp" used to give "cdata:mailchimp_OAuth_x.json": an NTFS alternate
        # data stream of a file named "cdata", which could not be read back.
        name = _cache_file_name("cdata:mailchimp", "OAuth", "1c5716ec644c")
        self.assertEqual(name, "cdata_mailchimp_OAuth_1c5716ec644c.json")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / name
            p.write_text("{}", encoding="utf-8")
            self.assertTrue(p.is_file())
            self.assertEqual(p.read_text(encoding="utf-8"), "{}")
            self.assertEqual([x.name for x in Path(d).iterdir()], [name])

    def test_safe_prefix_keeps_existing_name(self):
        # Existing warm caches (e.g. msteams_AzureAD_<digest>.json) must still be found.
        self.assertEqual(_cache_file_name("msteams", "AzureAD", "4c378477166b"),
                         "msteams_AzureAD_4c378477166b.json")

    def test_other_invalid_characters(self):
        name = _cache_file_name('jdbc:cdata:x/y\\z?"<>|*', "OAuth", "abc")
        for ch in '<>:"/\\|?*':
            self.assertNotIn(ch, name)
        self.assertTrue(name.endswith("_OAuth_abc.json"))

    def test_empty_prefix(self):
        self.assertEqual(_cache_file_name(":", "OAuth", "abc"), "driver_OAuth_abc.json")


if __name__ == "__main__":
    unittest.main()
