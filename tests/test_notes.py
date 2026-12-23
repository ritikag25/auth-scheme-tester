"""Keys kept in a 1Password item's notes (DUMMY values only)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.op_mapping import OpField, describe_items, map_for_scheme, notes_fields, parse_notes

NOTES = """OAuth app for the driver
- **Client ID**: dummy-cid-123
Client Secret = dummy-secret-456
Callback URL: http://localhost:33333
https://admin.example.test/apps
Password reset every ninety days: see wiki
"""
PROPS = ["AuthScheme", "OAuthClientId", "OAuthClientSecret", "CallbackURL", "InitiateOAuth",
         "User", "Password"]
OAUTH = ["OAuthClientId", "OAuthClientSecret"]


def item(*extra, notes=NOTES):
    fields = [OpField("Mail", "", "notesPlain", notes), *extra]
    return fields + notes_fields(fields)


class ParseNotes(unittest.TestCase):
    def test_key_value_lines(self):
        got = dict(parse_notes(NOTES))
        self.assertEqual(got["Client ID"], "dummy-cid-123")
        self.assertEqual(got["Client Secret"], "dummy-secret-456")
        self.assertEqual(got["Callback URL"], "http://localhost:33333")

    def test_skips_free_text_urls_and_sentences(self):
        keys = [k for k, _ in parse_notes(NOTES)]
        self.assertNotIn("https", keys)
        self.assertNotIn("OAuth app for the driver", keys)
        self.assertFalse(any(k.startswith("Password reset") for k in keys))

    def test_connection_string_line(self):
        got = parse_notes("jdbc:mailchimp:OAuthClientId=a;OAuthClientSecret=b;")
        self.assertEqual(got, [("connection string", "OAuthClientId=a;OAuthClientSecret=b;")])


class MapFromNotes(unittest.TestCase):
    def test_maps_notes_keys(self):
        m = map_for_scheme(item(), "OAuth", None, PROPS, OAUTH)
        self.assertEqual(m.creds["OAuthClientId"], "dummy-cid-123")
        self.assertEqual(m.creds["OAuthClientSecret"], "dummy-secret-456")
        self.assertEqual(m.sources["OAuthClientId"], "Mail › (none) › notes › Client ID")
        self.assertNotIn("Password", m.creds)

    def test_connection_string_in_notes(self):
        fields = item(notes="jdbc:mailchimp:OAuthClientId=a;OAuthClientSecret=b;")
        m = map_for_scheme(fields, "OAuth", None, PROPS, OAUTH)
        self.assertEqual((m.creds["OAuthClientId"], m.creds["OAuthClientSecret"]), ("a", "b"))

    def test_conflict_with_real_field_is_ambiguous(self):
        m = map_for_scheme(item(OpField("Mail", "", "client id", "other-cid")),
                           "OAuth", None, PROPS, OAUTH)
        self.assertNotIn("OAuthClientId", m.creds)
        self.assertEqual(len(m.ambiguous["OAuthClientId"]), 2)

    def test_same_value_as_real_field_is_fine(self):
        m = map_for_scheme(item(OpField("Mail", "", "client id", "dummy-cid-123")),
                           "OAuth", None, PROPS, OAUTH)
        self.assertEqual(m.creds["OAuthClientId"], "dummy-cid-123")

    def test_describe_shows_labels_not_values(self):
        out = describe_items({"Mail": item()})["Mail"]["(none)"]
        self.assertIn("notes › Client ID", out)
        self.assertFalse(any("dummy" in label for label in out))


if __name__ == "__main__":
    unittest.main()
