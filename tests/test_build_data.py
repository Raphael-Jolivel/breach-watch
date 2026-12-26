"""Tests for scripts/build_data.py. They only use local samples, never the real API.

Run them with: python -m unittest discover tests
"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
import urllib.error
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_data as bd  # noqa: E402  (needs the path above)

FIXTURES = ROOT / "tests" / "fixtures"
HIBP = json.loads((FIXTURES / "hibp_sample.json").read_text("utf-8"))
INCIDENTS = (FIXTURES / "incidents_sample.yml").read_text("utf-8")
ADVICE = json.loads((ROOT / "data" / "advice.json").read_text("utf-8"))


def load_sample():
    return {breach["id"]: breach for breach in bd.load_hibp(HIBP, min_breaches=1)}


def changed_incident(**changes):
    """Return the sample YAML with some fields replaced (None removes a field)."""
    document = yaml.safe_load(INCIDENTS)
    incident = document["incidents"][0]
    for field, value in changes.items():
        if value is None:
            del incident[field]
        else:
            incident[field] = value
    return yaml.safe_dump(document)


class CleaningTests(unittest.TestCase):
    def test_strip_html(self):
        cases = {
            "<b>Bold</b> &amp; <a href='https://x.example'>link</a>": "Bold & link",
            "before<script>alert(1)</script> after": "before after",
            "two\n  lines": "two lines",
            "bad\x00char": "bad char",
        }
        for html, expected in cases.items():
            with self.subTest(html=html):
                self.assertEqual(bd.strip_html(html), expected)

    def test_only_https_links_are_accepted(self):
        self.assertTrue(bd.is_https_url("https://example.com/page"))
        bad_links = ["http://example.com", "javascript:alert(1)", "data:text/html,x", "https://",
                     "https://user@example.com", "https://example.com/a b", "", None]
        for link in bad_links:
            with self.subTest(link=link):
                self.assertFalse(bd.is_https_url(link))


class HibpTests(unittest.TestCase):
    def test_excluded_flags(self):
        self.assertEqual(set(load_sample()), {
            "hibp-SampleShop", "hibp-SampleForum", "hibp-SampleStealerLogs", "hibp-SampleMalware"})

    def test_labels_and_status(self):
        breaches = load_sample()
        self.assertEqual(breaches["hibp-SampleShop"]["status"], "confirmed")
        self.assertEqual(breaches["hibp-SampleForum"]["status"], "unconfirmed")
        self.assertEqual(breaches["hibp-SampleStealerLogs"]["labels"], ["stealer-log"])
        self.assertEqual(breaches["hibp-SampleMalware"]["labels"], ["malware"])

    def test_description_and_dates(self):
        shop = load_sample()["hibp-SampleShop"]
        self.assertEqual(shop["summary"]["en"],
                         "A made-up breach used by the tests. Read & learn.")
        self.assertEqual(shop["incident_date"], "2026-01-10")
        self.assertEqual(shop["added_date"], "2026-01-15")

    def test_insecure_disclosure_link_is_dropped(self):
        breaches = load_sample()
        self.assertIn("https://example.com/statement", breaches["hibp-SampleShop"]["sources"])
        self.assertEqual(breaches["hibp-SampleForum"]["sources"],
                         ["https://haveibeenpwned.com/Breach/SampleForum"])

    def test_one_invalid_entry_is_skipped(self):
        broken = {**HIBP[0], "Name": "Broken", "BreachDate": "not a date"}
        with contextlib.redirect_stderr(io.StringIO()) as warnings:
            breaches = bd.load_hibp(HIBP + [broken, "not an object"], min_breaches=1)
        self.assertEqual(len(breaches), 4)
        self.assertEqual(warnings.getvalue().count("warning: skipped"), 2)


class IncidentTests(unittest.TestCase):
    def test_valid_incident(self):
        [incident] = bd.load_incidents(INCIDENTS)
        self.assertEqual(incident["id"], "manual-sample-clinic-2026")
        self.assertEqual(incident["incident_date"], "2026-02-01")
        self.assertEqual(set(incident["summary"]), {"en", "fr"})

    def test_affected_is_optional(self):
        [incident] = bd.load_incidents(changed_incident(affected=None))
        self.assertIsNone(incident["affected"])

    def test_shipped_file_is_valid(self):
        bd.load_incidents((ROOT / "data" / "incidents.yml").read_text("utf-8"))

    def test_mistakes_stop_the_build(self):
        mistakes = {
            "missing title": {"title": None},
            "bad id": {"id": "Not Valid"},
            "bad status": {"status": "maybe"},
            "no source": {"sources": []},
            "insecure source": {"sources": ["http://example.com"]},
            "bad date": {"incident_date": "soon"},
            "dates in the wrong order": {"incident_date": "2026-02-11"},
            "negative number": {"affected": -1},
            "no data types": {"data_types": []},
            "missing French summary": {"summary": {"en": "Only English"}},
        }
        for name, changes in mistakes.items():
            with self.subTest(name), self.assertRaises(bd.BuildError):
                bd.load_incidents(changed_incident(**changes))

    def test_unreadable_file_stops_the_build(self):
        for text in ("", "incidents:", "incidents: [", "- just a list"):
            with self.subTest(text=text), self.assertRaises(bd.BuildError):
                bd.load_incidents(text)


class MergeTests(unittest.TestCase):
    def test_newest_added_first(self):
        merged = bd.merge(bd.load_hibp(HIBP, min_breaches=1), bd.load_incidents(INCIDENTS))
        self.assertEqual([breach["id"] for breach in merged], [
            "hibp-SampleForum", "manual-sample-clinic-2026", "hibp-SampleMalware",
            "hibp-SampleStealerLogs", "hibp-SampleShop"])

    def test_duplicate_ids_stop_the_build(self):
        incidents = bd.load_incidents(INCIDENTS)
        with self.assertRaises(bd.BuildError):
            bd.merge([], incidents + incidents)


class AdviceTests(unittest.TestCase):
    def advice_for(self, *types, **changes):
        breach = {"data_types": list(types), "labels": [], "domain": "shop.example", **changes}
        return bd.add_advice(breach, ADVICE)

    def test_most_urgent_first(self):
        breach = self.advice_for("Physical addresses", "Email addresses", "Passwords")
        self.assertEqual(breach["advice"], ["passwords", "email-addresses", "physical-addresses"])

    def test_every_required_type_has_advice(self):
        required = {
            "Passwords": "passwords", "Email addresses": "email-addresses",
            "Phone numbers": "phone-numbers", "Physical addresses": "physical-addresses",
            "Dates of birth": "birth-dates", "Bank account numbers": "bank-accounts",
            "Credit cards": "payment-cards", "Government issued IDs": "government-ids",
            "Security questions and answers": "security-questions",
        }
        for data_type, rule in required.items():
            with self.subTest(data_type):
                self.assertEqual(self.advice_for(data_type)["advice"], [rule])

    def test_unknown_type_gets_the_fallback(self):
        self.assertEqual(self.advice_for("Shoe sizes")["advice"], ["fallback"])
        self.assertEqual(self.advice_for("Shoe sizes", "Passwords")["advice"],
                         ["passwords", "fallback"])

    def test_malware_advice_comes_first(self):
        breach = self.advice_for("Passwords", labels=["stealer-log"])
        self.assertEqual(breach["advice"], ["malware", "passwords"])

    def test_phishing_warning(self):
        self.assertTrue(self.advice_for("Email addresses")["phishing_warning"])
        self.assertFalse(self.advice_for("Passwords")["phishing_warning"])
        self.assertFalse(self.advice_for("Email addresses", domain="")["phishing_warning"])
        self.assertFalse(
            self.advice_for("Email addresses", labels=["malware"])["phishing_warning"])

    def test_all_advice_has_both_languages(self):
        texts = ADVICE["rules"] + [ADVICE["fallback"], ADVICE["malware"], ADVICE["phishing"]]
        for text in texts:
            self.assertTrue(text["en"] and text["fr"])
        for language in ("en", "fr"):
            self.assertIn("{name}", ADVICE["phishing"][language])


class FeedTests(unittest.TestCase):
    def test_feed_is_limited_and_escaped(self):
        breach = {**bd.load_hibp(HIBP, min_breaches=1)[0], "name": "Fish & <Chips>"}
        root = ET.fromstring(bd.build_feed([breach] * 60, "https://site.example/"))
        items = root.findall("./channel/item")
        self.assertEqual(len(items), 50)
        self.assertEqual(items[0].findtext("title"), "Fish & <Chips>")
        self.assertEqual(items[0].findtext("pubDate"), "Thu, 15 Jan 2026 00:00:00 GMT")


class FailureTests(unittest.TestCase):
    def test_wrong_or_small_lists_are_refused(self):
        for bad_list in ([], HIBP, {"message": "error"}, None):
            with self.subTest(bad_list=type(bad_list)), self.assertRaises(bd.BuildError):
                bd.load_hibp(bad_list)

    def test_invalid_json_is_refused(self):
        with self.assertRaises(bd.BuildError):
            bd.parse_json(b"<html>not json</html>")

    def test_download_failure_is_reported(self):
        failure = urllib.error.URLError("no network")
        with mock.patch.object(bd.urllib.request, "urlopen", side_effect=failure):
            with self.assertRaises(bd.BuildError):
                bd.fetch_hibp()

    def test_failed_build_exits_with_an_error_and_writes_nothing(self):
        with mock.patch.object(bd, "fetch_hibp", side_effect=bd.BuildError("no network")), \
                mock.patch.object(bd, "write_site") as write_site, \
                mock.patch.object(sys, "argv", ["build_data.py"]):
            with self.assertRaises(SystemExit) as stopped:
                bd.main()
        self.assertEqual(stopped.exception.code, "error: no network")
        write_site.assert_not_called()

    def test_write_site_creates_every_file(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "_site"
            bd.write_site(output, [], ADVICE, b"<rss/>")
            names = {path.name for path in output.iterdir()}
        self.assertLessEqual(
            {"index.html", "app.js", "breaches.json", "advice.json", "feed.xml"}, names)


if __name__ == "__main__":
    unittest.main()
