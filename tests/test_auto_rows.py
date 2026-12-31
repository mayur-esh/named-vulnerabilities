"""Tests for scripts/auto_rows.py: which leads become rows, and what a new row holds.

Run from the repository root:

  python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("auto_rows", ROOT / "scripts" / "auto_rows.py")
ar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ar)


def src(kind, url, pattern, title="", evidence=""):
    return {"kind": kind, "source": kind.replace("_", " ").title(), "url": url, "pattern": pattern,
            "title": title, "evidence": evidence}


def lead(name, cves, sources, status="new_name"):
    return {"key": name.lower(), "name": name, "status": status, "cves": cves, "sources": sources}


TRACKER = src("name_tracker", "https://x2shell.dev/#foo2shell", "tracker_entry", "Foo2Shell (CVE-2026-1000)")
BLOG = src("researcher_feed", "https://lab.example/posts/foo2shell", "naming_phrase", "We dubbed it Foo2Shell")
RECORD = {"cveMetadata": {"state": "PUBLISHED"},
          "containers": {"cna": {"affected": [{"vendor": "Acme", "product": "Widget"}],
                                 "problemTypes": [{"descriptions": [{"cweId": "CWE-94"}, {"cweId": "CWE-94"}]}]}}}


class Passes(unittest.TestCase):
    def test_two_sites_and_a_tie(self):
        self.assertEqual(ar.passes(lead("Foo2Shell", ["CVE-2026-1000"], [TRACKER, BLOG]), set(), set()),
                         (True, "CVE-2026-1000"))

    def test_rejections(self):
        cases = {
            "not a new name": lead("Foo2Shell", ["CVE-2026-1000"], [TRACKER, BLOG], status="known_name_new_cve"),
            "2 CVEs, not exactly one": lead("Foo2Shell", ["CVE-2026-1000", "CVE-2026-1001"], [TRACKER, BLOG]),
            "fewer than two web sites name it with a strong pattern": lead("Foo2Shell", ["CVE-2026-1000"], [TRACKER]),
            "no source ties the name to its CVE": lead("Foo2Shell", ["CVE-2026-1000"], [
                BLOG, src("community", "https://news.example/x", "quoted_name", "The \"Foo2Shell\" flaw")]),
        }
        for why, l in cases.items():
            self.assertEqual(ar.passes(l, set(), set()), (False, why), why)
        weak = lead("iMessage", ["CVE-2026-1000"], [src("community", "https://a.example/", "name_before_noun"),
                                                    src("community", "https://b.example/", "name_before_noun")])
        self.assertFalse(ar.passes(weak, set(), set())[0])
        self.assertEqual(ar.passes(lead("Foo2Shell", ["CVE-2026-1000"], [TRACKER, BLOG]), set(), {"foo2shell"}),
                         (False, "already in the data or added before"))

    def test_same_site_twice_is_one_site(self):
        twice = [TRACKER, src("name_tracker", "https://www.x2shell.dev/other", "tracker_entry")]
        self.assertFalse(ar.passes(lead("Foo2Shell", ["CVE-2026-1000"], twice), set(), set())[0])

    def test_cve_in_a_title_ties(self):
        talk = src("conference", "https://media.example/v/1", "title_lead", "Foo2Shell: CVE‑2026‑1000 explained")
        self.assertTrue(ar.passes(lead("Foo2Shell", ["CVE-2026-1000"], [BLOG, talk]), set(), set())[0])


class Row(unittest.TestCase):
    def test_new_row(self):
        now = dt.datetime(2026, 12, 31, 20, 0, tzinfo=dt.timezone.utc)
        kev = {"CVE-2026-1000": {"dateAdded": "2026-12-30", "knownRansomwareCampaignUse": "Unknown"}}
        r = ar.build_row(lead("Foo2Shell", ["CVE-2026-1000"], [TRACKER, BLOG]), "CVE-2026-1000", RECORD, kev, now)
        self.assertEqual(r["reference_url"], BLOG["url"])  # the researcher's page before the tracker
        self.assertEqual((r["in_kev"], r["kev_date_added"], r["kev_ransomware"]), (True, "2026-12-30", "Unknown"))
        self.assertEqual((r["date_added"], r["added_at"]), ("2026-12-31", "2026-12-31T20:00:00Z"))
        self.assertEqual(r["cwe"], ["CWE-94"])
        self.assertEqual(r["cve_record_affects"], "Acme Widget")
        self.assertEqual(r["cve_record_source"],
                         "https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/1xxx/CVE-2026-1000.json")
        self.assertEqual(r["exploitation_status"], "not_checked")
        self.assertIn("not reviewed by a person", r["checked_by"])
        self.assertEqual(r["name_cve_sources"], ["name_tracker", "researcher_page"])

    def test_record_path_groups(self):
        self.assertEqual(ar.record_path("CVE-2026-79062", "{year}/{group}xxx/{cve}"), "2026/79xxx/CVE-2026-79062")
        self.assertEqual(ar.record_path("CVE-2026-151656", "{year}/{group}xxx/{cve}"), "2026/151xxx/CVE-2026-151656")
        self.assertEqual(ar.record_path("CVE-2026-0999", "{year}/{group}xxx/{cve}"), "2026/0xxx/CVE-2026-0999")


if __name__ == "__main__":
    unittest.main()
