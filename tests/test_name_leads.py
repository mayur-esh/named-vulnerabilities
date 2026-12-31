"""Tests for scripts/name_leads.py: the name patterns, feed parsing, the CVE change log cursor,
the leads file and reading CVE records from a partial clone. No network is used.

Run from the repository root:

  python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("name_leads", ROOT / "scripts" / "name_leads.py")
nl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nl)


def known(names=(), cves=None):
    """A Known built from a small data folder, with the real data's name parts."""
    tmp = Path(tempfile.mkdtemp(prefix="name-leads-test-"))
    rows = [{"alias": n, "cve": (cves or {}).get(n)} for n in names]
    (tmp / "named_cves_merged.json").write_text(json.dumps([r for r in rows if r["cve"]]))
    (tmp / "named_vulns_no_cve.json").write_text(json.dumps([r for r in rows if not r["cve"]]))
    k = nl.Known(tmp, ROOT / "sources" / "name-leads" / "ignore.json")
    k.parts = nl.Known(ROOT / "data", None).parts
    k.add_products(["Microsoft", "Internet Information Services (IIS)", "Oracle Database", "PowerShell"])
    shutil.rmtree(tmp)
    return k


def names(text, k=None, prose=True, title=None, title_names=False):
    return {f["name"]: f["pattern"] for f in nl.find_names(text, k or known(), prose, title, title_names)}


class Patterns(unittest.TestCase):
    def test_naming_phrases(self):
        self.assertEqual(names("Researchers have built a browser attack called GPUScope that lets one page spy."),
                         {"GPUScope": "naming_phrase"})
        self.assertIn("Dirty Wrap", names('The flaw, dubbed "Dirty Wrap", lets a container write the page cache.'))

    def test_name_next_to_cve(self):
        self.assertEqual(names("CVE-2026-127507 (Oracle24Shell): 24-year-old Oracle Database flaw")["Oracle24Shell"],
                         "name_cve_pair")
        self.assertEqual(names("lateral movement through Dirty Wrap (CVE-2026-145930) page cache writes")["Dirty Wrap"],
                         "name_cve_pair")
        self.assertIn("usb2shell", names("Tracking usb2shell (CVE-2026-98232), the Linux kernel SCSI CDL bug"))

    def test_name_before_flaw_word(self):
        self.assertIn("NemesIIS", names("Attackers exploited the NemesIIS vulnerability to breach a server."))
        self.assertIn("PickBucket", names("Act Security uncovers PickBucket flaw in 30+ storage products"))

    def test_researcher_titles(self):
        self.assertEqual(names("AVasion: Jailbreaking Gemini Models with Audio\nAn attack on the model.",
                               title="AVasion: Jailbreaking Gemini Models with Audio", title_names=True),
                         {"AVasion": "title_lead"})
        t = "Oh SnApigee! How a vulnerability chain left customer data exposed"
        self.assertIn("SnApigee", names(t, title=t, title_names=True))
        self.assertNotIn("SnApigee", names(t, title=t))  # news titles do not use this pattern

    def test_not_names(self):
        self.assertEqual(names("Improper Neutralization ('SQL Injection') vulnerability in a plugin."), {})
        self.assertEqual(names("A function called GetValue in the parser has an overflow vulnerability.",
                               prose=False), {})
        self.assertEqual(names("A new Android malware called GhostBroker packs 133 exploits."), {})
        self.assertEqual(names("escapeHtml() fails to escape quotes, a cross-site scripting flaw.", prose=False), {})
        self.assertEqual(names("commit b52a8dd142c5a2b75748362a30ca50112a1bad72 fixes the bug", prose=False), {})
        self.assertEqual(names("A remote code execution vulnerability exists when PowerShell improperly handles input."),
                         {})

    def test_cve_records_keep_only_clear_patterns(self):
        text = "Halo Status: Zero day vulnerability found in the /api/tickets endpoint\nHuntress: Halo2Shell HaloPSA"
        self.assertEqual(names(text, prose=False), {"Halo2Shell": "name_shape"})
        self.assertEqual(names("RootCerts and DirtyBit settings are not checked, a bypass vulnerability.",
                               prose=False), {})


class Feeds(unittest.TestCase):
    RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
      <item><title>Week in review</title><link>https://example.org/a</link>
      <pubDate>Mon, 28 Dec 2026 14:50:18 +0000</pubDate><description>&lt;p&gt;text&lt;/p&gt;</description></item>
      <item><title>no link</title></item></channel></rss>"""
    ATOM = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>t</title>
      <entry><title>Testing zlib</title><link rel="self" href="https://example.org/self"/>
      <link rel="alternate" href="https://example.org/b"/><link rel="replies" href="https://example.org/r"/>
      <published>2026-12-10T00:00:00Z</published><summary>s</summary></entry></feed>"""

    def test_rss_and_atom(self):
        rss = nl.parse_feed(self.RSS)
        self.assertEqual([(i["title"], i["link"], i["published"], i["text"]) for i in rss],
                         [("Week in review", "https://example.org/a", "2026-12-28T14:50:18Z", "text")])
        atom = nl.parse_feed(self.ATOM)
        self.assertEqual((atom[0]["link"], atom[0]["published"]), ("https://example.org/b", "2026-12-10T00:00:00Z"))

    def test_own_name_dates_and_web_pages(self):
        items = [{"title": "How to Export VulnCheck Canary Data to VictoriaLogs", "link": "https://example.org/v",
                  "published": "2026-12-28T00:00:00Z", "text": "exploitation of a vulnerability"},
                 {"title": "28th December: Threat Intelligence Report", "link": "https://example.org/t",
                  "published": "2026-12-28T00:00:00Z", "text": "new vulnerabilities and attacks"}]
        items.append({"title": "SCHUTZWERK-SA-2026-002: Privilege Escalation in Visual Guard",
                      "link": "https://example.org/s", "published": "2026-12-28T00:00:00Z", "text": ""})
        hits = nl.scan_items(items, {"kind": "researcher_feed", "source": "VulnCheck Blog", "id": "vulncheck"},
                             None, known())
        self.assertEqual(hits, [])
        cache = Path(tempfile.mkdtemp(prefix="name-leads-feed-"))
        try:
            (cache / "x.xml").write_bytes(b"<!DOCTYPE html><html><body>Just a moment</body></html>")
            out = nl.download_feeds([{"id": "x", "url": "https://example.org/x"}], "r", cache, offline=True)
            self.assertIn("web page", out["x"][1])
        finally:
            shutil.rmtree(cache)

    def test_hacker_news_search(self):
        story = {"title": "PickBucket: Vulnerability in S3 Implementation Let Attackers Steal Private Files",
                 "url": "https://act.security/resources/pickbucket-s3-vulnerability",
                 "created_at": "2026-12-15T16:31:14Z", "objectID": "50906943"}
        body = json.dumps({"hits": [
            story,
            {"title": "LiteLLM is being exploited", "created_at": "2026-12-23T17:33:10Z", "objectID": "51026157"},
            {"title": "Plain http", "url": "http://example.org/", "created_at": None, "objectID": "1"},
            {"title": "Banned", "url": "http://thehackernews.com/x", "created_at": None, "objectID": "2"},
            {"title": None, "objectID": "3"}]}).encode()
        items = nl.parse_hn_search(body)
        self.assertEqual([i["link"] for i in items], [story["url"], "https://news.ycombinator.com/item?id=51026157",
                                                      "https://news.ycombinator.com/item?id=1"])
        self.assertEqual(items[0]["published"], "2026-12-15T16:31:14Z")
        hits = nl.scan_items(items, {"kind": "community", "source": "Hacker News (news.ycombinator.com)"}, None, known())
        self.assertEqual([(h["name"], h["url"]) for h in hits], [("PickBucket", story["url"])])
        with self.assertRaises(KeyError):
            nl.parse_hn_search(b'{"message": "error"}')

    def test_mastodon_items_without_titles(self):
        body = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>#0day</title>
          <item><link>https://mastodon.social/@lab/1</link><pubDate>Tue, 29 Dec 2026 12:01:48 +0000</pubDate>
          <description>&lt;p&gt;We found a kernel flaw we dubbed GhostRing, fixed today.&lt;/p&gt;</description></item>
          <item><link>http://mastodon.social/@lab/2</link><description>plain http is skipped</description></item>
        </channel></rss>"""
        self.assertEqual(nl.parse_feed(body), [])
        items = nl.parse_feed(body, untitled=True)
        self.assertEqual([i["link"] for i in items], ["https://mastodon.social/@lab/1"])
        self.assertTrue(items[0]["title"].startswith("We found a kernel flaw"))
        hits = nl.scan_items(items, {"kind": "community", "source": "Mastodon #0day"}, None, known())
        self.assertEqual([h["name"] for h in hits], ["GhostRing"])

    def test_conference_talk_titles(self):
        titles = ["frag8: How One WiFi Driver Bug Hits Every Router That Ships It", "40C3: Opening Ceremony",
                  "Notes from AI Hell", "arm64: A Tour of the New Instructions"]
        items = [{"title": t, "link": f"https://media.ccc.de/v/{i}", "published": None, "text": ""}
                 for i, t in enumerate(titles)]
        meta = {"kind": "conference", "source": "media.ccc.de recordings", "id": "media-ccc"}
        self.assertEqual([h["name"] for h in nl.scan_items(items, meta, None, known())], ["frag8"])
        # The same title in a news feed does not give a lower-case name such as frag8.
        news = {"kind": "community", "source": "Hacker News (news.ycombinator.com)"}
        self.assertEqual([h["name"] for h in nl.scan_items(items, news, None, known())], [])

    def test_banned_source_is_skipped(self):
        items = [{"title": "Researchers dubbed it ZeroBleed vulnerability", "link": "https://thehackernews.com/x",
                  "published": "2026-12-28T00:00:00Z"}]
        self.assertEqual(nl.scan_items(items, {"kind": "news_feed", "source": "x"}, None, known()), [])


class Cursor(unittest.TestCase):
    LOG = [
        {"fetchTime": "2026-12-29T10:00:00Z", "new": [{"cveId": "CVE-2026-2"}], "updated": [{"cveId": "CVE–2026–1000"}]},
        {"fetchTime": "2026-12-28T10:00:00Z", "new": [{"cveId": "CVE-2026-1001"}], "updated": []},
    ]

    def test_changes_after_the_cursor_only(self):
        ids, newest, covered = nl.changed_since(self.LOG, "2026-12-28T12:00:00Z")
        self.assertEqual(ids, {"CVE-2026-1000": "updated"})  # dashes normalised, too-short ID dropped
        self.assertEqual(newest, "2026-12-29T10:00:00Z")
        self.assertTrue(covered)

    def test_gap_is_reported(self):
        _, _, covered = nl.changed_since(self.LOG, "2026-12-01T00:00:00Z")
        self.assertFalse(covered)


class Leads(unittest.TestCase):
    def test_statuses_and_dedup(self):
        k = known(["NemesIIS"], {"NemesIIS": "CVE-2026-142748"})
        now = dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc)
        hit = lambda name, cves, url: {"name": name, "cves": cves, "url": url, "kind": "news_feed",
                                       "source": "s", "pattern": "naming_phrase", "evidence": "e"}
        leads, seen = {}, {}
        touched = nl.merge([hit("NemesIIS", ["CVE-2026-142748"], "https://a"),
                            hit("NemesIIS", ["CVE-2026-145705"], "https://b"),
                            hit("GPUScope", [], "https://c"), hit("GPUScope", [], "https://c")],
                           leads, k, now, seen)
        by = {l["name"]: l for l in leads["leads"]}
        self.assertEqual(by["NemesIIS"]["status"], "known_name_new_cve")
        self.assertEqual(by["NemesIIS"]["cves"], ["CVE-2026-145705"])
        self.assertEqual(len(by["GPUScope"]["sources"]), 1)
        self.assertEqual(len(touched), 2)
        self.assertEqual(set(seen), {"nemesiis", "gpuscope"})
        k2 = known(["PHP2Shell (PHPocalypse)"], {"PHP2Shell (PHPocalypse)": "CVE-2026-109618"})
        self.assertEqual(nl.merge([hit("PHPocalypse", ["CVE-2026-1"], "https://d")], {}, k2, now), [])
        old = now + dt.timedelta(days=61)
        nl.merge([], leads, k, old)
        self.assertEqual(leads["leads"], [])


class Settle(unittest.TestCase):
    def lead(self, name, cves=(), source="Some Blog", status="new_name"):
        return {"key": nl.name_key(name), "name": name, "status": status, "cves": list(cves),
                "sources": [{"source": source, "url": "https://x"}], "confidence": "low",
                "first_seen": "2026-12-29T00:00:00Z", "last_seen": "2026-12-29T00:00:00Z"}

    def test_settled_leads_are_taken_out(self):
        k = known(["NemesIIS"], {"NemesIIS": "CVE-2026-142748"})
        k.ignored.add(nl.name_key("WinBtrfs"))
        leads = {"leads": [
            self.lead("NemesIIS", ["CVE-2026-142748"]),
            self.lead("WinBtrfs"),
            self.lead("28th December"),
            self.lead("VulnCheck", source="VulnCheck Blog"),
            self.lead("GPUScope", ["CVE-2026-1"]),
        ]}
        settled = {x["name"]: x["why"] for x in nl.settle(leads, k)}
        self.assertEqual(settled, {"NemesIIS": "in the data with these CVEs", "WinBtrfs": "on the ignore list",
                                   "28th December": "a date, not a name",
                                   "VulnCheck": "the name of the feed it came from"})
        self.assertEqual([l["name"] for l in leads["leads"]], ["GPUScope"])

    def test_a_name_now_in_the_data_keeps_only_its_missing_cves(self):
        k = known(["NemesIIS"], {"NemesIIS": "CVE-2026-142748"})
        leads = {"leads": [self.lead("NemesIIS", ["CVE-2026-142748", "CVE-2026-145705"])]}
        self.assertEqual(nl.settle(leads, k), [])
        self.assertEqual(leads["leads"][0]["status"], "known_name_new_cve")
        self.assertEqual(leads["leads"][0]["cves"], ["CVE-2026-145705"])


    def test_a_cve_the_row_already_lists_as_a_candidate_is_not_news(self):
        tmp = Path(tempfile.mkdtemp(prefix="name-leads-test-"))
        (tmp / "named_cves_merged.json").write_text(json.dumps(
            [{"alias": "Able2Shell", "cve": "CVE-2026-90436"}]))
        (tmp / "named_vulns_no_cve.json").write_text(json.dumps(
            [{"alias": "4EverAble2Shell", "cve": None, "later_cve_unconfirmed_candidates": ["CVE-2026-90436"]}]))
        k = nl.Known(tmp, None)
        shutil.rmtree(tmp)
        now = dt.datetime(2026, 12, 30, tzinfo=dt.timezone.utc)
        h = {"name": "4EverAble2Shell", "cves": ["CVE-2026-90436"], "url": "https://t", "kind": "name_tracker",
             "source": "something2shell", "pattern": "tracker_entry", "evidence": "e", "title": "t"}
        self.assertEqual(nl.merge([h], {}, k, now), [])
        self.assertEqual(k.by_cve["CVE-2026-90436"], {"Able2Shell"})
        leads = {"leads": [self.lead("4EverAble2Shell", ["CVE-2026-90436", "CVE-2026-2"], status="known_name_new_cve")]}
        self.assertEqual(nl.settle(leads, k), [])
        self.assertEqual(leads["leads"][0]["cves"], ["CVE-2026-2"])

class Trackers(unittest.TestCase):
    MD = """# Something2shell

| Name | Product | CVE | Disclosed | Status | CISA KEV added |
|---|---|---|---|---|---|
| [SIP2Shell](#sip2shell) | FreeSWITCH | CVE-2026-116779 | 2026-10-28 | **Exploited** | 2026-11-09 |
| [CWP2Shell](#cwp2shell) | Control Web Panel | CVE-2026-73695 +9 | 2026-11-03 | Public PoC | - |
| [Java2Shell](#java2shell) | OpenJDK | CVE-2026-114938 | 2026-11-17 | Public PoC | - |
| [4HTTP2Shell](#4http2shell) | Cacti | No CVE (GHSA-5x85-g4vc-gq53) | 2026-11-26 | Public PoC | - |

### CWP2Shell

- **CVEs:** CVE-2026-73695 to CVE-2026-73697, CVE-2026-77876 to CVE-2026-77881 and CVE-2026-104080. Named by VulnCheck.
- **Affected:** before 1.29; CVE-2026-99999 is a different bug.

### Java2Shell

- **CVEs:** CVE-2026-114938.
"""
    FEED = {"id": "t", "source": "tracker", "kind": "name_tracker", "format": "markdown_table", "url": "https://x/README.md",
            "page_url": "https://github.com/a/b"}

    def test_markdown_table(self):
        items = {i["name"]: i for i in nl.parse_tracker(self.MD.encode(), self.FEED)}
        self.assertEqual(items["SIP2Shell"]["cves"], ["CVE-2026-116779"])
        self.assertEqual(items["SIP2Shell"]["link"], "https://github.com/a/b#sip2shell")
        self.assertEqual(items["SIP2Shell"]["published"], "2026-10-28T00:00:00Z")
        self.assertEqual(len(items["CWP2Shell"]["cves"]), 10)
        self.assertNotIn("CVE-2026-99999", items["CWP2Shell"]["cves"])
        self.assertEqual(items["4HTTP2Shell"]["cves"], [])

    def test_x2shell_json(self):
        body = json.dumps({"vulnerabilities": [
            {"slug": "escape2shell", "name": "Escape2Shell", "aliases": [], "cves": ["CVE-2026-128988"],
             "disclosedDate": "2026-12-17", "component": "PHP"},
            {"slug": "iis2shell", "name": "IIS2Shell", "aliases": ["NemesIIS"], "cves": ["CVE-2026-142748"],
             "disclosedDate": "2026-12-08"},
            {"name": 5}]}).encode()
        feed = dict(self.FEED, format="x2shell_json", page_url="https://x2shell.dev/")
        items = {i["name"]: i for i in nl.parse_tracker(body, feed)}
        self.assertEqual(set(items), {"Escape2Shell", "IIS2Shell"})
        self.assertEqual(items["Escape2Shell"]["link"], "https://x2shell.dev/#escape2shell")
        k = known(["NemesIIS"], {"NemesIIS": "CVE-2026-142748"})
        hits = {h["name"]: h for h in nl.tracker_hits(list(items.values()), feed, k)}
        self.assertIn("NemesIIS", hits)  # the name the data already uses
        self.assertIn("also called IIS2Shell", hits["NemesIIS"]["evidence"])

    def test_statuses_from_a_tracker(self):
        k = known(["Java4Shell", "CWP2Shell"], {"Java4Shell": "CVE-2026-114938", "CWP2Shell": "CVE-2026-73695"})
        items = nl.parse_tracker(self.MD.encode(), self.FEED)
        leads = {}
        nl.merge(nl.tracker_hits(items, self.FEED, k), leads, k, dt.datetime(2026, 12, 30, tzinfo=dt.timezone.utc))
        by = {l["name"]: l for l in leads["leads"]}
        self.assertEqual(by["SIP2Shell"]["status"], "new_name")
        self.assertEqual(by["Java2Shell"]["status"], "other_name_known_cve")
        self.assertEqual(by["Java2Shell"]["known_as"], ["Java4Shell"])
        self.assertEqual(by["CWP2Shell"]["status"], "known_name_new_cve")
        self.assertEqual(len(by["CWP2Shell"]["cves"]), 9)
        self.assertEqual(by["SIP2Shell"]["confidence"], "medium")


class StrongNames(unittest.TestCase):
    def test_names_with_symbols_or_capitals_after_dubbed(self):
        self.assertEqual(names("The bug, dubbed glib*hit, affects GLib and lets attackers run code.").get("glib*hit"),
                         "naming_phrase")
        self.assertIn("THE TCP RCE", names('Researchers dubbed the flaw "THE TCP RCE", a remote code execution '
                                           'vulnerability in the Linux kernel.'))
        found = names("A new vulnerability dubbed Yo!Shell lets attackers bypass checks.")
        self.assertIn("Yo!Shell", found)
        self.assertNotIn("Yo", found)

    def test_still_not_names(self):
        self.assertEqual(names("The malware dubbed Foo*Bar steals data."), {})
        self.assertNotIn("SECURITY ADVISORY", names("SECURITY ADVISORY: a vulnerability in the server."))

    def test_a_product_next_to_a_known_cve_is_not_a_lead(self):
        k = known(["glib*hit"], {"glib*hit": "CVE-2026-136270"})
        hit = {"name": "GLib", "cves": ["CVE-2026-136270"], "url": "https://a", "kind": "news_feed",
               "source": "s", "pattern": "name_cve_pair", "evidence": "e"}
        self.assertEqual(nl.merge([hit], {}, k, dt.datetime(2026, 12, 30, tzinfo=dt.timezone.utc)), [])


class Records(unittest.TestCase):
    def test_reads_changed_records_from_a_partial_clone(self):
        tmp = Path(tempfile.mkdtemp(prefix="name-leads-git-"))
        try:
            src = tmp / "src"
            rec = src / "cves" / "2026" / "1xxx"
            rec.mkdir(parents=True)
            doc = {"cveMetadata": {"state": "PUBLISHED"}, "containers": {"cna": {
                "title": "Foo2Shell", "descriptions": [{"lang": "en", "value": "A flaw dubbed Foo2Shell."}],
                "affected": [{"vendor": "Acme", "product": "Widget"}]}}}
            (rec / "CVE-2026-1000.json").write_text(json.dumps(doc))
            (rec / "CVE-2026-1001.json").write_text(json.dumps(doc))
            git = lambda *a, cwd=src: subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)
            git("init", "-q")
            git("config", "uploadpack.allowFilter", "true")
            git("config", "uploadpack.allowAnySHA1InWant", "true")
            git("add", ".")
            git("-c", "user.name=t", "-c", "user.email=t@example.org", "commit", "-q", "-m", "x")
            git("clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout", src.as_uri(), str(tmp / "c"),
                cwd=tmp)
            records, missing = nl.read_records(tmp / "c", ["CVE-2026-1000", "CVE-2026-9999"])
            self.assertEqual(list(records), ["CVE-2026-1000"])
            self.assertEqual(missing, 1)
            k = known()
            docs, _ = nl.load_records(tmp / "c", {"CVE-2026-1000"}, k)
            self.assertIn("widget", k.products)
            hits = nl.scan_records({"CVE-2026-1000": "new"}, docs, k)
            self.assertEqual([(h["name"], h["cves"]) for h in hits], [("Foo2Shell", ["CVE-2026-1000"])])
        finally:
            shutil.rmtree(tmp)


class Files(unittest.TestCase):
    def test_config_files(self):
        feeds = json.loads((ROOT / "sources" / "name-leads" / "feeds.json").read_text())["feeds"]
        self.assertEqual(len({f["id"] for f in feeds}), len(feeds))
        for f in feeds:
            self.assertTrue(f["url"].startswith("https://"), f["id"])
            self.assertFalse(nl.is_banned(f["url"]), f["id"])
            self.assertIn(f["kind"], ("researcher_feed", "vendor_feed", "mailing_list", "research_papers",
                                      "community", "name_tracker", "conference"))
            if f["kind"] == "community":
                self.assertIn(f.get("format"), ("hn_search_json", "mastodon_rss"), f["id"])
            if f.get("format") == "mastodon_rss":
                self.assertEqual(f["kind"], "community", f["id"])
            if f["kind"] == "name_tracker":
                self.assertIn(f.get("format"), ("markdown_table", "x2shell_json"), f["id"])
            if f.get("format") == "html_index":
                self.assertEqual(f["kind"], "researcher_feed", f["id"])
                re.compile(f["item_path"])
        json.loads((ROOT / "sources" / "name-leads" / "ignore.json").read_text())



class NewsPages(unittest.TestCase):
    FEED = {"id": "lab", "url": "https://lab.example/en/news", "format": "html_index",
            "item_path": r"/en/news/\d{4}-\d{2}-\d{2}(?:-\d+)?",
            "labels": ["Research & Development", "Competitions & Events"]}
    PAGE = b"""<!doctype html><html><body><nav><a href="/en/news">News</a><a href="/en/about">About</a></nav>
    <ul>
    <li><a href="/en/news/2026-12-28-2"><time datetime="2026-12-28">2026-12-28</time><span>Research &amp; Development</span>
      <h3>Lab discovers RootRelic in rsyslog</h3><p>We call it RootRelic (CVE-2026-151656).</p><span>Read more &#8599;</span></a></li>
    <li><a href="https://lab.example/en/news/2026-12-12"><div>2026-12-12</div><div>Research &amp; Development</div>
      <div>FakeReply: A D-Bus Vulnerability Allows Privilege Escalation to Root</div><div>Present since 2002.</div></a></li>
    <li><a href="/en/news/2026-12-12">duplicate link to the same post</a></li>
    <li><a href="https://elsewhere.example/en/news/2026-12-01">another site</a></li>
    </ul></body></html>"""

    def test_reads_each_post_link(self):
        items = nl.parse_html_index(self.PAGE, self.FEED)
        self.assertEqual([(i["title"], i["link"], i["published"]) for i in items], [
            ("Lab discovers RootRelic in rsyslog", "https://lab.example/en/news/2026-12-28-2", "2026-12-28T00:00:00Z"),
            ("FakeReply: A D-Bus Vulnerability Allows Privilege Escalation to Root",
             "https://lab.example/en/news/2026-12-12", "2026-12-12T00:00:00Z")])
        self.assertEqual(items[0]["text"], "We call it RootRelic (CVE-2026-151656).")
        self.assertEqual(items[1]["text"], "Present since 2002.")

    def test_names_come_through_the_usual_scan(self):
        items = nl.parse_html_index(self.PAGE, self.FEED)
        hits = nl.scan_items(items, {"id": "lab", "source": "Lab news", "kind": "researcher_feed"}, None, known())
        self.assertEqual({h["name"] for h in hits} >= {"RootRelic", "FakeReply"}, True)
        self.assertEqual(next(h for h in hits if h["name"] == "RootRelic")["cves"], ["CVE-2026-151656"])

    def test_a_page_without_post_links_is_an_error(self):
        with self.assertRaises(ValueError):
            nl.parse_html_index(b"<html><body><p>Checking your browser</p></body></html>", self.FEED)

if __name__ == "__main__":
    unittest.main()
