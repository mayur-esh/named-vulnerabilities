#!/usr/bin/env python3
"""Add rows to the data from name leads strong enough to need no person first.

  apply [--records-dir PATH] [--limit N] [--changes PATH] [--now ISO]

Reads sources/name-leads/leads.json and adds a row to data/named_cves_merged.json for each lead
that passes every test below, at most --limit rows a run (default 5):

1. The lead is a new name (status new_name), not a new CVE for a name already in the data. New
   CVEs for known names go wrong too easily: one article that covers four flaws pairs every name
   with every CVE.
2. It has exactly one CVE, and that CVE record is PUBLISHED in CVEProject/cvelistV5.
3. At least two sources on different web sites name it with a strong pattern (a naming phrase
   such as "dubbed", a name next to its CVE ID, a talk or post title that leads with the name, a
   quoted name next to a word such as vulnerability, or a name tracker entry).
4. At least one of those sources ties the name to that CVE: a tracker entry, a name next to the CVE
   ID, or the CVE ID in the same title or snippet.
5. The name was never added this way before. sources/name-leads/auto_added.json keeps every name
   added, so a row a person removes does not come back.

Each new row says in checked_by that it was added automatically and not reviewed. KEV fields come
from the stored CISA catalog copy; CWE and the affected product come from the CVE record.
--records-dir reads CVE records from saved files ({CVE}.json) instead of the network, for tests.
Only the standard library and the dataset's own scripts are used.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import named_vulns as nv  # noqa: E402

ROOT = nv.ROOT
LEADS = ROOT / "sources" / "name-leads" / "leads.json"
RECORD = ROOT / "sources" / "name-leads" / "auto_added.json"
KEV = ROOT / "sources" / "cisa-kev" / "known_exploited_vulnerabilities.json"
CVE_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{group}xxx/{cve}.json"
CVE_PAGE = "https://github.com/CVEProject/cvelistV5/blob/main/cves/{year}/{group}xxx/{cve}.json"
STRONG = {"naming_phrase", "name_cve_pair", "title_lead", "quoted_name", "tracker_entry"}
TIES = {"name_cve_pair", "tracker_entry"}
SOURCE_KINDS = {"researcher_feed": "researcher_page", "vendor_feed": "vendor_advisory",
                "mailing_list": "mailing_list", "name_tracker": "name_tracker", "community": "community_post",
                "conference": "conference_talk", "cve_record": "cve_record", "poc_repository": "poc_repository",
                "news": "news"}


def record_path(cve: str, template: str) -> str:
    _, year, num = cve.split("-")
    return template.format(year=year, group=num[:-3] or "0", cve=cve)


def fetch_record(cve: str, records_dir: Path | None) -> dict | None:
    if records_dir is not None:
        path = records_dir / f"{cve}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
    url = record_path(cve, CVE_RAW)
    req = urllib.request.Request(url, headers={"User-Agent": "named-vulnerabilities-data"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read(5 * 1024 * 1024))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            time.sleep(5 * (attempt + 1))
        except Exception:  # retried; a record that cannot be read means no row, never a guess
            time.sleep(5 * (attempt + 1))
    return None


def host(url: str) -> str:
    h = (urllib.parse.urlsplit(url).hostname or "").lower()
    return h[4:] if h.startswith("www.") else h


def strong_sources(lead: dict) -> list[dict]:
    return [s for s in lead.get("sources") or []
            if s.get("pattern") in STRONG and str(s.get("url", "")).startswith("https://")]


def ties_cve(source: dict, cve: str) -> bool:
    text = f"{source.get('title') or ''} {source.get('evidence') or ''}".translate(nv.DASHES).upper()
    return source.get("pattern") in TIES or cve in text


def passes(lead: dict, known: set[str], added: set[str]) -> tuple[bool, str]:
    key = lead.get("key") or ""
    if lead.get("status") != "new_name":
        return False, "not a new name"
    if key in known or key in added:
        return False, "already in the data or added before"
    cves = [nv.normalize_cve(c) for c in lead.get("cves") or []]
    if len(cves) != 1:
        return False, f"{len(cves)} CVEs, not exactly one"
    strong = strong_sources(lead)
    if len({host(s["url"]) for s in strong}) < 2:
        return False, "fewer than two web sites name it with a strong pattern"
    if not any(ties_cve(s, cves[0]) for s in strong):
        return False, "no source ties the name to its CVE"
    return True, cves[0]


def cwe_ids(record: dict) -> list[str]:
    out = []
    for pt in ((record.get("containers") or {}).get("cna") or {}).get("problemTypes") or []:
        for d in pt.get("descriptions") or []:
            c = d.get("cweId")
            if isinstance(c, str) and c.startswith("CWE-") and c not in out:
                out.append(c)
    return out


def affects(record: dict) -> str | None:
    for a in ((record.get("containers") or {}).get("cna") or {}).get("affected") or []:
        vendor, product = a.get("vendor"), a.get("product")
        parts = [p for p in (vendor, product) if isinstance(p, str) and p.strip() and p.lower() != "n/a"]
        if parts:
            return " ".join(dict.fromkeys(parts))
    return None


def build_row(lead: dict, cve: str, record: dict, kev: dict, now: dt.datetime) -> dict:
    strong = strong_sources(lead)
    # The page to show: a researcher's or vendor's own page first, then a tracker, then the rest.
    order = ["researcher_feed", "vendor_feed", "conference", "mailing_list", "name_tracker", "community"]
    ref = sorted(strong, key=lambda s: order.index(s["kind"]) if s["kind"] in order else len(order))[0]["url"]
    urls = list(dict.fromkeys(s["url"] for s in strong))
    record_page = record_path(cve, CVE_PAGE)
    hit = kev.get(cve)
    when = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    named_by = "; ".join(f"{s['source']} ({s['pattern'].replace('_', ' ')})" for s in strong)
    cwes = cwe_ids(record)
    row = {
        "cve": cve,
        "alias": lead["name"],
        "reference_url": ref,
        "real_world_attack": None,
        "attack_notes": None,
        "in_kev": bool(hit),
        "kev_date_added": hit.get("dateAdded") if hit else None,
        "kev_ransomware": hit.get("knownRansomwareCampaignUse") if hit else None,
        "discoverer": None,
        "feed_listed_date": None,
        "feed_listed_date_note": None,
        "date_added": now.date().isoformat(),
        "added_at": when,
        "real_world_attack_source": None,
        "name_cve_sources": sorted({SOURCE_KINDS.get(s["kind"], s["kind"]) for s in strong}),
        "cve_link_basis": "stated_by_source",
        "cve_link_relation": None,
        "cve_link_sources": urls + [record_page],
        "cve_link_note": f"Added automatically from name leads. Named by: {named_by}.",
        "moved_from_no_cve_file": False,
        "unconfirmed_candidate_cves": [],
        "other_names_same_cve": [],
        "discoverer_source": None,
        "exploitation_status": "not_checked",
        "threat_actors": [],
        "malware_or_tools": [],
        "campaigns": [],
        "first_seen_exploitation": None,
        "exploitation_sources": [],
        "exploitation_note": None,
        "cwe": cwes,
        "cwe_source": f"https://www.cve.org/CVERecord?id={cve}" if cwes else None,
        "cve_record_source": record_page,
        "checked_by": f"Added automatically by the name leads workflow at {when}; not reviewed by a person.",
    }
    product = affects(record)
    if product:
        row["cve_record_affects"] = product
    return row


def cmd_apply(a) -> int:
    now = dt.datetime.fromisoformat(a.now.replace("Z", "+00:00")) if a.now else dt.datetime.now(dt.timezone.utc)
    now = now.astimezone(dt.timezone.utc).replace(microsecond=0)
    leads = nv.load(LEADS).get("leads", [])
    rows, no_cves = nv.load(nv.CVE_FILE), nv.load(nv.NO_CVE_FILE)
    sys.path.insert(0, str(ROOT / "scripts"))
    import name_leads as nl  # noqa: E402  (name_key, the lead finder's own way of comparing names)
    known = {nl.name_key(r.get("alias") or "") for r in rows + no_cves}
    for r in rows:
        for other in r.get("other_names_same_cve") or []:
            known.add(nl.name_key(other if isinstance(other, str) else other.get("name", "")))
    record = nv.load(RECORD) if RECORD.exists() else {"note": "", "added": []}
    added_keys = {x["key"] for x in record["added"]}
    kev = {nv.normalize_cve(v["cveID"]): v for v in nv.load(KEV)["vulnerabilities"]}
    records_dir = Path(a.records_dir) if a.records_dir else None
    new_rows, skipped = [], []
    for lead in leads:
        ok, why = passes(lead, known, added_keys)
        if not ok:
            skipped.append({"name": lead.get("name"), "why": why})
            continue
        cve = why
        doc = fetch_record(cve, records_dir)
        if not doc or (doc.get("cveMetadata") or {}).get("state") != "PUBLISHED":
            skipped.append({"name": lead["name"], "why": f"CVE record {cve} not published"})
            continue
        if len(new_rows) >= a.limit:
            skipped.append({"name": lead["name"], "why": f"over the limit of {a.limit} rows a run; next run"})
            continue
        new_rows.append(build_row(lead, cve, doc, kev, now))
        added_keys.add(lead["key"])
        record["added"].append({"key": lead["key"], "name": lead["name"], "cve": cve,
                                "added_at": now.strftime("%Y-%m-%dT%H:%M:%SZ")})
    if new_rows:
        nv.dump(nv.CVE_FILE, rows + new_rows)
        record["note"] = ("Names that scripts/auto_rows.py added to the data. A name listed here is never "
                          "added again, so a row that a person removes stays removed.")
        nv.dump(RECORD, record)
    if a.changes:
        nv.dump(Path(a.changes), {"added": [{"alias": r["alias"], "cve": r["cve"], "reference_url": r["reference_url"]}
                                            for r in new_rows], "skipped": skipped})
    print(f"{len(new_rows)} row(s) added; {len(skipped)} lead(s) left for the sweep.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("apply")
    s.add_argument("--records-dir", help="saved CVE records ({CVE}.json), instead of the network")
    s.add_argument("--limit", type=int, default=5)
    s.add_argument("--changes", help="write the added and skipped leads here, for the issue")
    s.add_argument("--now", help="the time to record, for tests (YYYY-MM-DDTHH:MM:SSZ)")
    a = p.parse_args()
    return cmd_apply(a)


if __name__ == "__main__":
    raise SystemExit(main())
