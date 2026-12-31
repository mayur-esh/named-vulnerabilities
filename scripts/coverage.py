#!/usr/bin/env python3
"""How complete the dataset is without Vulnerability Garden, written to sources/coverage/coverage.json.

  write [--today YYYY-MM-DD]

Compares the data with the stored Garden copy (sources/vulnerability-garden/vulns.json):

- garden: the Garden's names, split into those in the data under the same name, those in the data
  under another name for the same CVE, those left out on purpose (sources/coverage/excluded-names.json)
  and the rest, which are listed as gaps.
- only_ours: names in the data that the Garden does not have.
- since_dated: for rows with date_added (recorded from 14 December 2026), how many names the data
  has that the Garden lacks, and for names in both, which listed it first and by how many days.
- garden_recent: the Garden's names from the last 30 days that the data lacks.

Only the standard library and the dataset's own scripts are used.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import named_vulns as nv  # noqa: E402
import name_leads as nl  # noqa: E402

ROOT = nv.ROOT
GARDEN = ROOT / "sources" / "vulnerability-garden" / "vulns.json"
EXCLUDED = ROOT / "sources" / "coverage" / "excluded-names.json"
OUT = ROOT / "sources" / "coverage" / "coverage.json"


def measure(garden: list[dict], rows: list[dict], no_cves: list[dict], excluded: set[str],
            today: dt.date) -> dict:
    key = nl.name_key
    ours: dict[str, dict] = {}
    for r in rows + no_cves:
        ours.setdefault(key(r.get("alias") or ""), r)
        for other in r.get("other_names_same_cve") or []:
            ours.setdefault(key(other if isinstance(other, str) else other.get("name", "")), r)
    names_by_cve: dict[str, list[str]] = {}
    for r in rows:
        names_by_cve.setdefault(r["cve"], []).append(r["alias"])
    seen, same, other, left_out, gaps = set(), 0, [], 0, []
    for e in garden:
        k = key(e["name"])
        if not k or k in seen:
            continue
        seen.add(k)
        if k in ours:
            same += 1
        elif any(c in names_by_cve for c in e["cves"]):
            other.append({"garden": e["name"], "ours": sorted({n for c in e["cves"] for n in names_by_cve.get(c, [])})})
        elif k in excluded:
            left_out += 1
        else:
            gaps.append({"name": e["name"], "garden_date": e["date_added"].isoformat() if e["date_added"] else None,
                         "cves": e["cves"]})
    garden_keys = {key(e["name"]) for e in garden}
    only = sorted({r["alias"] for r in rows + no_cves if key(r.get("alias") or "") not in garden_keys}, key=str.lower)
    first = {"ours_only": [], "ours_first": 0, "same_day": 0, "garden_first": 0, "garden_first_days": []}
    by_key = {key(e["name"]): e for e in garden}
    done = set()
    for r in rows + no_cves:
        k = key(r.get("alias") or "")
        added = nv.parse_date(r.get("date_added"))
        if added is None or k in done:
            continue
        done.add(k)
        g = by_key.get(k)
        if g is None:
            first["ours_only"].append(r["alias"])
        elif g["date_added"] is None:
            continue
        elif added < g["date_added"]:
            first["ours_first"] += 1
        elif added == g["date_added"]:
            first["same_day"] += 1
        else:
            first["garden_first"] += 1
            first["garden_first_days"].append((added - g["date_added"]).days)
    since = today - dt.timedelta(days=30)
    recent = [e for e in garden if e["date_added"] and e["date_added"] >= since]
    recent_missing = [e["name"] for e in recent if key(e["name"]) not in ours and key(e["name"]) not in excluded
                      and not any(c in names_by_cve for c in e["cves"])]
    return {
        "garden": {"names": len(seen), "same_name": same, "other_name_same_cve": len(other),
                   "left_out_on_purpose": left_out, "gaps": len(gaps)},
        "gaps": gaps,
        "other_names": other,
        "only_ours": {"count": len(only), "names": only},
        "since_dated": {**{k: v for k, v in first.items() if k != "ours_only"},
                        "ours_only": len(first["ours_only"]), "ours_only_names": sorted(first["ours_only"], key=str.lower)},
        "garden_last_30_days": {"names": len(recent), "missing": recent_missing},
    }


def cmd_write(a) -> int:
    today = dt.date.fromisoformat(a.today) if a.today else dt.datetime.now(dt.timezone.utc).date()
    garden = nl.garden_entries(GARDEN)
    excluded = {nl.name_key(x["name"]) for x in nv.load(EXCLUDED)["names"]}
    result = measure(garden, nv.load(nv.CVE_FILE), nv.load(nv.NO_CVE_FILE), excluded, today)
    doc = {"note": "Written by scripts/coverage.py after each name leads run.",
           "checked_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **result}
    nv.dump(OUT, doc)
    # The workflow health check reads checked_at from a last_checked.json in each source folder.
    nv.dump(OUT.with_name("last_checked.json"), {"note": "Written by scripts/coverage.py; the figures are in coverage.json.",
                                                "checked_at": doc["checked_at"]})
    g, s = result["garden"], result["since_dated"]
    print(f"Garden {g['names']} names: {g['same_name']} same name, {g['other_name_same_cve']} other name, "
          f"{g['left_out_on_purpose']} left out on purpose, {g['gaps']} gaps. Only ours: {result['only_ours']['count']}. "
          f"Since dated rows: {s['ours_only']} only ours, {s['ours_first']} ours first, {s['same_day']} same day, "
          f"{s['garden_first']} Garden first.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("write")
    s.add_argument("--today", help="the day to count the last 30 days back from, for tests")
    return cmd_write(p.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
