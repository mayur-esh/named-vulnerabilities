#!/usr/bin/env python3
"""Threat actor and malware leads from KEVin, for a person to check. Never writes rows.

    python scripts/kevin_leads.py apply [--from-dir DIR] [--changes FILE] [--delay 0.6]

KEVin (https://kevin.gtfkd.com, by synfinner) serves each CISA KEV entry with
"openThreatData" that its code stores from AlienVault Open Threat Exchange (OTX),
where anyone can publish. For every CVE in the data that is in CISA KEV, this
asks KEVin and keeps only the curated fields, adversaries and malwareFamiles
(the community fields hold cut-off pulse titles and empty entries, so they are
left out). A name becomes a lead when no row of that CVE already names it in
threat_actors, malware_or_tools or campaigns, it is not the vulnerability's own
name, and it is not in sources/kevin/dismissed.json.

Leads go to sources/kevin/leads.json, with the day each was first seen. They are
leads, not findings: a lead goes into a row only when a person finds a source
that ties it to the CVE. --changes writes the leads new in this run, for the
workflow's issue. Requests are spaced --delay seconds apart, under KEVin's
published limit of 2 a second; a CVE KEVin cannot answer is listed, not guessed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import named_vulns as nv  # noqa: E402

API = "https://kevin.gtfkd.com/kev/{cve}"
DIR = ROOT / "sources" / "kevin"
LEADS = DIR / "leads.json"
DISMISSED = DIR / "dismissed.json"
FIELDS = {"adversaries": "adversary", "malwareFamiles": "malware"}  # KEVin spells it malwareFamiles.
MAX_BYTES = 2 * 1024 * 1024


def key(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", text.casefold())


def fetch(cve: str) -> dict | None:
    req = urllib.request.Request(API.format(cve=cve), headers={"User-Agent": "named-vulnerabilities-data", "Accept": "application/json"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read(MAX_BYTES))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            time.sleep(5 * (attempt + 1) if e.code == 429 else 2)
        except Exception:  # network or JSON error: retried, then listed as not answered
            time.sleep(2)
    raise RuntimeError("no answer")


def names_in(doc: dict) -> list[tuple[str, str]]:
    out = []
    for block in doc.get("openThreatData") or []:
        if not isinstance(block, dict):
            continue
        for field, kind in FIELDS.items():
            for name in block.get(field) or []:
                if isinstance(name, str) and name.strip() and len(name) <= 100 and (kind, name.strip()) not in out:
                    out.append((kind, name.strip()))
    return out


def known(name: str, texts: list[str]) -> bool:
    k = key(name)
    return bool(k) and any(k in key(t) or (len(key(t)) >= 4 and key(t) in k) for t in texts)


def cmd_apply(a) -> int:
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    rows = nv.load(nv.CVE_FILE)
    by_cve: dict[str, list[dict]] = {}
    for r in rows:
        if r.get("in_kev"):
            by_cve.setdefault(r["cve"], []).append(r)
    old = json.loads(LEADS.read_text(encoding="utf-8")) if LEADS.exists() else {}
    first_seen = {(l["cve"], l["kind"], key(l["name"])): l["first_seen"] for l in old.get("leads", [])}
    dismissed = {key(n) for n in (json.loads(DISMISSED.read_text(encoding="utf-8")) if DISMISSED.exists() else [])}

    leads, failed, new = [], [], []
    for i, cve in enumerate(sorted(by_cve)):
        try:
            if a.from_dir:
                path = a.from_dir / f"{cve}.json"
                doc = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
            else:
                if i:
                    time.sleep(a.delay)
                doc = fetch(cve)
        except Exception:
            failed.append(cve)
            continue
        if not doc:
            continue
        group = by_cve[cve]
        texts = [t for r in group for f in ("threat_actors", "malware_or_tools", "campaigns") for t in r.get(f) or []]
        aliases = [r["alias"] for r in group]
        for kind, name in names_in(doc):
            k = key(name)
            if k in dismissed or known(name, texts) or any(k == key(al) or k in key(al) for al in aliases):
                continue
            lid = (cve, kind, k)
            seen = first_seen.get(lid, today)
            lead = {"cve": cve, "names": sorted(set(aliases)), "kind": kind, "name": name, "first_seen": seen}
            leads.append(lead)
            if lid not in first_seen:
                new.append(lead)

    DIR.mkdir(parents=True, exist_ok=True)
    nv.dump(LEADS, {
        "note": "Written by scripts/kevin_leads.py. Leads from KEVin's adversaries and malwareFamiles fields (stored from AlienVault OTX), not findings: a lead goes into a row only when a person finds a source that ties it to the CVE. Add a name to dismissed.json to stop it coming back.",
        "source": "https://kevin.gtfkd.com",
        "checked_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kev_cves_asked": len(by_cve),
        "kev_cves_not_answered": failed,
        "leads": leads,
    })
    if not DISMISSED.exists():
        nv.dump(DISMISSED, [])
    if a.changes:
        a.changes.write_text(json.dumps({"new": new, "total": len(leads), "not_answered": len(failed)}, indent=1), encoding="utf-8")
    print(f"KEVin leads: {len(by_cve)} KEV CVEs asked, {len(failed)} not answered, {len(leads)} lead(s), {len(new)} new.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    ap = sub.add_parser("apply")
    ap.add_argument("--from-dir", type=Path)
    ap.add_argument("--changes", type=Path)
    ap.add_argument("--delay", type=float, default=0.6)
    return cmd_apply(p.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
