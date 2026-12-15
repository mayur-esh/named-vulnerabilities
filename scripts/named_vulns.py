#!/usr/bin/env python3
"""Validate, refresh and bundle the named vulnerabilities dataset.

Commands:
  validate [--fix]          Check both data files and metadata.json. --fix rewrites
                            look-alike dashes in CVE IDs to the ASCII hyphen.
  kev --catalog PATH_OR_URL Refresh in_kev, kev_date_added and kev_ransomware from a
      [--check]             CISA KEV JSON catalog. --check writes nothing and exits 1
                            when the data would change.
  build [--check]           Write dist/named-vulnerabilities.json, the file the
                            WordPress plugin reads. --check exits 1 when the committed
                            bundle is out of date.

Only the Python standard library and jsonschema are used.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import unicodedata
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
SCHEMA = ROOT / "schema"
CVE_FILE = DATA / "named_cves_merged.json"
NO_CVE_FILE = DATA / "named_vulns_no_cve.json"
META_FILE = DATA / "metadata.json"
BUNDLE_FILE = ROOT / "dist" / "named-vulnerabilities.json"
BUNDLE_SCHEMA_VERSION = 1

KEV_DEFAULT_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
# Characters that look like a hyphen and have turned up in pasted CVE IDs.
DASHES = dict.fromkeys(map(ord, "‐‑‒–—―−﹘﹣－"), "-")

# Fields the plugin renders. Everything else stays in the repository only.
CVE_BUNDLE_FIELDS = (
    "cve", "alias", "reference_url", "reference_url_used_instead", "real_world_attack",
    "attack_notes", "in_kev", "kev_date_added", "kev_ransomware",
    "exploitation_status", "threat_actors",
    "malware_or_tools", "campaigns", "first_seen_exploitation", "exploitation_sources",
    "cve_link_relation", "cve_link_sources", "cve_id_as_written_in_source",
    "unconfirmed_candidate_cves", "cve_record_affects", "cwe", "feed_listed_date",
)
NO_CVE_BUNDLE_FIELDS = (
    "alias", "reference_url", "exploitation_status", "threat_actors", "malware_or_tools",
    "campaigns", "first_seen_exploitation", "exploitation_sources", "exploitation_note",
    "cwe", "feed_listed_date",
)


URL_FIELDS = ("reference_url", "reference_url_used_instead", "exploitation_sources", "cve_link_sources",
              "discoverer_source")
CLAIM_STATUSES = {"exploited_in_wild", "exploited_in_wild_via_linked_cves", "reported_exploited_unverified",
                  "exploitation_attempts_seen"}
BANNED_HOSTS = ("thehackernews.com",)


def is_banned_source(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    return any(host == h or host.endswith("." + h) for h in BANNED_HOSTS)


def load(path: Path):
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def dump(path: Path, obj) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2)
    tmp.replace(path)


def normalize_cve(value: str) -> str:
    return unicodedata.normalize("NFKC", value).translate(DASHES).strip().upper()


def schema_errors(name: str, instance) -> list[str]:
    validator = Draft202012Validator(load(SCHEMA / f"{name}.schema.json"))
    out = []
    for err in sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in err.absolute_path) or "(root)"
        out.append(f"{name}: {where}: {err.message}")
    return out


def check(fix: bool) -> int:
    cves, no_cves, meta = load(CVE_FILE), load(NO_CVE_FILE), load(META_FILE)
    errors: list[str] = []
    fixed = 0

    for label, rows, keys in (("named_cves_merged", cves, ("cve", "unconfirmed_candidate_cves")),
                              ("named_vulns_no_cve", no_cves, ("later_cve_unconfirmed_candidates",))):
        for i, row in enumerate(rows):
            for key in keys:
                value = row.get(key)
                values = value if isinstance(value, list) else [value]
                for j, item in enumerate(values):
                    if not isinstance(item, str):
                        continue
                    clean = normalize_cve(item)
                    if clean != item:
                        if fix:
                            if isinstance(value, list):
                                value[j] = clean
                            else:
                                row[key] = clean
                            fixed += 1
                        else:
                            errors.append(f"{label}[{i}] {key}: {item!r} has look-alike characters; "
                                          f"expected {clean!r} (run validate --fix)")

    if fixed:
        dump(CVE_FILE, cves)
        dump(NO_CVE_FILE, no_cves)
        print(f"Rewrote {fixed} CVE ID(s) with look-alike dashes.")

    errors += schema_errors("named_cves_merged", cves)
    errors += schema_errors("named_vulns_no_cve", no_cves)
    errors += schema_errors("metadata", meta)

    pairs = Counter((r.get("cve"), (r.get("alias") or "").casefold()) for r in cves)
    errors += [f"named_cves_merged: duplicate pair {c} / {a}" for (c, a), n in pairs.items() if n > 1]
    names = Counter((r.get("alias") or "").casefold() for r in no_cves)
    errors += [f"named_vulns_no_cve: duplicate name {a}" for a, n in names.items() if n > 1]
    with_cve = {(r.get("alias") or "").casefold() for r in cves}
    errors += [f"named_vulns_no_cve: {r['alias']} also has a CVE row" for r in no_cves
               if (r.get("alias") or "").casefold() in with_cve]

    for label, rows in (("named_cves_merged", cves), ("named_vulns_no_cve", no_cves)):
        for i, r in enumerate(rows):
            name = r.get("alias")
            for key in URL_FIELDS:
                if key == "reference_url" and r.get("reference_url_used_instead"):
                    continue  # the feed's own link, kept for the record; the page shows the replacement
                value = r.get(key)
                for url in value if isinstance(value, list) else [value]:
                    if isinstance(url, str) and is_banned_source(url):
                        errors.append(f"{label}[{i}] {name}: {key} uses a source this dataset does not accept: {url}")
            if r.get("exploitation_status") in CLAIM_STATUSES and not r.get("exploitation_sources"):
                errors.append(f"{label}[{i}] {name}: exploitation_status {r['exploitation_status']} needs exploitation_sources")
            if r.get("real_world_attack") == "Yes" and not r.get("real_world_attack_source"):
                errors.append(f"{label}[{i}] {name}: real_world_attack Yes needs real_world_attack_source")
            if r.get("cve_link_basis") not in (None, "stated_by_source") and not r.get("cve_link_sources"):
                errors.append(f"{label}[{i}] {name}: cve_link_basis {r['cve_link_basis']} needs cve_link_sources")

    kev_by_cve = defaultdict(set)
    for r in cves:
        kev_by_cve[r.get("cve")].add((r.get("in_kev"), r.get("kev_date_added"), r.get("kev_ransomware")))
    errors += [f"named_cves_merged: {c} has different KEV values on its rows" for c, v in kev_by_cve.items()
               if len(v) > 1]

    for e in errors:
        print("ERROR", e)
    print(f"{len(cves)} CVE rows ({len(kev_by_cve)} unique CVEs), {len(no_cves)} no-CVE rows, "
          f"{len(errors)} error(s).")
    return 1 if errors else 0


def read_catalog(src: str) -> dict:
    if src.startswith("https://"):
        req = urllib.request.Request(src, headers={"User-Agent": "named-vulnerabilities-data"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read(MAX_DOWNLOAD_BYTES + 1)
        if len(body) > MAX_DOWNLOAD_BYTES:
            raise SystemExit("KEV catalog is larger than the download limit.")
        catalog = json.loads(body)
    elif "://" in src:
        raise SystemExit("Only https:// URLs or local file paths are accepted.")
    else:
        catalog = load(Path(src))
    if not isinstance(catalog.get("vulnerabilities"), list) or "catalogVersion" not in catalog:
        raise SystemExit("This does not look like a CISA KEV catalog.")
    return catalog


def kev(src: str, check_only: bool) -> int:
    catalog = read_catalog(src)
    entries = {normalize_cve(v["cveID"]): v for v in catalog["vulnerabilities"] if v.get("cveID")}
    cves, meta = load(CVE_FILE), load(META_FILE)
    changes = []
    for r in cves:
        hit = entries.get(r["cve"])
        new = (True, hit.get("dateAdded"), hit.get("knownRansomwareCampaignUse")) if hit else (False, None, None)
        old = (r["in_kev"], r["kev_date_added"], r["kev_ransomware"])
        if new != old:
            changes.append(f"{r['cve']} ({r['alias']}): {old} -> {new}")
            r["in_kev"], r["kev_date_added"], r["kev_ransomware"] = new
    new_meta = dict(meta, kev_catalog_version=catalog["catalogVersion"],
                    kev_date_released=catalog.get("dateReleased", meta["kev_date_released"]))
    for c in changes:
        print("KEV", c)
    print(f"KEV catalog {catalog['catalogVersion']}: {len(changes)} row(s) change.")
    if check_only:
        return 1 if changes else 0
    dump(CVE_FILE, cves)
    dump(META_FILE, new_meta)
    return 0


def bundle(meta: dict) -> dict:
    cves, no_cves = load(CVE_FILE), load(NO_CVE_FILE)
    return {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "metadata": meta,
        "cve_entries": [{k: r[k] for k in CVE_BUNDLE_FIELDS if k in r} for r in cves],
        "no_cve_entries": [{k: r[k] for k in NO_CVE_BUNDLE_FIELDS if k in r} for r in no_cves],
    }


def build(check_only: bool) -> int:
    meta = load(META_FILE)
    current = load(BUNDLE_FILE) if BUNDLE_FILE.exists() else None
    fresh = bundle(meta)
    if check_only:
        if current != fresh:
            print("dist/named-vulnerabilities.json is out of date. Run: python3 scripts/named_vulns.py build")
            return 1
        print("Bundle is current.")
        return 0
    same_rows = current is not None and {k: current.get(k) for k in ("cve_entries", "no_cve_entries")} == \
        {k: fresh[k] for k in ("cve_entries", "no_cve_entries")}
    if not same_rows:
        meta["data_as_of"] = dt.datetime.now(dt.timezone.utc).date().isoformat()
        dump(META_FILE, meta)
        fresh["metadata"] = meta
    BUNDLE_FILE.parent.mkdir(exist_ok=True)
    dump(BUNDLE_FILE, fresh)
    print(f"Wrote {BUNDLE_FILE.relative_to(ROOT)}: {len(fresh['cve_entries'])} CVE rows, "
          f"{len(fresh['no_cve_entries'])} no-CVE rows, data as of {fresh['metadata']['data_as_of']}.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("validate")
    p.add_argument("--fix", action="store_true")
    p = sub.add_parser("kev")
    p.add_argument("--catalog", default=KEV_DEFAULT_URL)
    p.add_argument("--check", action="store_true")
    p = sub.add_parser("build")
    p.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.cmd == "validate":
        return check(args.fix)
    if args.cmd == "kev":
        return kev(args.catalog, args.check)
    return build(args.check)


if __name__ == "__main__":
    sys.exit(main())
