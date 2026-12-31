#!/usr/bin/env python3
"""Validate, refresh and bundle the named vulnerabilities dataset.

Commands:
  validate [--fix]          Check both data files and metadata.json. --fix rewrites
                            look-alike dashes in CVE IDs to the ASCII hyphen.
  kev --catalog PATH_OR_URL Refresh in_kev, kev_date_added and kev_ransomware from a
      [--check]             CISA KEV JSON catalog. --check writes nothing and exits 1
                            when the data would change.
  build [--check]           Write dist/named-vulnerabilities.json, the file the
                            WordPress plugin reads, and keep the version and date in
                            CITATION.cff and .zenodo.json in step with data_as_of.
                            --check exits 1 when the committed bundle or a citation
                            file is out of date.
  history --base REF        Compare the data with the same files at git commit REF.
                            Exits 1 when data_as_of moved back, which means an older
                            copy of the data was uploaded over a newer one. Rows that
                            REF had and this copy lacks are listed as notes.
  stamp --base REF          Fill date_added and added_at for rows added since git commit
      [--limit N] [--dry-run] REF that have no date_added yet, from the time of the commit
                            that first had each row, then rebuild the bundle. Renamed
                            rows and rows moved from the no-CVE file are not dated.
                            Stops without writing when more than N rows (default 25)
                            would be dated.

Only the Python standard library and jsonschema are used.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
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
CITATION_FILE = ROOT / "CITATION.cff"
ZENODO_FILE = ROOT / ".zenodo.json"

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
    "malware_or_tools", "campaigns", "first_seen_exploitation", "exploitation_sources", "exploitation_note", "exploitation_catalogs",
    "cve_link_relation", "cve_link_sources", "cve_id_as_written_in_source",
    "unconfirmed_candidate_cves", "cve_record_affects", "cwe", "feed_listed_date", "date_added", "added_at",
    "cvss", "cve_products", "cve_description", "cve_published", "cve_record_state", "discoverer", "other_names_same_cve",
)
NO_CVE_BUNDLE_FIELDS = (
    "alias", "reference_url", "exploitation_status", "threat_actors", "malware_or_tools",
    "campaigns", "first_seen_exploitation", "exploitation_sources", "exploitation_note",
    "cwe", "feed_listed_date", "date_added", "added_at",
)


URL_FIELDS = ("reference_url", "reference_url_used_instead", "exploitation_sources", "cve_link_sources",
              "discoverer_source")
CLAIM_STATUSES = {"exploited_in_wild", "exploited_in_wild_via_linked_cves", "reported_exploited_unverified",
                  "exploitation_attempts_seen"}
BANNED_HOSTS = ("thehackernews.com",)
DATE_FIELDS = ("feed_listed_date", "date_added")
# date_added may be one day ahead of the UTC date, for a contributor whose local date is already tomorrow.
DATE_ADDED_LEEWAY = dt.timedelta(days=1)
# date_added is recorded from this day on. Rows that entered the dataset earlier keep it null.
DATE_ADDED_START = dt.date(2026, 12, 14)
# added_at, the UTC time a row entered the dataset, is recorded from this day on. Optional; rows that
# entered earlier, or whose time is not on record, leave it out or null. Never guessed.
ADDED_AT_START = dt.date(2026, 12, 15)
# Allowed clock difference between the machine that set added_at and the one that checks it.
ADDED_AT_SKEW = dt.timedelta(minutes=5)


# A release version is the data date with dots, such as 2026.12.15. A second release with the same
# data adds a number: 2026.12.15.1, 2026.12.15.2 and so on.
RELEASE_VERSION_RE = re.compile(r"^(\d{4}\.\d{2}\.\d{2})(\.[1-9]\d*)?$")
CFF_VERSION_RE = re.compile(r'^version: "([^"\n]*)"[ \t]*$', re.M)
CFF_DATE_RE = re.compile(r'^date-released: "([^"\n]*)"[ \t]*$', re.M)
CFF_DOI_RE = re.compile(r'^doi:[ \t]*(.*?)[ \t]*$', re.M)
DOI_RE = re.compile(r"^10\.\d{4,9}/[^\s\"<>]+$")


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


def parse_date(value) -> dt.date | None:
    """A real calendar date written as YYYY-MM-DD, or None."""
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return None
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        return None


def parse_time(value) -> dt.datetime | None:
    """A real UTC time written as YYYY-MM-DDTHH:MM:SSZ, or None."""
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        return None
    try:
        return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def date_errors(label: str, i: int, r: dict, latest: dt.date, now: dt.datetime | None = None) -> list[str]:
    """Rules for feed_listed_date, date_added and added_at (see CONTRIBUTING.md, "How date_added is set")."""
    name = r.get("alias")
    out = []
    for key in DATE_FIELDS:
        value = r.get(key)
        if value is not None and parse_date(value) is None:
            out.append(f"{label}[{i}] {name}: {key} {value!r} is not a real YYYY-MM-DD date")
    added = parse_date(r.get("date_added"))
    if added is not None and added > latest:
        out.append(f"{label}[{i}] {name}: date_added {r['date_added']} is in the future")
    if added is not None and added < DATE_ADDED_START:
        out.append(f"{label}[{i}] {name}: date_added {r['date_added']} is before {DATE_ADDED_START}, "
                   f"when recording starts; leave it null for a row that entered earlier, and keep the "
                   f"Vulnerability Garden listing date in feed_listed_date")
    value = r.get("added_at")
    if value is not None:
        at = parse_time(value)
        now = now or dt.datetime.now(dt.timezone.utc)
        if at is None:
            out.append(f"{label}[{i}] {name}: added_at {value!r} is not a real UTC time written as "
                       f"YYYY-MM-DDTHH:MM:SSZ")
        elif at > now + ADDED_AT_SKEW:
            out.append(f"{label}[{i}] {name}: added_at {value} is in the future")
        elif at.date() < ADDED_AT_START:
            out.append(f"{label}[{i}] {name}: added_at {value} is before {ADDED_AT_START}, when recording "
                       f"starts; leave it out or null")
        elif r.get("date_added") != at.date().isoformat():
            out.append(f"{label}[{i}] {name}: added_at {value} needs date_added {at.date().isoformat()} "
                       f"(the same UTC day), not {r.get('date_added')}")
    return out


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
    errors += citation_errors()

    pairs = Counter((r.get("cve"), (r.get("alias") or "").casefold()) for r in cves)
    errors += [f"named_cves_merged: duplicate pair {c} / {a}" for (c, a), n in pairs.items() if n > 1]
    names = Counter((r.get("alias") or "").casefold() for r in no_cves)
    errors += [f"named_vulns_no_cve: duplicate name {a}" for a, n in names.items() if n > 1]
    with_cve = {(r.get("alias") or "").casefold() for r in cves}
    errors += [f"named_vulns_no_cve: {r['alias']} also has a CVE row" for r in no_cves
               if (r.get("alias") or "").casefold() in with_cve]

    latest = dt.datetime.now(dt.timezone.utc).date() + DATE_ADDED_LEEWAY
    for label, rows in (("named_cves_merged", cves), ("named_vulns_no_cve", no_cves)):
        for i, r in enumerate(rows):
            name = r.get("alias")
            errors += date_errors(label, i, r, latest)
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


def unreviewed(row: dict) -> dict:
    """{"unreviewed": True} for a row the name leads workflow added and no person has checked yet."""
    return {"unreviewed": True} if "not reviewed by a person" in str(row.get("checked_by") or "") else {}


def bundle(meta: dict) -> dict:
    cves, no_cves = load(CVE_FILE), load(NO_CVE_FILE)
    return {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "metadata": meta,
        "cve_entries": [dict({k: r[k] for k in CVE_BUNDLE_FIELDS if k in r}, **unreviewed(r)) for r in cves],
        "no_cve_entries": [{k: r[k] for k in NO_CVE_BUNDLE_FIELDS if k in r} for r in no_cves],
    }


def release_version(data_as_of: str) -> str:
    return data_as_of.replace("-", ".")


def version_in_step(version, data_as_of: str) -> bool:
    m = RELEASE_VERSION_RE.match(version) if isinstance(version, str) else None
    return bool(m) and m.group(1) == release_version(data_as_of)


def citation_updates(meta: dict) -> tuple[dict[Path, str], list[str]]:
    """New text for each citation file whose version or date differs from data_as_of, and any errors.

    A file that is not there is skipped. A version that already starts with the data date, such as
    2026.12.15.1, is kept.
    """
    date = meta["data_as_of"]
    version = release_version(date)
    updates: dict[Path, str] = {}
    errors: list[str] = []
    if CITATION_FILE.exists():
        text = CITATION_FILE.read_text(encoding="utf-8")
        new = text
        v, d = CFF_VERSION_RE.findall(text), CFF_DATE_RE.findall(text)
        if len(v) != 1 or len(d) != 1:
            errors.append('CITATION.cff needs exactly one top-level line of each form: version: "YYYY.MM.DD" '
                          'and date-released: "YYYY-MM-DD"')
        else:
            if not version_in_step(v[0], date):
                new = CFF_VERSION_RE.sub(f'version: "{version}"', new)
            if d[0] != date:
                new = CFF_DATE_RE.sub(f'date-released: "{date}"', new)
            if new != text:
                updates[CITATION_FILE] = new
    if ZENODO_FILE.exists():
        try:
            zen = load(ZENODO_FILE)
        except json.JSONDecodeError as exc:
            errors.append(f".zenodo.json is not valid JSON: {exc}")
            zen = None
        if isinstance(zen, dict):
            changed = False
            if not version_in_step(zen.get("version"), date):
                zen["version"], changed = version, True
            if zen.get("publication_date") != date:
                zen["publication_date"], changed = date, True
            if changed:
                updates[ZENODO_FILE] = json.dumps(zen, ensure_ascii=False, indent=2)
        elif zen is not None:
            errors.append(".zenodo.json must hold one JSON object")
    return updates, errors


def citation_errors() -> list[str]:
    """The DOI line in CITATION.cff, once it is filled in, must be a bare DOI in quotes."""
    if not CITATION_FILE.exists():
        return []
    out = []
    for value in CFF_DOI_RE.findall(CITATION_FILE.read_text(encoding="utf-8")):
        doi = value[1:-1] if len(value) > 1 and value[0] == value[-1] == '"' else None
        if doi is None or not DOI_RE.match(doi):
            out.append(f'CITATION.cff: doi {value} must be a bare DOI in quotes, such as "10.5281/zenodo.1234567"')
    return out


def write_text(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    tmp.replace(path)


def build(check_only: bool) -> int:
    meta = load(META_FILE)
    current = load(BUNDLE_FILE) if BUNDLE_FILE.exists() else None
    fresh = bundle(meta)
    if check_only:
        updates, errors = citation_updates(meta)
        for e in errors:
            print("ERROR", e)
        for path in updates:
            print(f"{path.name} does not match data_as_of {meta['data_as_of']}. "
                  f"Run: python3 scripts/named_vulns.py build")
        if current != fresh:
            print("dist/named-vulnerabilities.json is out of date. Run: python3 scripts/named_vulns.py build")
            return 1
        if errors or updates:
            return 1
        print("Bundle is current.")
        return 0
    same_rows = current is not None and {k: current.get(k) for k in ("cve_entries", "no_cve_entries")} == \
        {k: fresh[k] for k in ("cve_entries", "no_cve_entries")}
    if not same_rows:
        meta["data_as_of"] = dt.datetime.now(dt.timezone.utc).date().isoformat()
        dump(META_FILE, meta)
        fresh["metadata"] = meta
    updates, errors = citation_updates(meta)
    for e in errors:
        print("ERROR", e)
    if errors:
        return 1
    BUNDLE_FILE.parent.mkdir(exist_ok=True)
    dump(BUNDLE_FILE, fresh)
    for path, text in updates.items():
        write_text(path, text)
        print(f"Updated {path.name} to version {release_version(meta['data_as_of'])}, dated {meta['data_as_of']}.")
    print(f"Wrote {BUNDLE_FILE.relative_to(ROOT)}: {len(fresh['cve_entries'])} CVE rows, "
          f"{len(fresh['no_cve_entries'])} no-CVE rows, data as of {fresh['metadata']['data_as_of']}.")
    return 0


def load_at(ref: str, path: Path):
    """The JSON file at path as it was in git commit ref, or None when ref did not have it."""
    rel = path.relative_to(ROOT).as_posix()
    res = subprocess.run(["git", "-C", str(ROOT), "show", f"{ref}:{rel}"],
                         capture_output=True, check=False)
    if res.returncode != 0:
        return None
    return json.loads(res.stdout.decode("utf-8"))


def row_keys(rows) -> set[tuple]:
    return {(r.get("cve"), (r.get("alias") or "").casefold()) for r in rows or []}


def history(base: str) -> int:
    """Refuse data whose data_as_of is older than the data at commit base.

    The data files are often uploaded one by one, sometimes from different deliveries. An older
    copy uploaded last silently undoes the newer change, and data_as_of moving back is its mark.
    To roll back on purpose, set data_as_of to the current date and run build.
    """
    res = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"],
                         capture_output=True, text=True, check=False)
    if res.returncode != 0:
        print(f"ERROR commit {base} is not in this checkout, so the data cannot be compared with it.")
        return 1
    old_meta = load_at(base, META_FILE)
    if old_meta is None:
        print(f"{base[:12]} has no {META_FILE.relative_to(ROOT).as_posix()}; nothing to compare.")
        return 0
    new_meta = load(META_FILE)
    old_date, new_date = parse_date(old_meta.get("data_as_of")), parse_date(new_meta.get("data_as_of"))
    errors = []
    if old_date and new_date and new_date < old_date:
        errors.append(f"data_as_of moved back from {old_date} to {new_date}. An older copy of the data "
                      f"was probably uploaded over the newer one, which undoes the newer change. Upload "
                      f"the data files from the newest delivery. To roll back on purpose, set "
                      f"data_as_of to the current date and run build.")
    for path, label in ((CVE_FILE, "named_cves_merged"), (NO_CVE_FILE, "named_vulns_no_cve")):
        gone = sorted(row_keys(load_at(base, path)) - row_keys(load(path)), key=str)
        for cve, alias in gone:
            print(f"NOTE {label}: {alias} {cve or ''} was in {base[:12]} and is not in this copy".rstrip())
    for e in errors:
        print("ERROR", e)
    if not errors:
        print(f"data_as_of {new_date} is not older than {old_date} in {base[:12]}.")
    return 1 if errors else 0


def git_lines(*args: str) -> list[str]:
    res = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True)
    return [line for line in res.stdout.splitlines() if line.strip()]


def stamp_keys(cves, no_cves) -> tuple[set, set]:
    """Row keys: (CVE, name) for CVE rows and the name for no-CVE rows, names compared without case."""
    return ({(r.get("cve"), (r.get("alias") or "").casefold()) for r in cves or []},
            {(r.get("alias") or "").casefold() for r in no_cves or []})


def with_dates(row: dict, day: str, at: str) -> dict:
    """The row with date_added and added_at set, added_at kept right after date_added."""
    out = {}
    for k, v in row.items():
        if k == "added_at":
            continue
        out[k] = v
        if k == "date_added":
            out["date_added"], out["added_at"] = day, at
    if "added_at" not in out:
        out["date_added"], out["added_at"] = day, at
    return out


def stamp(base: str, limit: int, dry_run: bool) -> int:
    """Date the rows added since commit base, from the time of the first commit that had each row.

    A row is dated only when date_added is empty and the row is new since base. A CVE row is not new
    when base had the same CVE under a name that is now gone (a rename), or when its name was a no-CVE
    entry at base that is now gone (a no-CVE entry that got its CVE). When a no-CVE name from base is
    gone, a renamed no-CVE entry cannot be told apart from a new one, so no no-CVE row is dated.
    """
    if subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"],
                      capture_output=True, check=False).returncode != 0:
        print(f"ERROR commit {base} is not in this checkout, so new rows cannot be found.")
        return 1
    cves, no_cves = load(CVE_FILE), load(NO_CVE_FILE)
    old_cves, old_no = load_at(base, CVE_FILE) or [], load_at(base, NO_CVE_FILE) or []
    old_cve_keys, old_no_names = stamp_keys(old_cves, old_no)
    cve_keys, no_names = stamp_keys(cves, no_cves)
    all_names_now = {a for _, a in cve_keys} | no_names

    renamed_cves = {c for c, a in old_cve_keys if (c, a) not in cve_keys}  # a name left this CVE
    moved = {a for a in old_no_names if a not in no_names}  # no-CVE names gone from the no-CVE file
    lost_no_cve = sorted(a for a in moved if a not in all_names_now)

    # When each row first appeared after base: committer time of the first commit that had it.
    first: dict[tuple, dt.datetime] = {}
    commits = git_lines("log", "--reverse", "--format=%H %ct", f"{base}..HEAD", "--",
                        CVE_FILE.relative_to(ROOT).as_posix(), NO_CVE_FILE.relative_to(ROOT).as_posix())
    for line in commits:
        sha, ts = line.split()
        when = dt.datetime.fromtimestamp(int(ts), dt.timezone.utc)
        ck, nk = stamp_keys(load_at(sha, CVE_FILE), load_at(sha, NO_CVE_FILE))
        for k in ck:
            first.setdefault(("cve",) + k, when)
        for k in nk:
            first.setdefault(("no_cve", k), when)
    head_time = dt.datetime.fromtimestamp(int(git_lines("log", "-1", "--format=%ct", "HEAD")[0]), dt.timezone.utc)

    todo, notes = [], []
    for label, rows, kind in (("named_cves_merged", cves, "cve"), ("named_vulns_no_cve", no_cves, "no_cve")):
        for i, r in enumerate(rows):
            if r.get("date_added") is not None:
                continue
            alias = (r.get("alias") or "").casefold()
            if kind == "cve":
                key = (r.get("cve"), alias)
                if key in old_cve_keys:
                    continue
                if r.get("cve") in renamed_cves:
                    notes.append(f"{label}[{i}] {r.get('alias')} {r.get('cve')}: not dated, because "
                                 f"{base[:12]} had this CVE under a name that is gone now (a rename)")
                    continue
                if alias in old_no_names:
                    notes.append(f"{label}[{i}] {r.get('alias')} {r.get('cve')}: not dated, because it was "
                                 f"a no-CVE entry in {base[:12]}")
                    continue
                fkey = ("cve",) + key
            else:
                if alias in old_no_names or alias in {a for _, a in old_cve_keys}:
                    continue
                if lost_no_cve:
                    notes.append(f"{label}[{i}] {r.get('alias')}: not dated, because "
                                 f"{', '.join(lost_no_cve)} left the no-CVE file, so this may be a rename")
                    continue
                fkey = ("no_cve", alias)
            when = first.get(fkey, head_time)
            todo.append((label, rows, i, when))

    for n in notes:
        print("NOTE", n)
    if len(todo) > limit:
        print(f"ERROR {len(todo)} rows would be dated, more than the limit of {limit}. Nothing was written. "
              f"Check that commit {base[:12]} is the right starting point, or date the rows by hand.")
        return 1
    if not todo:
        print(f"No new undated rows since {base[:12]}.")
        return 0
    for label, rows, i, when in todo:
        day, at = when.date().isoformat(), when.strftime("%Y-%m-%dT%H:%M:%SZ")
        rows[i] = with_dates(rows[i], day, at)
        print(f"{'Would date' if dry_run else 'Dated'} {label}[{i}] {rows[i].get('alias')} "
              f"{rows[i].get('cve') or ''}: date_added {day}, added_at {at}".replace("  ", " "))
    if dry_run:
        return 0
    for path, rows, label in ((CVE_FILE, cves, "named_cves_merged"), (NO_CVE_FILE, no_cves, "named_vulns_no_cve")):
        if any(t[0] == label for t in todo):  # rewrite only the files that changed
            dump(path, rows)
    return build(False)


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
    p = sub.add_parser("history")
    p.add_argument("--base", required=True, help="git commit to compare with, such as HEAD^")
    p = sub.add_parser("stamp")
    p.add_argument("--base", required=True, help="git commit before the rows were added")
    p.add_argument("--limit", type=int, default=25, help="most rows to date in one run")
    p.add_argument("--dry-run", action="store_true", help="list the rows, write nothing")
    args = parser.parse_args()
    if args.cmd == "validate":
        return check(args.fix)
    if args.cmd == "kev":
        return kev(args.catalog, args.check)
    if args.cmd == "history":
        return history(args.base)
    if args.cmd == "stamp":
        return stamp(args.base, args.limit, args.dry_run)
    return build(args.check)


if __name__ == "__main__":
    sys.exit(main())
