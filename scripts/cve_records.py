#!/usr/bin/env python3
"""Fill CVSS scores and CVE record facts into every CVE row.

    python scripts/cve_records.py apply [--refresh 150] [--workers 16] [--records-dir DIR] [--nvd-dir DIR] [--today YYYY-MM-DD]

For each CVE in data/named_cves_merged.json this reads the CVE record from
CVEProject/cvelistV5 and writes, on every row of that CVE:

- cvss: one entry per CVSS version and provider, newest version first, from the
  CNA container and then from the ADP containers (for example CISA-ADP). Each
  entry: version, score, severity (null for CVSS 2.0), vector, source (the
  provider's short name, or "NVD"), source_type (cna, adp or nvd).
  When the record has no CVSS at all, NVD's own primary score is taken from the
  fkie-cad/nvd-json-data-feeds mirror, with source "NVD".
- cve_products: up to 5 "vendor product" names from the record's affected list
  ("n/a" left out), plus a count of the rest.
- cve_description: the record's English description, cut at a sentence end
  before 600 characters.
- cve_published: the record's datePublished as YYYY-MM-DD.
- cve_record_state: only when the CVE ID has no published record: REJECTED
  (the record says so) or NOT_PUBLISHED (cvelistV5 has no record, as for an ID
  that is reserved but was never published). Such a row gets no other field.
- cve_record_checked: the day the record was last read.

Rows never checked are read on every run; of the rest, the --refresh rows with
the oldest check are read again, so every record is reread within about
two weeks. A record that cannot be read leaves the row as it was. Nothing is
guessed: a field the record does not hold stays out of the row.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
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

CVE_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{group}xxx/{cve}.json"
NVD_RAW = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/CVE-{year}/CVE-{year}-{group}xx/{cve}.json"
LAST_CHECKED = ROOT / "sources" / "cve-records" / "last_checked.json"
FIELDS = ("cvss", "cve_products", "cve_description", "cve_published", "cve_record_state")
VERSIONS = {"cvssV4_0": "4.0", "cvssV3_1": "3.1", "cvssV3_0": "3.0", "cvssV2_0": "2.0"}
NVD_KEYS = {"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}
SEVERITIES = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
MAX_PRODUCTS = 5
MAX_DESCRIPTION = 600
MAX_BYTES = 5 * 1024 * 1024


def cve_url(cve: str) -> str:
    _, year, num = cve.split("-")
    return CVE_RAW.format(year=year, group=num[:-3] or "0", cve=cve)


def nvd_url(cve: str) -> str:
    _, year, num = cve.split("-")
    return NVD_RAW.format(year=year, group=num[:-2] or "0", cve=cve)


def fetch(url: str) -> dict | None:
    """A JSON document, None for 404, or raise after three failed tries."""
    req = urllib.request.Request(url, headers={"User-Agent": "named-vulnerabilities-data"})
    last: Exception | None = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read(MAX_BYTES))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            last = e
        except Exception as e:  # network or JSON error: retried, then reported
            last = e
        time.sleep(3 * (attempt + 1))
    raise RuntimeError(f"{url}: {last}")


def read_local(directory: Path, cve: str) -> dict | None:
    path = directory / f"{cve}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def score(entry: dict, version: str, source: str, source_type: str) -> dict | None:
    s, vector = entry.get("baseScore"), entry.get("vectorString")
    if not isinstance(s, (int, float)) or not 0 <= s <= 10 or not isinstance(vector, str) or not vector.strip():
        return None
    sev = entry.get("baseSeverity")
    sev = sev.upper() if isinstance(sev, str) and sev.upper() in SEVERITIES else None
    return {"version": version, "score": round(float(s), 1), "severity": None if version == "2.0" else sev,
            "vector": vector.strip()[:200], "source": source, "source_type": source_type}


def record_cvss(record: dict) -> list[dict]:
    out: list[dict] = []
    containers = record.get("containers") or {}
    blocks = [("cna", containers.get("cna") or {})] + [("adp", a) for a in containers.get("adp") or [] if isinstance(a, dict)]
    for kind, block in blocks:
        name = ((block.get("providerMetadata") or {}).get("shortName") or kind.upper()).strip()
        for metric in block.get("metrics") or []:
            for key, version in VERSIONS.items():
                if isinstance(metric.get(key), dict):
                    s = score(metric[key], version, name, kind)
                    if s and s not in out:
                        out.append(s)
    order = {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}
    return sorted(out, key=lambda s: (s["source_type"] != "cna", order[s["version"]]))


def nvd_cvss(doc: dict) -> list[dict]:
    out = []
    for key, version in NVD_KEYS.items():
        for m in (doc.get("metrics") or {}).get(key) or []:
            if m.get("type") == "Primary" and m.get("source") == "nvd@nist.gov" and isinstance(m.get("cvssData"), dict):
                data = dict(m["cvssData"])
                data.setdefault("baseSeverity", m.get("baseSeverity"))
                s = score(data, version, "NVD", "nvd")
                if s:
                    out.append(s)
    return out


def products(record: dict) -> list[str]:
    names: list[str] = []
    for a in ((record.get("containers") or {}).get("cna") or {}).get("affected") or []:
        parts = [p.strip() for p in (a.get("vendor"), a.get("product")) if isinstance(p, str) and p.strip() and p.strip().lower() != "n/a"]
        if not parts:
            continue
        vendor = parts[0]
        name = parts[-1] if len(parts) > 1 and parts[-1].lower().startswith(vendor.lower()) else " ".join(dict.fromkeys(parts))
        if name not in names:
            names.append(name)
    if len(names) > MAX_PRODUCTS:
        return names[:MAX_PRODUCTS] + [f"and {len(names) - MAX_PRODUCTS} more"]
    return names


def description(record: dict) -> str | None:
    for d in ((record.get("containers") or {}).get("cna") or {}).get("descriptions") or []:
        if str(d.get("lang", "")).lower().startswith("en") and isinstance(d.get("value"), str):
            text = re.sub(r"\s+", " ", d["value"]).strip()
            if len(text) <= MAX_DESCRIPTION:
                return text or None
            cut = text[:MAX_DESCRIPTION]
            end = max(cut.rfind(". "), cut.rfind(".) "))
            return (cut[: end + 1] if end > 200 else cut.rsplit(" ", 1)[0] + " …").strip()
    return None


def facts(cve: str, records_dir: Path | None, nvd_dir: Path | None) -> dict | None:
    """The fields for one CVE. Raises when the record cannot be read."""
    record = read_local(records_dir, cve) if records_dir else fetch(cve_url(cve))
    if not record:
        return {"cve_record_state": "NOT_PUBLISHED"}
    state = (record.get("cveMetadata") or {}).get("state")
    if state == "REJECTED":
        return {"cve_record_state": "REJECTED"}
    if state != "PUBLISHED":
        raise RuntimeError(f"unexpected record state {state!r}")
    out: dict = {}
    cvss = record_cvss(record)
    if not cvss:
        nvd = read_local(nvd_dir, cve) if nvd_dir else (fetch(nvd_url(cve)) if not records_dir else None)
        cvss = nvd_cvss(nvd) if nvd else []
    if cvss:
        out["cvss"] = cvss
    if p := products(record):
        out["cve_products"] = p
    if d := description(record):
        out["cve_description"] = d
    published = (record.get("cveMetadata") or {}).get("datePublished")
    if isinstance(published, str) and re.match(r"^\d{4}-\d{2}-\d{2}", published):
        out["cve_published"] = published[:10]
    return out


def cmd_apply(a) -> int:
    today = a.today or dt.datetime.now(dt.timezone.utc).date().isoformat()
    rows = nv.load(nv.CVE_FILE)
    checked: dict[str, str] = {}
    for r in rows:
        c = r.get("cve_record_checked")
        checked[r["cve"]] = min(checked.get(r["cve"], c or ""), c or "")
    never = sorted(c for c, d in checked.items() if not d)
    rest = sorted((d, c) for c, d in checked.items() if d)
    todo = never + [c for _, c in rest[: max(0, a.refresh)]]

    results: dict[str, dict] = {}
    failed: list[str] = []
    with cf.ThreadPoolExecutor(max_workers=max(1, a.workers)) as pool:
        futures = {pool.submit(facts, c, a.records_dir, a.nvd_dir): c for c in todo}
        for fut in cf.as_completed(futures):
            c = futures[fut]
            try:
                got = fut.result()
            except Exception as e:  # one record that cannot be read never stops the run
                print(f"{c}: {e}", file=sys.stderr)
                failed.append(c)
                continue
            results[c] = got

    changed = 0
    for r in rows:
        got = results.get(r["cve"])
        if got is None:
            continue
        before = {k: r.get(k) for k in FIELDS}
        for k in FIELDS:
            if k in got:
                r[k] = got[k]
            else:
                r.pop(k, None)
        r["cve_record_checked"] = today
        if before != {k: r.get(k) for k in FIELDS}:
            changed += 1
    nv.dump(nv.CVE_FILE, rows)

    with_cvss = {r["cve"] for r in rows if r.get("cvss")}
    by_type = {t: len({r["cve"] for r in rows if any(s["source_type"] == t for s in r.get("cvss") or [])}) for t in ("cna", "adp", "nvd")}
    LAST_CHECKED.parent.mkdir(parents=True, exist_ok=True)
    nv.dump(LAST_CHECKED, {
        "note": "Written by scripts/cve_records.py on every run.",
        "checked_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "records_read": len(results),
        "records_not_read": sorted(failed),
        "rows_changed": changed,
        "cves": len(checked),
        "cves_with_cvss": len(with_cvss),
        "cves_with_cvss_from": by_type,
        "cves_rejected": sorted({r["cve"] for r in rows if r.get("cve_record_state") == "REJECTED"}),
        "cves_not_published": sorted({r["cve"] for r in rows if r.get("cve_record_state") == "NOT_PUBLISHED"}),
    })
    print(f"CVE records: {len(results)} read, {len(failed)} not read, {changed} row(s) changed; {len(with_cvss)} of {len(checked)} CVEs have a CVSS score.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    ap = sub.add_parser("apply")
    ap.add_argument("--refresh", type=int, default=150)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--records-dir", type=Path)
    ap.add_argument("--nvd-dir", type=Path)
    ap.add_argument("--today")
    a = p.parse_args()
    return cmd_apply(a)


if __name__ == "__main__":
    raise SystemExit(main())
