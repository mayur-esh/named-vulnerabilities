#!/usr/bin/env python3
"""Check that the scheduled workflows are still running.

Reads the last_checked.json that each scheduled workflow writes on every successful run, and an
optional list of failed workflow runs, and writes a Markdown report. Exits 0 when every copy is
fresh and no run failed, 2 when something needs attention, and 1 on an error of its own.
Standard library only.

Usage:
  workflow_health.py [--failed-runs FILE] [--report FILE] [--now YYYY-MM-DDTHH:MM:SSZ]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Folder under sources/, the workflow that writes it, its schedule, and the age at which the copy
# counts as stale: two missed runs plus room for GitHub's schedule delays.
CHECKS = (
    ("vulnerability-garden", "sources-mirror.yml", "every 2 hours", 6),
    ("helpnetsecurity", "sources-mirror.yml", "every 2 hours", 6),
    ("bleepingcomputer", "sources-mirror.yml", "every 2 hours", 6),
    ("securityweek", "sources-mirror.yml", "every 2 hours", 6),
    ("cisa-kev", "kev-mirror.yml", "every 4 hours", 10),
    ("name-leads", "name-leads.yml", "every 6 hours", 13),
    ("evidence", "exploitation-evidence.yml", "once a day", 50),
    ("coverage", "after-leads.yml", "after each name leads run", 26),
)


def parse_time(value) -> dt.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def check(root: Path, now: dt.datetime, repo_url: str) -> tuple[list[dict], list[str]]:
    """One result per source, and the name-leads feeds that failed in its last run."""
    results, feeds_failed = [], []
    for folder, workflow, schedule, limit in CHECKS:
        path = root / "sources" / folder / "last_checked.json"
        r = {"folder": folder, "workflow": workflow, "schedule": schedule, "limit_hours": limit,
             "workflow_url": f"{repo_url}/actions/workflows/{workflow}", "checked_at": None,
             "age_hours": None, "problem": None}
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            r["problem"] = "last_checked.json is missing"
            results.append(r)
            continue
        except (OSError, json.JSONDecodeError) as exc:
            r["problem"] = f"last_checked.json cannot be read ({exc.__class__.__name__})"
            results.append(r)
            continue
        at = parse_time(doc.get("checked_at")) if isinstance(doc, dict) else None
        if at is None:
            r["problem"] = "last_checked.json has no valid checked_at"
        else:
            r["checked_at"] = at.strftime("%Y-%m-%dT%H:%M:%SZ")
            r["age_hours"] = round((now - at).total_seconds() / 3600, 1)
            if r["age_hours"] > limit:
                r["problem"] = f"last successful run {r['age_hours']} hours ago (limit {limit})"
            elif r["age_hours"] < -0.1:
                r["problem"] = "checked_at is in the future"
        if folder == "name-leads" and isinstance(doc, dict):
            feeds_failed = [str(x) for x in doc.get("feeds_failed") or []]
        results.append(r)
    return results, feeds_failed


def load_failed_runs(path: Path | None) -> list[dict]:
    if path is None:
        return []
    runs = json.loads(path.read_text(encoding="utf-8") or "[]")
    if not isinstance(runs, list):
        raise ValueError("the failed runs file must hold a JSON list")
    return [r for r in runs if isinstance(r, dict)]


def report(results: list[dict], failed_runs: list[dict], feeds_failed: list[str], now: dt.datetime) -> str:
    stale = [r for r in results if r["problem"]]
    lines = [f"Checked at {now.strftime('%Y-%m-%d %H:%M')} UTC.", ""]
    if not stale and not failed_runs:
        lines += ["Every copy is fresh and no workflow run failed in the last 24 hours.", ""]
    if stale:
        lines += ["## Copies that are too old", "",
                  "Each of these workflows writes its last_checked.json on every successful run, so an old "
                  "one means the workflow is failing or not running. Open the workflow's page to see why.", ""]
        for r in stale:
            lines.append(f"- **{r['folder']}** ({r['workflow']}, {r['schedule']}): {r['problem']}. "
                         f"{r['workflow_url']}")
        lines.append("")
    if failed_runs:
        lines += ["## Workflow runs that failed in the last 24 hours", ""]
        for run in failed_runs:
            lines.append(f"- **{run.get('workflowName', 'unknown workflow')}**, {run.get('event', '')} run "
                         f"started {run.get('createdAt', '')}: {run.get('url', '')}")
        lines.append("")
    lines += ["## Every copy", "", "| Source | Last successful run (UTC) | Age in hours | Limit |",
              "| --- | --- | --- | --- |"]
    for r in results:
        lines.append(f"| {r['folder']} | {r['checked_at'] or 'none'} | "
                     f"{'' if r['age_hours'] is None else r['age_hours']} | {r['limit_hours']} |")
    if feeds_failed:
        lines += ["", f"Name-leads feeds that failed in its last run (no alert on their own): "
                      f"{', '.join(feeds_failed)}."]
    return "\n".join(lines) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--failed-runs", type=Path, help="JSON list from gh run list --json workflowName,url,createdAt,event")
    p.add_argument("--report", type=Path, help="where to write the Markdown report (default: print it)")
    p.add_argument("--now", help="the time to check against, for tests")
    p.add_argument("--repo-url", default="https://github.com/mayur-esh/named-vulnerabilities")
    a = p.parse_args()
    now = parse_time(a.now) if a.now else dt.datetime.now(dt.timezone.utc)
    if now is None:
        print("ERROR --now must be a UTC time such as 2026-12-30T12:00:00Z")
        return 1
    try:
        failed = load_failed_runs(a.failed_runs)
    except (OSError, ValueError) as exc:
        print(f"ERROR cannot read the failed runs: {exc}")
        return 1
    results, feeds_failed = check(ROOT, now, a.repo_url.rstrip("/"))
    text = report(results, failed, feeds_failed, now)
    if a.report:
        a.report.write_text(text, encoding="utf-8")
    print(text)
    return 2 if failed or any(r["problem"] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
