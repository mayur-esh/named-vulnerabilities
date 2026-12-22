"""Write last_checked.json next to a mirrored source file.

The mirror workflows run this after a successful check, whether or not the
mirrored file changed, so readers can tell "checked, nothing changed" apart
from "not checked". Standard library only.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def last_commit_time(path):
    """Commit time of the last change to path, or None without history."""
    try:
        out = subprocess.run(
            ["git", "log", "-1", "--format=%cI", "--", str(path)],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    if not out:
        return None
    return datetime.fromisoformat(out).astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def describe(kind, data):
    """Entry count and source-specific fields for the mirrored file."""
    if kind == "garden":
        # Not strict JSON: count entries by shape, as the workflow's own check does.
        return {"entries": data.count(b'"canonical-link"')}
    doc = json.loads(data)
    if kind == "kev":
        return {
            "entries": doc["count"],
            "catalog_version": doc["catalogVersion"],
            "date_released": doc["dateReleased"],
        }
    items = doc["items"]
    return {
        "entries": len(items),
        "newest_item_published": max((i["published"] for i in items), default=None),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kind", required=True, choices=["garden", "kev", "feed"])
    p.add_argument("--source", required=True, help="Source name, for example Vulnerability Garden")
    p.add_argument("--urls", required=True, help="Space-separated source URLs")
    p.add_argument("--file", required=True, type=Path, help="The mirrored file")
    p.add_argument("--result", required=True, choices=["updated", "unchanged"])
    args = p.parse_args()

    data = args.file.read_bytes()
    checked_at = utc_now()
    # Called before the commit, so for "updated" the history still holds the
    # previous change; this run's check time is the change time.
    last_changed = checked_at if args.result == "updated" else last_commit_time(args.file)

    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    repo = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    record = {
        "source": args.source,
        "source_urls": args.urls.split(),
        "mirrored_file": args.file.name,
        "checked_at": checked_at,
        "result": args.result,
        "last_changed_at": last_changed,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        **describe(args.kind, data),
        "workflow": os.environ.get("GITHUB_WORKFLOW"),
        "run_number": int(os.environ["GITHUB_RUN_NUMBER"]) if os.environ.get("GITHUB_RUN_NUMBER") else None,
        "run_url": f"{server}/{repo}/actions/runs/{run_id}" if repo and run_id else None,
        "note": "checked_at is when this workflow last downloaded the source and found it valid; "
                "last_changed_at is when the mirrored file last changed. Written on every successful run.",
    }
    out = args.file.parent / "last_checked.json"
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(out)
    print(f"{out}: {args.result}, checked {checked_at}, {record['entries']} entries.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as e:
        print(f"::error::Could not write last_checked.json: {e}")
        sys.exit(1)
