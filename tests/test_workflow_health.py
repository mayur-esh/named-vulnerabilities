"""Tests for scripts/workflow_health.py: which copies count as too old, failed runs, and the exit codes.

Run from the repository root:

  python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("workflow_health", ROOT / "scripts" / "workflow_health.py")
wh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wh)
NOW = dt.datetime(2026, 12, 30, 20, 0, tzinfo=dt.timezone.utc)
URL = "https://github.com/example/repo"


class Health(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="workflow-health-test-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        for folder, *_ in wh.CHECKS:
            self.write(folder, {"checked_at": "2026-12-30T19:00:00Z"})

    def write(self, folder: str, doc) -> None:
        path = self.root / "sources" / folder / "last_checked.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")

    def problems(self):
        results, _ = wh.check(self.root, NOW, URL)
        return {r["folder"]: r["problem"] for r in results if r["problem"]}

    def test_fresh_copies_need_nothing(self):
        self.assertEqual(self.problems(), {})

    def test_each_source_has_its_own_limit(self):
        self.write("securityweek", {"checked_at": "2026-12-30T13:30:00Z"})   # 6.5 hours, limit 6
        self.write("cisa-kev", {"checked_at": "2026-12-30T10:30:00Z"})       # 9.5 hours, limit 10
        self.write("name-leads", {"checked_at": "2026-12-30T06:30:00Z", "feeds_failed": ["horizon3"]})  # 13.5
        problems = self.problems()
        self.assertEqual(set(problems), {"securityweek", "name-leads"})
        self.assertIn("6.5 hours ago (limit 6)", problems["securityweek"])

    def test_missing_unreadable_and_future_files_are_problems(self):
        (self.root / "sources" / "cisa-kev" / "last_checked.json").unlink()
        self.write("securityweek", "{not json")
        self.write("helpnetsecurity", {"checked_at": "soon"})
        self.write("bleepingcomputer", {"checked_at": "2026-12-31T20:00:00Z"})
        problems = self.problems()
        self.assertEqual(problems["cisa-kev"], "last_checked.json is missing")
        self.assertIn("cannot be read", problems["securityweek"])
        self.assertEqual(problems["helpnetsecurity"], "last_checked.json has no valid checked_at")
        self.assertEqual(problems["bleepingcomputer"], "checked_at is in the future")

    def test_report_lists_failed_runs_and_feeds_without_alerting_on_feeds(self):
        self.write("name-leads", {"checked_at": "2026-12-30T19:00:00Z", "feeds_failed": ["horizon3"]})
        results, feeds = wh.check(self.root, NOW, URL)
        quiet = wh.report(results, [], feeds, NOW)
        self.assertIn("Every copy is fresh", quiet)
        self.assertIn("horizon3", quiet)
        run = {"workflowName": "Validate dataset", "url": "https://x/1", "createdAt": "2026-12-30T19:30:00Z",
               "event": "push"}
        loud = wh.report(results, [run], feeds, NOW)
        self.assertIn("## Workflow runs that failed in the last 24 hours", loud)
        self.assertIn("Validate dataset", loud)

    def test_exit_codes(self):
        script = ROOT / "scripts" / "workflow_health.py"
        tmp = Path(tempfile.mkdtemp(prefix="workflow-health-cli-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "scripts").mkdir()
        shutil.copy2(script, tmp / "scripts" / script.name)
        shutil.copytree(self.root / "sources", tmp / "sources")
        run = lambda *a: subprocess.run([sys.executable, "-I", str(tmp / "scripts" / script.name), *a],
                                        capture_output=True, text=True)
        self.assertEqual(run("--now", "2026-12-30T20:00:00Z").returncode, 0)
        failed = tmp / "failed.json"
        failed.write_text(json.dumps([{"workflowName": "Mirror CISA KEV catalog", "url": "https://x/2"}]))
        self.assertEqual(run("--now", "2026-12-30T20:00:00Z", "--failed-runs", str(failed)).returncode, 2)
        self.assertEqual(run("--now", "2026-12-31T20:00:00Z").returncode, 2)
        self.assertEqual(run("--now", "yesterday").returncode, 1)
