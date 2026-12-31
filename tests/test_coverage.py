"""Tests for scripts/coverage.py: how the data compares with the Vulnerability Garden copy.

Run from the repository root:

  python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("coverage_script", ROOT / "scripts" / "coverage.py")
cv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cv)
D = dt.date


class Measure(unittest.TestCase):
    def test_split(self):
        garden = [{"name": "FooBleed", "date_added": D(2026, 12, 20), "cves": ["CVE-2026-1"]},
                  {"name": "Foo Bleed 2", "date_added": D(2026, 12, 21), "cves": ["CVE-2026-1"]},
                  {"name": "Rowhammer", "date_added": D(2015, 3, 9), "cves": []},
                  {"name": "GapName", "date_added": D(2026, 12, 22), "cves": []},
                  {"name": "BarShell", "date_added": D(2026, 12, 18), "cves": ["CVE-2026-2"]}]
        rows = [{"cve": "CVE-2026-1", "alias": "FooBleed", "date_added": "2026-12-19"},
                {"cve": "CVE-2026-2", "alias": "BarShell", "date_added": "2026-12-20"},
                {"cve": "CVE-2026-3", "alias": "OnlyOurs", "date_added": "2026-12-30"}]
        r = cv.measure(garden, rows, [], {"rowhammer"}, D(2026, 12, 31))
        self.assertEqual(r["garden"], {"names": 5, "same_name": 2, "other_name_same_cve": 1,
                                       "left_out_on_purpose": 1, "gaps": 1})
        self.assertEqual([g["name"] for g in r["gaps"]], ["GapName"])
        self.assertEqual(r["only_ours"], {"count": 1, "names": ["OnlyOurs"]})
        s = r["since_dated"]
        self.assertEqual((s["ours_only"], s["ours_first"], s["same_day"], s["garden_first"], s["garden_first_days"]),
                         (1, 1, 0, 1, [2]))
        self.assertEqual(r["garden_last_30_days"], {"names": 4, "missing": ["GapName"]})

    def test_excluded_file(self):
        names = json.loads((ROOT / "sources" / "coverage" / "excluded-names.json").read_text())["names"]
        self.assertTrue(all(n["name"] for n in names))
        self.assertEqual(len({n["name"] for n in names}), len(names))


if __name__ == "__main__":
    unittest.main()
