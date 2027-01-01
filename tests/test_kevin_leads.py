"""Tests for scripts/kevin_leads.py: leads only, curated fields only, nothing written to rows."""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import kevin_leads as kl  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "kevin"
ROWS = [
    {"cve": "CVE-2026-142748", "alias": "NemesIIS", "in_kev": True, "threat_actors": ["Evasive Panda (ESET)"],
     "malware_or_tools": ["Sorry ransomware (.sorry extension)", "GodPotato", "FinalNimAgent"], "campaigns": []},
    {"cve": "CVE-2026-000001", "alias": "Not In KEV", "in_kev": False, "threat_actors": [], "malware_or_tools": [], "campaigns": []},
]


class KevinLeadsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.saved = (kl.DIR, kl.LEADS, kl.DISMISSED)
        kl.DIR, kl.LEADS, kl.DISMISSED = self.tmp, self.tmp / "leads.json", self.tmp / "dismissed.json"
        self.load, self.dump = kl.nv.load, kl.nv.dump
        self.rows = json.loads(json.dumps(ROWS))
        kl.nv.load = lambda path: self.rows if path == kl.nv.CVE_FILE else self.load(path)
        kl.nv.dump = lambda path, obj: (_ for _ in ()).throw(AssertionError("rows written")) if path == kl.nv.CVE_FILE else self.dump(path, obj)

    def tearDown(self):
        kl.DIR, kl.LEADS, kl.DISMISSED = self.saved
        kl.nv.load, kl.nv.dump = self.load, self.dump
        shutil.rmtree(self.tmp)

    def run_apply(self):
        changes = self.tmp / "changes.json"
        kl.cmd_apply(SimpleNamespace(from_dir=FIXTURES, changes=changes, delay=0))
        return json.loads(kl.LEADS.read_text()), json.loads(changes.read_text())

    def test_leads_skip_known_names_the_alias_and_community_fields(self):
        before = json.dumps(self.rows)
        leads, changes = self.run_apply()
        names = {l["name"] for l in leads["leads"] if l["cve"] == "CVE-2026-142748"}
        self.assertIn("Storm-0940", names)
        self.assertIn("Mimikatz", names)
        for already in ("Sorry", "Godpotato", "Finalnimagent", "Nemesiis"):
            self.assertNotIn(already, names)
        for community in ("Xmrig", "Cobalt strike - s0154", ""):
            self.assertNotIn(community, names)
        self.assertEqual(len(names), len(changes["new"]))
        self.assertEqual(before, json.dumps(self.rows), "rows are never changed")
        self.assertEqual(1, leads["kev_cves_asked"], "only CISA KEV CVEs are asked")

    def test_second_run_has_no_new_leads_and_dismissed_names_stay_out(self):
        self.run_apply()
        kl.DISMISSED.write_text('["Storm-0940"]')
        leads, changes = self.run_apply()
        self.assertEqual([], changes["new"])
        self.assertNotIn("Storm-0940", {l["name"] for l in leads["leads"]})

    def test_known_matching(self):
        self.assertTrue(kl.known("Godpotato", ["GodPotato"]))
        self.assertTrue(kl.known("Sorry", ["Sorry ransomware (.sorry extension)"]))
        self.assertFalse(kl.known("Rubeus", ["GodPotato", "TDGate"]))


if __name__ == "__main__":
    unittest.main()
