"""Tests for scripts/named_vulns.py: the date_added and added_at rules, the bundle fields, the citation
files and the real data.

Each test copies the repository to a temporary folder, so the data in this folder is never
changed. Run from the repository root:

  python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TODAY = dt.datetime.now(dt.timezone.utc).date()


class Repo:
    """A copy of the repository with small data files cut from the real ones."""

    def __init__(self, full: bool = False, citation: bool = False):
        self.tmp = Path(tempfile.mkdtemp(prefix="named-vulns-test-"))
        for part in ("scripts", "schema", "data", "dist"):
            shutil.copytree(ROOT / part, self.tmp / part)
        if citation:
            for name in ("CITATION.cff", ".zenodo.json"):
                shutil.copy2(ROOT / name, self.tmp / name)
        if not full:
            cves = self.load("named_cves_merged.json")
            dated = [r for r in cves if r["date_added"]][:3]
            older = [r for r in cves if r["date_added"] is None][:1]
            self.save("named_cves_merged.json", dated + older)
            no_cves = self.load("named_vulns_no_cve.json")
            self.save("named_vulns_no_cve.json", [r for r in no_cves if r["date_added"]][:1]
                      + [r for r in no_cves if r["date_added"] is None][:1])

    def load(self, name: str):
        return json.loads((self.tmp / "data" / name).read_text(encoding="utf-8"))

    def save(self, name: str, rows) -> None:
        (self.tmp / "data" / name).write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")

    def run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(self.tmp / "scripts" / "named_vulns.py"), *args],
                              capture_output=True, text=True, cwd=self.tmp)

    def close(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


class RulesBase(unittest.TestCase):
    """Shared helpers. It has no tests of its own."""

    def setUp(self):
        self.repo = Repo()
        self.addCleanup(self.repo.close)

    def edit(self, name: str, index: int, **changes):
        rows = self.repo.load(name)
        for key, value in changes.items():
            if value is KeyError:
                rows[index].pop(key, None)
            else:
                rows[index][key] = value
        self.repo.save(name, rows)

    def assertValid(self):
        res = self.repo.run("validate")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def assertRefused(self, text: str):
        res = self.repo.run("validate")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn(text, res.stdout)


class DateAddedRules(RulesBase):
    def test_cut_data_is_valid(self):
        self.assertValid()

    def test_date_added_key_is_required_in_both_files(self):
        self.edit("named_cves_merged.json", 0, date_added=KeyError)
        self.assertRefused("'date_added' is a required property")
        self.setUp()
        self.edit("named_vulns_no_cve.json", 0, date_added=KeyError)
        self.assertRefused("'date_added' is a required property")

    def test_impossible_dates_are_refused(self):
        self.edit("named_cves_merged.json", 0, date_added="2026-02-30")
        self.assertRefused("date_added '2026-02-30' is not a real YYYY-MM-DD date")
        self.setUp()
        self.edit("named_vulns_no_cve.json", 0, feed_listed_date="2026-13-01")
        self.assertRefused("feed_listed_date '2026-13-01' is not a real YYYY-MM-DD date")

    def test_wrong_shape_is_refused_by_the_schema(self):
        self.edit("named_cves_merged.json", 0, date_added="15 December 2026")
        self.assertRefused("does not match")

    def test_future_date_is_refused_but_tomorrow_is_allowed(self):
        self.edit("named_cves_merged.json", 0, date_added=(TODAY + dt.timedelta(days=1)).isoformat())
        self.assertValid()
        self.edit("named_cves_merged.json", 0, date_added=(TODAY + dt.timedelta(days=3)).isoformat())
        self.assertRefused("is in the future")

    def test_date_before_recording_starts_is_refused(self):
        self.edit("named_cves_merged.json", 3, date_added="2026-12-13")
        self.assertRefused("is before 2026-12-14, when recording starts")
        self.setUp()
        self.edit("named_cves_merged.json", 0, date_added="2026-12-14")
        self.assertValid()

    def test_garden_listing_date_is_not_copied_into_date_added(self):
        rows = self.repo.load("named_vulns_no_cve.json")
        old = next(i for i, r in enumerate(rows) if r["date_added"] is None and r["feed_listed_date"]
                   and r["feed_listed_date"] < "2026-12-14")
        self.edit("named_vulns_no_cve.json", old, date_added=rows[old]["feed_listed_date"])
        self.assertRefused("keep the Vulnerability Garden listing date in feed_listed_date")

    def test_null_date_is_allowed_next_to_a_garden_listing_date(self):
        rows = self.repo.load("named_vulns_no_cve.json")
        self.assertTrue(any(r["date_added"] is None and r["feed_listed_date"] for r in rows))
        self.assertValid()

    def test_public_report_row_with_its_merge_date_and_no_garden_date(self):
        rows = self.repo.load("named_vulns_no_cve.json")
        row = dict(rows[0], alias="Public Report Test Name", feed_listed_date=None, feed_listed_date_note=None,
                   date_added=TODAY.isoformat())
        self.repo.save("named_vulns_no_cve.json", rows + [row])
        self.assertValid()

    def test_bundle_carries_date_added(self):
        res = self.repo.run("build")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        bundle = json.loads((self.repo.tmp / "dist" / "named-vulnerabilities.json").read_text(encoding="utf-8"))
        for kind in ("cve_entries", "no_cve_entries"):
            for row in bundle[kind]:
                self.assertIn("date_added", row)
        self.assertEqual(bundle["cve_entries"][0]["date_added"], "2026-12-14")
        self.assertIsNone(bundle["cve_entries"][3]["date_added"])

    def test_build_check_sees_a_changed_date(self):
        self.assertEqual(self.repo.run("build").returncode, 0)
        self.edit("named_cves_merged.json", 0, date_added="2026-12-15")
        res = self.repo.run("build", "--check")
        self.assertEqual(res.returncode, 1, res.stdout)


class AddedAtRules(RulesBase):
    """added_at: the optional UTC time a row entered the dataset (CONTRIBUTING.md, "How added_at is set")."""

    def set_time(self, date_added, added_at, index=0):
        self.edit("named_cves_merged.json", index, date_added=date_added, added_at=added_at)

    def test_a_time_on_the_same_day_is_valid(self):
        self.set_time("2026-12-15", "2026-12-15T21:46:43Z")
        self.assertValid()

    def test_a_missing_or_null_time_is_valid(self):
        self.edit("named_cves_merged.json", 0, added_at=KeyError)
        self.edit("named_cves_merged.json", 1, added_at=None)
        self.assertValid()

    def test_a_time_in_another_form_is_refused(self):
        self.set_time("2026-12-15", "2026-12-15 21:46:43")
        self.assertRefused("added_at")
        self.set_time("2026-12-15", "2026-12-15T21:46:43+00:00")
        self.assertRefused("added_at")

    def test_a_time_that_does_not_exist_is_refused(self):
        self.set_time("2026-12-15", "2026-12-15T25:00:00Z")
        self.assertRefused("added_at '2026-12-15T25:00:00Z' is not a real UTC time")

    def test_a_time_in_the_future_is_refused(self):
        later = dt.datetime.now(dt.timezone.utc).replace(microsecond=0) + dt.timedelta(hours=1)
        self.set_time(later.date().isoformat(), later.strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.assertRefused("is in the future")

    def test_a_time_before_recording_starts_is_refused(self):
        self.set_time("2026-12-14", "2026-12-14T10:00:00Z")
        self.assertRefused("added_at 2026-12-14T10:00:00Z is before 2026-12-15")

    def test_a_time_on_another_day_than_date_added_is_refused(self):
        self.set_time("2026-12-14", "2026-12-15T10:00:00Z")
        self.assertRefused("needs date_added 2026-12-15 (the same UTC day), not 2026-12-14")

    def test_a_time_without_date_added_is_refused(self):
        self.set_time(None, "2026-12-15T10:00:00Z")
        self.assertRefused("needs date_added 2026-12-15 (the same UTC day), not None")

    def test_bundle_carries_added_at_only_where_the_data_has_it(self):
        self.set_time("2026-12-15", "2026-12-15T21:46:43Z")
        self.edit("named_cves_merged.json", 1, added_at=KeyError)
        self.assertEqual(self.repo.run("build").returncode, 0)
        bundle = json.loads((self.repo.tmp / "dist" / "named-vulnerabilities.json").read_text(encoding="utf-8"))
        self.assertEqual(bundle["cve_entries"][0]["added_at"], "2026-12-15T21:46:43Z")
        self.assertNotIn("added_at", bundle["cve_entries"][1])


class RealData(unittest.TestCase):
    def test_committed_data_validates_and_the_bundle_is_current(self):
        repo = Repo(full=True)
        self.addCleanup(repo.close)
        res = repo.run("validate")
        self.assertEqual(res.returncode, 0, res.stdout[-2000:])
        res = repo.run("build", "--check")
        self.assertEqual(res.returncode, 0, res.stdout)

    def test_times_on_record(self):
        rows = json.loads((ROOT / "data" / "named_cves_merged.json").read_text(encoding="utf-8"))
        pick = [r for r in rows if r["alias"] == "PickBucket"]
        self.assertEqual(len(pick), 5)
        self.assertEqual({r.get("added_at") for r in pick}, {"2026-12-15T21:46:43Z"})
        # Names added earlier on 15 December 2026 have no time on record, so none is set.
        for name in ("Smack",):
            self.assertTrue(all(r.get("added_at") is None for r in rows if r["alias"] == name))
        no_cves = json.loads((ROOT / "data" / "named_vulns_no_cve.json").read_text(encoding="utf-8"))
        for name in ("SoftSeal", "hotd0g"):
            self.assertTrue(all(r.get("added_at") is None for r in no_cves if r["alias"] == name))



class CitationFiles(unittest.TestCase):
    """CITATION.cff and .zenodo.json carry the data date as their version and release date."""

    def make(self, full: bool) -> Repo:
        repo = Repo(full=full, citation=True)
        self.addCleanup(repo.close)
        return repo

    def cff(self, repo: Repo) -> str:
        return (repo.tmp / "CITATION.cff").read_text(encoding="utf-8")

    def set_cff(self, repo: Repo, old: str, new: str) -> None:
        text = self.cff(repo)
        self.assertIn(old, text)
        (repo.tmp / "CITATION.cff").write_text(text.replace(old, new, 1), encoding="utf-8")

    def meta_date(self, repo: Repo) -> str:
        return repo.load("metadata.json")["data_as_of"]

    def test_committed_citation_files_match_the_data_date(self):
        meta = json.loads((ROOT / "data" / "metadata.json").read_text(encoding="utf-8"))
        version = meta["data_as_of"].replace("-", ".")
        text = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
        self.assertRegex(text, rf'(?m)^version: "{re.escape(version)}(\.[1-9][0-9]*)?"$')
        self.assertIn(f'date-released: "{meta["data_as_of"]}"', text)
        zen = json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))
        self.assertTrue(zen["version"] == version or zen["version"].startswith(version + "."))
        self.assertEqual(zen["publication_date"], meta["data_as_of"])
        self.assertEqual(zen["upload_type"], "dataset")
        self.assertNotIn("doi", zen)

    def test_build_moves_both_files_to_a_new_data_date(self):
        repo = self.make(full=False)  # the cut data differs from the bundle, so build sets a new date
        res = repo.run("build")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        date = self.meta_date(repo)
        self.assertEqual(date, TODAY.isoformat())
        self.assertIn(f'version: "{date.replace("-", ".")}"', self.cff(repo))
        self.assertIn(f'date-released: "{date}"', self.cff(repo))
        zen = json.loads((repo.tmp / ".zenodo.json").read_text(encoding="utf-8"))
        self.assertEqual((zen["version"], zen["publication_date"]), (date.replace("-", "."), date))
        self.assertEqual(repo.run("build", "--check").returncode, 0)

    def test_build_leaves_everything_else_in_the_files_alone(self):
        repo = self.make(full=False)
        before = self.cff(repo)
        zen_before = json.loads((repo.tmp / ".zenodo.json").read_text(encoding="utf-8"))
        repo.run("build")
        after = self.cff(repo)
        strip = lambda t: [l for l in t.splitlines() if not l.startswith(("version:", "date-released:"))]
        self.assertEqual(strip(before), strip(after))
        zen_after = json.loads((repo.tmp / ".zenodo.json").read_text(encoding="utf-8"))
        for key in ("version", "publication_date"):
            zen_before.pop(key)
            zen_after.pop(key)
        self.assertEqual(zen_before, zen_after)

    def test_a_second_release_number_on_the_same_data_is_kept(self):
        repo = self.make(full=True)
        version = self.meta_date(repo).replace("-", ".")
        self.set_cff(repo, f'version: "{version}"', f'version: "{version}.1"')
        res = repo.run("build", "--check")
        self.assertEqual(res.returncode, 0, res.stdout)
        repo.run("build")
        self.assertIn(f'version: "{version}.1"', self.cff(repo))

    def test_build_check_refuses_a_version_from_another_data_date(self):
        repo = self.make(full=True)
        version = self.meta_date(repo).replace("-", ".")
        self.set_cff(repo, f'version: "{version}"', 'version: "2026.12.01"')
        res = repo.run("build", "--check")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("CITATION.cff does not match data_as_of", res.stdout)

    def test_build_check_refuses_a_stale_zenodo_date(self):
        repo = self.make(full=True)
        path = repo.tmp / ".zenodo.json"
        zen = json.loads(path.read_text(encoding="utf-8"))
        zen["publication_date"] = "2026-12-01"
        path.write_text(json.dumps(zen), encoding="utf-8")
        res = repo.run("build", "--check")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn(".zenodo.json does not match data_as_of", res.stdout)

    def test_build_stops_when_the_version_line_is_missing(self):
        repo = self.make(full=True)
        version = self.meta_date(repo).replace("-", ".")
        self.set_cff(repo, f'version: "{version}"\n', "")
        res = repo.run("build")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("CITATION.cff needs exactly one top-level line", res.stdout)

    def test_a_bare_doi_is_valid_and_a_doi_link_is_refused(self):
        repo = self.make(full=False)
        self.set_cff(repo, '# doi: "10.5281/zenodo.XXXXXXX"', 'doi: "10.5281/zenodo.1234567"')
        res = repo.run("validate")
        self.assertEqual(res.returncode, 0, res.stdout)
        self.set_cff(repo, 'doi: "10.5281/zenodo.1234567"', 'doi: "https://doi.org/10.5281/zenodo.1234567"')
        res = repo.run("validate")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("must be a bare DOI in quotes", res.stdout)

    def test_the_placeholder_doi_line_stays_a_comment(self):
        self.assertIn('# doi: "10.5281/zenodo.XXXXXXX"', (ROOT / "CITATION.cff").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


class HistoryCheck(unittest.TestCase):
    """history --base refuses an older copy of the data uploaded over a newer one."""

    def setUp(self):
        self.repo = Repo()
        self.addCleanup(self.repo.close)
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", "base")

    def git(self, *args: str) -> None:
        subprocess.run(["git", "-C", str(self.repo.tmp), *args], check=True, capture_output=True)

    def set_date(self, days: int) -> None:
        meta = self.repo.load("metadata.json")
        meta["data_as_of"] = (dt.date.fromisoformat(meta["data_as_of"]) + dt.timedelta(days=days)).isoformat()
        self.repo.save("metadata.json", meta)

    def test_an_older_data_date_is_refused(self):
        self.set_date(-1)
        res = self.repo.run("history", "--base", "HEAD")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("data_as_of moved back", res.stdout)

    def test_the_same_or_a_newer_data_date_passes(self):
        self.assertEqual(self.repo.run("history", "--base", "HEAD").returncode, 0)
        self.set_date(1)
        self.assertEqual(self.repo.run("history", "--base", "HEAD").returncode, 0)

    def test_a_removed_row_is_listed_but_not_refused(self):
        rows = self.repo.load("named_cves_merged.json")
        self.repo.save("named_cves_merged.json", rows[1:])
        res = self.repo.run("history", "--base", "HEAD")
        self.assertEqual(res.returncode, 0, res.stdout)
        self.assertIn(f"NOTE named_cves_merged: {rows[0]['alias'].casefold()}", res.stdout)

    def test_an_unknown_commit_is_refused(self):
        res = self.repo.run("history", "--base", "0" * 40)
        self.assertEqual(res.returncode, 1)
        self.assertIn("is not in this checkout", res.stdout)
