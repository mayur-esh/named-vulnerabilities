"""Tests for scripts/cve_records.py: CVSS and record facts from CVE records, offline."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import cve_records as cr  # noqa: E402


def record(state="PUBLISHED", cna=None, adp=None):
    return {"cveMetadata": {"state": state, "datePublished": "2026-12-08T17:59:34.908Z"},
            "containers": {"cna": cna or {}, "adp": adp or []}}


class CveRecordsTest(unittest.TestCase):
    def test_cna_then_adp_newest_version_first(self):
        r = record(cna={"providerMetadata": {"shortName": "VulDB"}, "metrics": [
            {"cvssV3_1": {"baseScore": 7.3, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}},
            {"cvssV4_0": {"baseScore": 6.9, "baseSeverity": "MEDIUM", "vectorString": "CVSS:4.0/AV:N"}},
            {"cvssV2_0": {"baseScore": 7.5, "vectorString": "AV:N/AC:L"}}]},
            adp=[{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [
                {"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L"}}, {"other": {}}]}])
        got = cr.record_cvss(r)
        self.assertEqual([(s["source"], s["version"]) for s in got],
                         [("VulDB", "4.0"), ("VulDB", "3.1"), ("VulDB", "2.0"), ("CISA-ADP", "3.1")])
        self.assertIsNone(got[2]["severity"])
        self.assertEqual("adp", got[3]["source_type"])

    def test_bad_scores_are_dropped(self):
        r = record(cna={"metrics": [{"cvssV3_1": {"baseScore": 11, "vectorString": "x"}},
                                    {"cvssV3_0": {"baseScore": 5.0, "vectorString": ""}}]})
        self.assertEqual([], cr.record_cvss(r))

    def test_nvd_primary_only(self):
        doc = {"metrics": {"cvssMetricV31": [
            {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}},
            {"source": "other@example.com", "type": "Secondary", "cvssData": {"baseScore": 9.0, "vectorString": "CVSS:3.1/AV:L"}}]}}
        got = cr.nvd_cvss(doc)
        self.assertEqual([("NVD", 7.5, "nvd")], [(s["source"], s["score"], s["source_type"]) for s in got])

    def test_products_and_description(self):
        r = record(cna={"affected": [{"vendor": "Microsoft", "product": "Microsoft .NET Framework 3.5"},
                                     {"vendor": "n/a", "product": "n/a"}, {"vendor": "yuzutech", "product": "kroki"}],
                        "descriptions": [{"lang": "en", "value": "A.  " + "word " * 200}]})
        self.assertEqual(["Microsoft .NET Framework 3.5", "yuzutech kroki"], cr.products(r))
        d = cr.description(r)
        self.assertLessEqual(len(d), cr.MAX_DESCRIPTION + 2)
        self.assertNotIn("  ", d)

    def test_states(self):
        d = Path(self.id().replace(".", "_"))
        tmp = Path(__file__).resolve().parent / "_tmp_records"
        tmp.mkdir(exist_ok=True)
        try:
            (tmp / "CVE-2015-2235.json").write_text('{"cveMetadata": {"state": "REJECTED"}}', encoding="utf-8")
            self.assertEqual({"cve_record_state": "REJECTED"}, cr.facts("CVE-2015-2235", tmp, None))
            self.assertEqual({"cve_record_state": "NOT_PUBLISHED"}, cr.facts("CVE-2023-31049", tmp, None))
        finally:
            for f in tmp.glob("*.json"):
                f.unlink()
            tmp.rmdir()

    def test_paths(self):
        self.assertTrue(cr.cve_url("CVE-2026-150780").endswith("/cves/2026/150xxx/CVE-2026-150780.json"))
        self.assertTrue(cr.nvd_url("CVE-2014-0160").endswith("/CVE-2014/CVE-2014-01xx/CVE-2014-0160.json"))


if __name__ == "__main__":
    unittest.main()
