"""The research-source catalog must stay complete and point at real files."""
from __future__ import annotations

import unittest
from pathlib import Path

from app import research_sources

ROOT = Path(__file__).resolve().parents[1]

EXPECTED = {
    "portswigger", "project-zero", "assetnote", "projectdiscovery",
    "trail-of-bits", "hackerone-hacktivity", "bugcrowd", "pentester-land",
    "intigriti", "hacktricks", "owasp", "payloads-all-the-things",
    "exploit-db", "nvd", "seebug", "360-netlab", "tencent-xuanwu",
    "knownsec", "qianxin-xlab", "securelist", "positive-technologies",
    "bi-zone", "facct", "pt-swarm",
}


class ResearchSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = research_sources.load()
        cls.sources = cls.data["sources"]

    def test_every_operator_source_is_present(self):
        ids = {source["id"] for source in self.sources}
        self.assertEqual(ids, EXPECTED)
        self.assertEqual(len(self.sources), 24)

    def test_ids_and_urls_are_unique_and_https(self):
        ids = [source["id"] for source in self.sources]
        urls = [source["url"] for source in self.sources]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(urls), len(set(urls)))
        for source in self.sources:
            self.assertTrue(source["url"].startswith("https://"), source["id"])
            for alias in source.get("aliases") or []:
                self.assertTrue(alias.startswith("https://"), source["id"])

    def test_implemented_and_dossier_patterns_point_at_a_real_file(self):
        missing = []
        for source in self.sources:
            for pattern in source["patterns"]:
                if pattern["status"] == "reference_only":
                    continue
                mapping = str(pattern.get("mapping") or "")
                if not mapping or not (ROOT / mapping).exists():
                    missing.append((source["id"], pattern["name"], mapping))
        self.assertEqual(missing, [])

    def test_summary_counts_are_consistent(self):
        summary = research_sources.coverage(self.data)
        self.assertEqual(summary["sources"], 24)
        self.assertEqual(summary["patterns"],
                         summary["implemented"] + summary["dossier"]
                         + summary["reference_only"])
        self.assertGreaterEqual(summary["implemented"], 20)
        self.assertGreaterEqual(summary["dossier"], 10)
        self.assertEqual(summary["access"].get("unavailable", 0), 0)

    def test_old_pentester_land_url_is_documented_as_moved(self):
        source = next(item for item in self.sources
                      if item["id"] == "pentester-land")
        self.assertIn("404", source["note"])
        self.assertTrue(source["url"].endswith("/writeups"))


if __name__ == "__main__":
    unittest.main()
