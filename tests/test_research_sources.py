"""The research-source catalog must stay complete and point at real files.

Four invariants are load-bearing:

* every pattern that is not ``reference_only`` names a file that exists, so
  "implemented" and "dossier" cannot decay into an empty claim;
* every dossier carries ``references:`` whose ``source`` exists and whose
  ``url`` lives on that source's own host, so the operator can re-open the
  original item instead of trusting this file;
* every source carries ``coverage:`` counters that add up, so "nothing is
  left" is arithmetic and not a claim;
* a source may only be ``closed`` when every item is read and a per-item
  ledger exists whose recorded ``items_read`` matches the catalog.
"""
from __future__ import annotations

import tempfile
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
    # Added 2026-12-02 by the residual-reading round (index sources, not
    # operator-listed): verified reachable, no item read in full yet.
    "orange-tsai", "watchtowr-labs", "star-labs", "github-security-lab",
}

EXPECTED_SOURCE_COUNT = 28

# A source may only be ``unavailable`` when it is named here, with a reason.
# The old rule ("no source may be unavailable") forced a false label the
# moment an origin went down; the new rule keeps the label honest without
# letting a new source rot unnoticed.  Adding a name is a deliberate act.
UNAVAILABLE_ALLOWED = {
    # HTTP 521 from the origin (Cloudflare, origin down) on 2026-11-23 from
    # Kali and again on 2026-12-02 from the Windows host.
    "seebug",
}

# Sources that answer only a JavaScript shell.  They are ``partial``: neither
# readable nor unavailable, and nothing may be claimed as extracted from them.
JS_SHELL_SOURCES = {"knownsec", "qianxin-xlab"}

# A source with no enumerable index cannot report a count.  ``items_total: 0``
# says exactly that; it must never be read as "zero items, nothing to do".
UNMEASURED_SOURCES = {"seebug", "knownsec", "qianxin-xlab"}

_REFERENCE_TEMPLATE = """\
version: 1
sources:
  - id: alpha
    name: Alpha
    url: https://alpha.example/
    kind: research
    language: en
    access: readable
    coverage:
      basis: reading
      items_total: 2
      items_read: 0
      items_partial: 0
      items_index_only: 2
      items_remaining: 2
      ledger: ""
      closed: false
      last_item_read_at: ""
    patterns:
      - name: one
        status: dossier
        mapping: docs/x.md
        references:
{references}
  - id: beta
    name: Beta
    url: https://beta.example/
    kind: research
    language: en
    access: readable
    coverage:
      basis: reading
      items_total: 1
      items_read: 0
      items_partial: 0
      items_index_only: 1
      items_remaining: 1
      ledger: ""
      closed: false
      last_item_read_at: ""
    patterns:
      - name: two
        status: reference_only
        mapping: ""
"""

_COVERAGE_TEMPLATE = """\
version: 1
sources:
  - id: alpha
    name: Alpha
    url: https://alpha.example/
    kind: research
    language: en
    access: readable
    coverage:
      basis: {basis}
      items_total: {items_total}
      items_read: {items_read}
      items_partial: {items_partial}
      items_index_only: {items_index_only}
      items_remaining: {items_remaining}
      ledger: {ledger}
      closed: {closed}
      last_item_read_at: {last_item_read_at}
    patterns:
      - name: one
        status: reference_only
        mapping: ""
"""

_COVERAGE_DEFAULTS = {
    "basis": "reading",
    "items_total": 2,
    "items_read": 0,
    "items_partial": 0,
    "items_index_only": 1,
    "items_remaining": 2,
    "ledger": '""',
    "closed": "false",
    "last_item_read_at": '""',
}


def _catalog(references: str) -> dict:
    text = _REFERENCE_TEMPLATE.format(references=references)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "catalog.yaml"
        path.write_text(text, encoding="utf-8")
        return research_sources.load(path)


def _coverage_catalog(root: Path, **overrides) -> dict:
    values = dict(_COVERAGE_DEFAULTS)
    values.update(overrides)
    text = _COVERAGE_TEMPLATE.format(**values)
    path = root / "catalog.yaml"
    path.write_text(text, encoding="utf-8")
    return research_sources.load(path)


class ResearchSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = research_sources.load()
        cls.sources = cls.data["sources"]

    def test_every_operator_source_is_present(self):
        ids = {source["id"] for source in self.sources}
        self.assertEqual(ids, EXPECTED)
        self.assertEqual(len(self.sources), EXPECTED_SOURCE_COUNT)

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
        self.assertEqual(summary["sources"], EXPECTED_SOURCE_COUNT)
        self.assertEqual(summary["patterns"],
                         summary["implemented"] + summary["dossier"]
                         + summary["reference_only"])
        self.assertGreaterEqual(summary["implemented"], 20)
        self.assertGreaterEqual(summary["dossier"], 10)

    def test_only_named_sources_are_unavailable(self):
        unavailable = {source["id"] for source in self.sources
                       if source["access"] == "unavailable"}
        self.assertLessEqual(unavailable, UNAVAILABLE_ALLOWED)
        # The allowlist is not a dumping ground: every name in it must still be
        # unavailable in the catalog, or the exception is stale.
        for name in UNAVAILABLE_ALLOWED:
            source = next(item for item in self.sources if item["id"] == name)
            self.assertEqual(source["access"], "unavailable", name)

    def test_javascript_shell_sources_are_partial_and_say_so(self):
        for name in JS_SHELL_SOURCES:
            source = next(item for item in self.sources if item["id"] == name)
            self.assertEqual(source["access"], "partial", name)
            self.assertIn("JavaScript", source["note"], name)

    def test_old_pentester_land_url_is_documented_as_moved(self):
        source = next(item for item in self.sources
                      if item["id"] == "pentester-land")
        self.assertIn("404", source["note"])
        self.assertTrue(source["url"].endswith("/writeups"))


class ReferenceSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = research_sources.load()
        cls.sources = cls.data["sources"]

    def test_every_dossier_carries_provenance(self):
        missing = [(source["id"], pattern["name"])
                   for source in self.sources
                   for pattern in source["patterns"]
                   if pattern["status"] == "dossier"
                   and not pattern.get("references")]
        self.assertEqual(missing, [])
        self.assertEqual(
            research_sources.coverage(self.data)["dossiers_without_reference"],
            [])

    def test_every_reference_names_a_known_source_on_its_own_site(self):
        by_id = {source["id"]: source for source in self.sources}
        for source in self.sources:
            for pattern in source["patterns"]:
                for ref in pattern.get("references") or []:
                    with self.subTest(source=source["id"],
                                      pattern=pattern["name"]):
                        self.assertIn(ref["source"], by_id)
                        hosts = research_sources._source_hosts(
                            by_id[ref["source"]])
                        host = research_sources._host(ref["url"])
                        self.assertTrue(
                            any(research_sources._same_site(host, h)
                                for h in hosts),
                            f"{ref['url']} is not on {sorted(hosts)}")

    def test_every_reference_records_when_and_how_it_was_read(self):
        for ref in research_sources.references(self.data):
            with self.subTest(ref=ref["url"]):
                self.assertIn(ref.get("confidence"),
                              research_sources.REFERENCE_CONFIDENCE)
                self.assertRegex(str(ref.get("date_added")), r"^\d{4}-\d{2}-\d{2}$")

    def test_coverage_reports_provenance_counts(self):
        summary = research_sources.coverage(self.data)
        self.assertGreaterEqual(summary["references"], summary["dossier"])
        self.assertEqual(sum(summary["reference_confidence"].values()),
                         summary["references"])

    def test_a_reference_with_an_unknown_source_is_rejected(self):
        with self.assertRaises(ValueError):
            _catalog("          - source: ghost\n"
                     "            url: https://alpha.example/post\n")

    def test_a_reference_on_a_foreign_host_is_rejected(self):
        # The point of the check: a copy-paste cannot attach the wrong
        # provenance, which would send the operator to an unrelated page.
        with self.assertRaises(ValueError):
            _catalog("          - source: alpha\n"
                     "            url: https://elsewhere.example/post\n")

    def test_a_reference_may_name_another_source(self):
        # The operator's rule for this round: when a second publisher covers a
        # technique that already has an entry, the new URL is attached to that
        # entry instead of creating a second row.  That only works if the
        # reference's `source` may differ from the row's owner.
        data = _catalog("          - source: beta\n"
                        "            url: https://beta.example/post\n"
                        "            confidence: read\n"
                        "            date_added: '2026-12-02'\n")
        refs = research_sources.references(data)
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0]["owner"], "alpha")
        self.assertEqual(refs[0]["source"], "beta")

    def test_the_url_must_belong_to_the_source_the_reference_names(self):
        with self.assertRaises(ValueError):
            _catalog("          - source: beta\n"
                     "            url: https://alpha.example/post\n")

    def test_a_non_https_reference_is_rejected(self):
        with self.assertRaises(ValueError):
            _catalog("          - source: alpha\n"
                     "            url: http://alpha.example/post\n")

    def test_a_malformed_date_is_rejected(self):
        with self.assertRaises(ValueError):
            _catalog("          - source: alpha\n"
                     "            url: https://alpha.example/post\n"
                     "            date_added: 02-12-2026\n")

    def test_an_unknown_confidence_is_rejected(self):
        with self.assertRaises(ValueError):
            _catalog("          - source: alpha\n"
                     "            url: https://alpha.example/post\n"
                     "            confidence: skimmed\n")

    def test_a_subdomain_of_the_source_is_accepted(self):
        # blog.example.com is the same publisher as example.com; the check is
        # about ownership, not an exact string.
        data = _catalog("          - source: alpha\n"
                        "            url: https://blog.alpha.example/post\n"
                        "            confidence: read\n"
                        "            date_added: '2026-12-02'\n")
        refs = research_sources.references(data)
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0]["confidence"], "read")


class CoverageSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = research_sources.load()
        cls.sources = cls.data["sources"]

    def test_every_source_carries_a_coverage_block(self):
        missing = [source["id"] for source in self.sources
                   if not source.get("coverage")]
        self.assertEqual(missing, [])
        for source in self.sources:
            counts = source["coverage"]
            with self.subTest(source=source["id"]):
                self.assertEqual(
                    counts["items_read"] + counts["items_remaining"],
                    counts["items_total"])
                self.assertLessEqual(
                    counts["items_partial"] + counts["items_index_only"],
                    counts["items_remaining"])

    def test_a_closed_source_has_no_remaining_work(self):
        for source in self.sources:
            counts = source["coverage"]
            if not counts["closed"]:
                continue
            with self.subTest(source=source["id"]):
                self.assertEqual(counts["items_remaining"], 0)
                self.assertEqual(counts["items_read"], counts["items_total"])
                self.assertTrue(counts["ledger"])

    def test_no_closed_source_lacks_a_matching_ledger(self):
        summary = research_sources.coverage(self.data)
        self.assertEqual(
            summary["closed_sources_without_matching_ledger"], [])

    def test_every_source_declares_a_known_coverage_basis(self):
        summary = research_sources.coverage(self.data)
        self.assertEqual(sum(summary["by_basis"][basis]["sources"]
                             for basis in summary["by_basis"]),
                         EXPECTED_SOURCE_COUNT)
        for source in self.sources:
            self.assertIn(source["coverage"]["basis"],
                          research_sources.COVERAGE_BASES, source["id"])

    def test_the_two_cve_indexes_use_data_coverage(self):
        # Decision D1: NVD and Exploit-DB are searchable indexes, not 485k
        # pages a human must read.  The basis is what lets them close on a
        # verified index instead of on items_read == 436,220.
        data_coverage = {source["id"] for source in self.sources
                         if source["coverage"]["basis"] == "data_coverage"}
        self.assertEqual(data_coverage, {"nvd", "exploit-db"})
        summary = research_sources.coverage(self.data)
        self.assertEqual(summary["by_basis"]["data_coverage"]["items_total"],
                         437865 + 48055)
        self.assertEqual(summary["by_basis"]["reading"]["items_total"],
                         summary["items_total"] - 437865 - 48055)

    def test_an_unknown_coverage_basis_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                _coverage_catalog(Path(folder), basis="browsing")

    def test_totals_match_the_per_source_rows(self):
        summary = research_sources.coverage(self.data)
        for field in ("items_total", "items_read", "items_partial",
                      "items_index_only", "items_remaining"):
            with self.subTest(field=field):
                self.assertEqual(
                    summary[field],
                    sum(source["coverage"][field] for source in self.sources))
        self.assertEqual(
            summary["items_untouched"],
            summary["items_remaining"] - summary["items_partial"]
            - summary["items_index_only"])
        self.assertEqual(
            summary["items_read"] + summary["items_remaining"],
            summary["items_total"])
        self.assertEqual(len(summary["source_coverage"]),
                         EXPECTED_SOURCE_COUNT)

    def test_unmeasured_sources_are_reported_not_counted_as_zero_work(self):
        summary = research_sources.coverage(self.data)
        self.assertEqual(set(summary["unmeasured_sources"]),
                         UNMEASURED_SOURCES)
        for name in UNMEASURED_SOURCES:
            source = next(item for item in self.sources if item["id"] == name)
            self.assertEqual(source["coverage"]["items_total"], 0, name)
            self.assertFalse(source["coverage"]["closed"], name)

    def test_an_unmeasured_source_cannot_report_items(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                _coverage_catalog(
                    Path(folder), items_total=0, items_read=0,
                    items_remaining=0, items_index_only=1)

    def test_a_closed_claim_with_remaining_items_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                _coverage_catalog(
                    Path(folder), items_total=2, items_read=1,
                    items_partial=0, items_index_only=1, items_remaining=1,
                    ledger='"ledger.md"', closed="true",
                    last_item_read_at='"2026-12-02"')

    def test_a_closed_claim_without_a_ledger_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                _coverage_catalog(
                    Path(folder), items_total=2, items_read=2,
                    items_partial=0, items_index_only=0, items_remaining=0,
                    ledger='""', closed="true",
                    last_item_read_at='"2026-12-02"')

    def test_a_closed_claim_with_an_unknown_total_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                _coverage_catalog(
                    Path(folder), items_total=0, items_read=0,
                    items_partial=0, items_index_only=0, items_remaining=0,
                    ledger='"ledger.md"', closed="true",
                    last_item_read_at='""')

    def test_a_read_count_without_a_date_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                _coverage_catalog(
                    Path(folder), items_total=2, items_read=1,
                    items_partial=0, items_index_only=1, items_remaining=1,
                    ledger='""', closed="false", last_item_read_at='""')

    def test_a_matching_ledger_closes_the_source(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "ledger.md").write_text(
                "source: alpha\nitems_read: 2\n", encoding="utf-8")
            data = _coverage_catalog(
                root, items_total=2, items_read=2, items_partial=0,
                items_index_only=0, items_remaining=0,
                ledger='"ledger.md"', closed="true",
                last_item_read_at='"2026-12-02"')
            source = data["sources"][0]
            self.assertEqual(
                research_sources.closing_ledger_problem(source, root), "")
            summary = research_sources.coverage(data, root)
            self.assertEqual(
                summary["closed_sources_without_matching_ledger"], [])
            self.assertEqual(summary["sources_closed"], 1)
            self.assertEqual(
                research_sources.references(data), [])

    def test_a_ledger_with_a_different_read_count_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "ledger.md").write_text(
                "source: alpha\nitems_read: 1\n", encoding="utf-8")
            data = _coverage_catalog(
                root, items_total=2, items_read=2, items_partial=0,
                items_index_only=0, items_remaining=0,
                ledger='"ledger.md"', closed="true",
                last_item_read_at='"2026-12-02"')
            source = data["sources"][0]
            problem = research_sources.closing_ledger_problem(source, root)
            self.assertIn("items_read: 1", problem)
            self.assertEqual(
                research_sources.coverage(data, root)[
                    "closed_sources_without_matching_ledger"],
                ["alpha"])

    def test_a_source_without_coverage_is_rejected(self):
        text = ("version: 1\nsources:\n  - id: alpha\n    name: Alpha\n"
                "    url: https://alpha.example/\n    kind: research\n"
                "    language: en\n    access: readable\n"
                "    patterns:\n      - name: one\n"
                "        status: reference_only\n        mapping: ''\n")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "catalog.yaml"
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(ValueError):
                research_sources.load(path)


if __name__ == "__main__":
    unittest.main()
