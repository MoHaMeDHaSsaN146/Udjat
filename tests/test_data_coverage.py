"""Offline tests for the NVD / Exploit-DB data-coverage index."""
from __future__ import annotations

import csv
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import data_coverage


class FakeNvd:
    """Serves a fixed two-page NVD answer; no network and no key."""

    def __init__(self) -> None:
        self.calls: list[int] = []
        self.pages = {
            0: {"totalResults": 3, "vulnerabilities": [
                {"cve": {
                    "id": "CVE-2024-0001",
                    "descriptions": [{"lang": "en",
                                      "value": "A buffer overflow in the parser."}],
                    "published": "2024-01-02T00:00:00.000",
                    "lastModified": "2024-01-03T00:00:00.000",
                    "metrics": {"cvssMetricV31": [{"cvssData": {
                        "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [{
                        "criteria": "cpe:2.3:a:acme:parser:1.0:*:*:*:*:*:*:*"}]}]}],
                    "references": [{"url": "https://example.test/advisory"}],
                }},
                {"cve": {
                    "id": "CVE-2024-0002",
                    "descriptions": [{"lang": "en",
                                      "value": "An authentication bypass in the login flow."}],
                    "published": "2024-02-01T00:00:00.000",
                    "metrics": {"cvssMetricV31": [{"cvssData": {
                        "baseScore": 7.5, "baseSeverity": "HIGH"}}]},
                }},
            ]},
            2: {"totalResults": 3, "vulnerabilities": [
                {"cve": {
                    "id": "CVE-2023-9999",
                    "descriptions": [{"lang": "en",
                                      "value": "A path traversal in the archive extractor."}],
                    "published": "2023-12-01T00:00:00.000",
                }},
            ]},
        }

    def get(self, params: dict) -> dict:
        start = int(params.get("startIndex") or 0)
        self.calls.append(start)
        return self.pages[start]


class DataCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "coverage.db"
        self.db = data_coverage.connect(self.db_path)

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def _edb_files(self) -> list[tuple[str, Path]]:
        exploit = Path(self.tmp.name) / "exploits.csv"
        shell = Path(self.tmp.name) / "shellcodes.csv"
        fields = ["id", "file", "description", "date_published", "author",
                  "type", "platform", "codes", "tags"]
        with exploit.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerow({"id": "101", "file": "exploits/linux/101.py",
                             "description": "Acme parser buffer overflow",
                             "date_published": "2024-01-10", "author": "a",
                             "type": "remote", "platform": "linux",
                             "codes": "CVE-2024-0001", "tags": "overflow"})
            writer.writerow({"id": "102", "file": "exploits/php/102.txt",
                             "description": "Acme login bypass",
                             "date_published": "2024-02-10", "author": "b",
                             "type": "webapps", "platform": "php",
                             "codes": "CVE-2024-0002", "tags": "auth"})
        with shell.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerow({"id": "201", "file": "shellcodes/linux/201.asm",
                             "description": "Linux x86 exec shellcode",
                             "date_published": "2020-01-01", "author": "c",
                             "type": "shellcode", "platform": "linux",
                             "codes": "", "tags": "shellcode"})
        return [("exploits", exploit), ("shellcodes", shell)]

    def test_build_nvd_paginates_and_skips_empty_rows(self) -> None:
        client = FakeNvd()
        summary = data_coverage.build_nvd(self.db, client, page_size=2)
        self.assertEqual(summary["rows"], 3)
        self.assertEqual(summary["pages"], 2)
        self.assertEqual(client.calls, [0, 2])
        status = data_coverage.status(self.db, self.db_path)
        self.assertEqual(status["nvd_rows"], 3)
        self.assertEqual(status["total_rows"], 3)

    def test_search_finds_prose_and_cve_id(self) -> None:
        data_coverage.build_nvd(self.db, FakeNvd(), page_size=2)
        prose = data_coverage.search(self.db, "authentication bypass")
        self.assertEqual([row["id"] for row in prose], ["CVE-2024-0002"])
        exact = data_coverage.search(self.db, "CVE-2024-0001")
        self.assertEqual([row["id"] for row in exact], ["CVE-2024-0001"])
        # FTS syntax characters must not raise.
        self.assertEqual(data_coverage.search(self.db, '" OR * ( )'), [])

    def test_build_edb_reads_both_searchsploit_csvs(self) -> None:
        summary = data_coverage.build_edb(self.db, self._edb_files())
        self.assertEqual(summary["rows"], 3)
        self.assertEqual(summary["per_source"], {"exploits": 2, "shellcodes": 1})
        hits = data_coverage.search(self.db, "buffer overflow",
                                    source="exploit-db")
        self.assertEqual([row["id"] for row in hits], [101])
        shell = data_coverage.search(self.db, "shellcode", source="exploit-db")
        self.assertEqual([row["id"] for row in shell], [201])

    def test_validate_samples_both_sources(self) -> None:
        data_coverage.build_nvd(self.db, FakeNvd(), page_size=2)
        data_coverage.build_edb(self.db, self._edb_files())
        report = data_coverage.validate(self.db, sample=6, path=self.db_path)
        self.assertEqual(report["checked"], 6)
        self.assertEqual(report["passed"], 6)
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["nvd_sample"], 3)
        self.assertEqual(report["exploit_sample"], 3)

    def test_validate_reports_a_broken_row(self) -> None:
        data_coverage.build_nvd(self.db, FakeNvd(), page_size=2)
        self.db.execute("UPDATE nvd SET description = 'short' "
                        "WHERE id = 'CVE-2024-0001'")
        self.db.commit()
        report = data_coverage.validate(self.db, sample=3, path=self.db_path)
        self.assertGreaterEqual(report["failed"], 1)
        self.assertTrue(any("too short" in item for item in report["failures"]))

    def test_curl_transport_keeps_the_key_out_of_argv(self) -> None:
        seen = {}

        def runner(argv, capture_output, check):
            config = Path(argv[argv.index("-K") + 1])
            seen["argv"] = argv
            seen["config"] = config.read_text(encoding="utf-8")
            return subprocess.CompletedProcess(
                argv, 0, b'{"totalResults": 1}\n200', b"")

        with mock.patch("app.data_coverage.subprocess.run",
                        side_effect=runner):
            payload = data_coverage.curl_transport(
                "https://example.test/cves", {"apiKey": "secret-key",
                                              "User-Agent": "udjat"}, 30)
        self.assertEqual(payload, {"totalResults": 1})
        self.assertNotIn("secret-key", " ".join(seen["argv"]))
        self.assertIn("apiKey: secret-key", seen["config"])

    def test_curl_transport_raises_on_an_http_error(self) -> None:
        def runner(argv, capture_output, check):
            return subprocess.CompletedProcess(argv, 0, b'{}'
                                               b'\n429', b"")

        with mock.patch("app.data_coverage.subprocess.run",
                        side_effect=runner):
            with self.assertRaises(Exception) as caught:
                data_coverage.curl_transport(
                    "https://example.test/cves", {}, 30)
        error = caught.exception
        if hasattr(error, "close"):
            error.close()
        self.assertEqual(getattr(error, "code", 0), 429)

    def test_build_fts_rebuilds_the_index(self) -> None:
        data_coverage.build_nvd(self.db, FakeNvd(), page_size=2)
        self.db.execute("DELETE FROM nvd_fts")
        self.db.commit()
        self.assertEqual(data_coverage.build_fts(self.db), 3)
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM nvd_fts").fetchone()[0], 3)

    def test_rebuild_fts_local_round_trips(self) -> None:
        data_coverage.build_nvd(self.db, FakeNvd(), page_size=2)
        self.db.close()
        result = data_coverage.rebuild_fts_local(self.db_path)
        self.db = data_coverage.connect(self.db_path)
        self.assertEqual(result["fts_rows"], 3)
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM nvd_fts").fetchone()[0], 3)


if __name__ == "__main__":
    unittest.main()
