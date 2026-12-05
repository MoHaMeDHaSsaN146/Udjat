"""Per-host technique context: IPs, WAF, DBMS gating and WAF-block verdicts."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import yaml

from app import db
from app.config import ROOT
from app.techniques import context, loader
from app.techniques.schema import PackError, parse_pack
from test_regressions import ProjectCase


class ContextProfileTests(ProjectCase):

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True, status="alive")

    def test_profile_collects_ips_waf_and_db_engine(self):
        db.add_tech(self.project.db_path, self.host_id, "MySQL", "8.0",
                    "httpx")
        db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "INFO", "dns_record",
            "example.test -> 10.0.0.1, 10.0.0.2",
            json.dumps({"host": "example.test",
                        "a": ["10.0.0.1", "10.0.0.2"]}))
        db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "CONFIG", "waf", "Cloudflare",
            json.dumps({"host": "example.test", "source": "wafw00f"}))

        profile = context.profiles(self.project)["example.test"]

        self.assertEqual(profile.ips, ("10.0.0.1", "10.0.0.2"))
        self.assertEqual(profile.waf, ("Cloudflare",))
        self.assertEqual(profile.dbms, ("mysql",))
        self.assertIn("MySQL 8.0", profile.products)

    def test_a_capability_finding_can_establish_the_engine(self):
        db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "INFO", "capability_confirmed", "verbose database error",
            json.dumps({"capability": "verbose_error_probe",
                        "dbms": "PostgreSQL"}))

        profile = context.profiles(self.project)["example.test"]

        self.assertEqual(profile.dbms, ("postgresql",))

    def test_a_later_no_waf_scan_clears_the_old_waf(self):
        db.add_finding(self.project.db_path, self.scan_id, self.host_id, None,
                       "CONFIG", "waf", "Cloudflare", "{}")
        later = db.create_scan(self.project.db_path)
        db.add_finding(self.project.db_path, later, self.host_id, None,
                       "CONFIG", "waf", "no-waf", "{}")

        profile = context.profiles(self.project)["example.test"]

        self.assertFalse(profile.waf_present)

    def test_a_positive_db_error_card_establishes_the_engine(self):
        db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "INFO", "technique:dbms-error-identification",
            "http://example.test/search?q='",
            json.dumps({"verdict": "candidate", "pack_id":
                        "dbms-error-identification",
                        "reason": "the target returned a MySQL syntax error"}))

        profile = context.profiles(self.project)["example.test"]

        self.assertEqual(profile.dbms, ("mysql",))

    def test_no_waf_and_unknown_are_not_protection_evidence(self):
        db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "CONFIG", "waf", "no-waf-detected", "{}")
        db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "CONFIG", "waf", "unknown-host-unreachable", "{}")

        profile = context.profiles(self.project)["example.test"]

        self.assertEqual(profile.waf, ())

    def test_postgres_and_sql_server_are_canonicalised(self):
        self.assertEqual(context.canonical_dbms("PostgreSQL 15"), "postgresql")
        self.assertEqual(context.canonical_dbms("Microsoft SQL Server"),
                         "mssql")
        self.assertEqual(context.canonical_dbms("MariaDB"), "mysql")
        self.assertEqual(context.canonical_dbms("mysqlnd"), "")


class ContextGateTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.packs = loader.load_packs().by_id()

    def test_known_different_engine_skips_the_card(self):
        pack = self.packs["cypher-injection"]
        profile = context.HostProfile(host="example.test", dbms=("mysql",))

        decision = context.decide(pack, profile)

        self.assertFalse(decision.allowed)
        self.assertIn("does not match", decision.reason)

    def test_unknown_engine_does_not_skip(self):
        pack = self.packs["cypher-injection"]
        profile = context.HostProfile(host="example.test")

        self.assertTrue(context.decide(pack, profile).allowed)

    def test_matching_engine_runs(self):
        pack = self.packs["cypher-injection"]
        profile = context.HostProfile(host="example.test", dbms=("neo4j",))

        self.assertTrue(context.decide(pack, profile).allowed)

    def test_skip_if_waf_card_waits(self):
        pack = self.packs["ssti-evaluation"]
        profile = context.HostProfile(host="example.test",
                                      waf=("Cloudflare",))

        decision = context.decide(pack, profile)

        self.assertFalse(decision.allowed)
        self.assertIn("WAF", decision.reason)

    def test_waf_block_is_not_a_negative(self):
        payload = {"verdict": "negative", "reason": "literal echo",
                   "requests": [{"status": 403}]}
        profile = context.HostProfile(host="example.test",
                                      waf=("Cloudflare",))

        result = context.annotate(payload, profile)

        self.assertEqual(result["verdict"], "inconclusive")
        self.assertTrue(result["waf_blocked"])
        self.assertIn("not a negative", result["reason"])
        self.assertEqual(result["host_context"]["waf"], ["Cloudflare"])

    def test_confirmed_is_never_downgraded_by_a_block(self):
        payload = {"verdict": "confirmed", "reason": "control passed",
                   "requests": [{"status": 403}]}
        profile = context.HostProfile(host="example.test", waf=("WAF",))

        result = context.annotate(payload, profile)

        self.assertEqual(result["verdict"], "confirmed")
        self.assertTrue(result["waf_blocked"])

    def test_context_schema_rejects_an_unknown_key(self):
        data = yaml.safe_load(
            (Path(ROOT) / "techniques" / "cypher-injection.yaml").read_text(
                encoding="utf-8"))
        data["context"]["unknown"] = True

        with self.assertRaises(PackError):
            parse_pack(data, root=ROOT)


if __name__ == "__main__":
    unittest.main()
