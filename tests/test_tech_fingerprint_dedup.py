"""P12d: tech_fingerprint must wait for live_hosts and skip duplicate httpx -td.

The old filter read tech rows from the project DB, but both collectors ran in
the same dependency tier; on a fresh scan the rows were usually not persisted
yet, so the second `httpx -td` request still happened. The dependency change is
what makes the filter deterministic. Live-target measurement remains pending.
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import db, runtime, scan, scope
from app.collectors import tech_fingerprint
from app.models import Project


class TechFingerprintDedupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.project = Project(
            name="p", root_target="example.test", project_dir=self.root,
            db_path=self.root / "project.db", scope_path=self.root / ".scope")
        db.init_project_db(self.project.db_path)
        scope.write_scope(self.root, ["example.test"])
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test", self.scan_id)

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self):
        with runtime.run_context(self.project), \
                mock.patch.object(tech_fingerprint, "_via_httpx_td",
                                  return_value=None) as td, \
                mock.patch.object(tech_fingerprint, "_via_whatweb",
                                  return_value=None), \
                mock.patch.object(tech_fingerprint, "_probe",
                                  return_value=({}, "", [])):
            findings = tech_fingerprint.run(self.project, self.root)
        return td, findings

    def test_live_hosts_is_a_dependency_and_runs_first(self):
        self.assertIn("live_hosts", scan.COLLECTOR_DEPS["tech_fingerprint"])
        tiers = scan.plan_tiers(["tech_fingerprint"], include_subdomains=False)
        self.assertEqual(tiers, [["live_hosts"], ["tech_fingerprint"]])

    def test_recorded_httpx_tech_skips_duplicate_td(self):
        db.add_tech(self.project.db_path, self.host_id, "nginx", None, "httpx")
        td, findings = self._run()
        self.assertEqual(td.call_args.args[0], [])
        self.assertEqual(findings, [])

    def test_without_recorded_httpx_tech_keeps_td(self):
        td, findings = self._run()
        self.assertEqual(td.call_args.args[0], ["example.test"])
        self.assertEqual(findings, [])

    def test_third_party_cname_refusal_skips_only_that_host(self):
        support = "support.example.test"
        db.upsert_host(self.project.db_path, support, "example.test", self.scan_id)

        def probe(host, base_url=""):
            if host == support:
                raise PermissionError(
                    f"target 'https://{support}/' has a third-party CNAME and "
                    "is unverified; approve a deny rule or confirm ownership first")
            return {}, "", []

        with runtime.run_context(self.project), \
                mock.patch.object(tech_fingerprint, "_via_httpx_td",
                                  return_value=None), \
                mock.patch.object(tech_fingerprint, "_via_whatweb",
                                  return_value=None), \
                mock.patch.object(tech_fingerprint, "_probe",
                                  side_effect=probe) as probe_mock:
            findings = tech_fingerprint.run(self.project, self.root)
        self.assertEqual(findings, [])
        self.assertEqual(probe_mock.call_count, 2)


if __name__ == "__main__":
    unittest.main()
