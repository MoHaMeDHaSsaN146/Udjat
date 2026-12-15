"""P3: a collector works only on the hosts of its own scan target."""

from __future__ import annotations

from app import db, runtime, scan_targets
from test_regressions import ProjectCase


class TargetHostFilterTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        for name, root in (("example.test", True),
                           ("www.example.test", False),
                           ("api.example.test", False),
                           ("blog.example.test", False)):
            db.upsert_host(self.project.db_path, name, "example.test",
                           self.scan_id, is_root=root, status="alive")
        db.set_meta(self.project.db_path, "root_target", "example.test")

    def _context(self, target):
        sid = db.create_scan(self.project.db_path, target=target)
        return sid

    def test_root_target_scan_covers_root_and_its_subdomains(self):
        sid = self._context("example.test")
        with runtime.run_context(self.project, sid):
            hosts = db.scan_hostnames(self.project)
        self.assertEqual(sorted(hosts),
                         ["api.example.test", "blog.example.test",
                          "example.test", "www.example.test"])

    def test_subdomain_target_scan_covers_only_that_host(self):
        sid = self._context("api.example.test")
        with runtime.run_context(self.project, sid):
            hosts = db.scan_hostnames(self.project)
        self.assertEqual(hosts, ["api.example.test"])

    def test_url_target_is_parsed_to_its_host(self):
        sid = self._context("https://www.example.test:8443/login")
        with runtime.run_context(self.project, sid):
            hosts = db.scan_hostnames(self.project)
        self.assertEqual(hosts, ["www.example.test"])

    def test_scan_without_target_keeps_every_host(self):
        with runtime.run_context(self.project, self.scan_id):
            hosts = db.scan_hostnames(self.project)
        self.assertIn("blog.example.test", hosts)
        self.assertIn("www.example.test", hosts)

    def test_no_scan_context_keeps_every_host(self):
        self.assertEqual(sorted(db.scan_hostnames(self.project)),
                         ["api.example.test", "blog.example.test",
                          "example.test", "www.example.test"])

    def test_target_with_no_matching_host_falls_back_to_the_target_itself(self):
        sid = self._context("new.example.test")
        with runtime.run_context(self.project, sid):
            hosts = db.scan_hostnames(self.project)
        self.assertEqual(hosts, ["new.example.test"])

    def test_target_hostname_handles_domains_urls_and_ports(self):
        self.assertEqual(scan_targets.target_hostname("example.test"), "example.test")
        self.assertEqual(scan_targets.target_hostname("https://A.Example.test/x"),
                         "a.example.test")
        self.assertEqual(scan_targets.target_hostname("api.example.test:8443"),
                         "api.example.test")
        self.assertEqual(scan_targets.target_hostname(""), "")
