"""A target that names a port must crawl that port.

Measured 2026-10-29 on a host that only answers on :8080: the operator's URL
`http://host:8080/` was reduced to the bare host when the project was created,
so the scope line said `host`, the crawl seeded `http://host/` (port 80) and
every request was refused. The run reported `endpoints=0` while looking healthy.

The fix keeps `root_target` bare (host-level comparisons depend on it) and puts
the concrete scheme/port in the scope line the crawl seeds from. A target
WITHOUT an explicit port must behave exactly as before — that is the control
half here.
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import db, runtime, scan, scope
from app.collectors import param_discovery


class ParseTargetTests(unittest.TestCase):
    def test_url_with_port_keeps_it_for_the_scope_line(self):
        parsed = scan.parse_target_input("http://demo.example.test:8080/")
        self.assertEqual(parsed["host"], "demo.example.test")
        self.assertEqual(parsed["value"], "demo.example.test")
        self.assertEqual(parsed["scope_url"], "http://demo.example.test:8080")

    def test_host_port_defaults_to_http(self):
        parsed = scan.parse_target_input("demo.example.test:8080")
        self.assertEqual(parsed["host"], "demo.example.test")
        self.assertEqual(parsed["scope_url"], "http://demo.example.test:8080")

    def test_url_without_port_keeps_the_path_as_a_seed(self):
        parsed = scan.parse_target_input("https://demo.example.test/login")
        self.assertEqual(parsed["host"], "demo.example.test")
        self.assertEqual(parsed["value"], "demo.example.test")
        self.assertNotIn("scope_url", parsed)
        self.assertEqual(parsed["path"], "/login")

    def test_bare_domain_is_unchanged(self):
        parsed = scan.parse_target_input("demo.example.test")
        self.assertNotIn("scope_url", parsed)

    def test_https_port_keeps_its_scheme(self):
        parsed = scan.parse_target_input("https://demo.example.test:8443/")
        self.assertEqual(parsed["scope_url"], "https://demo.example.test:8443")


class ProjectScopeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        patcher = mock.patch.object(scan, "PROJECTS_DIR", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_port_lands_in_the_scope_file_and_in_the_seeds(self):
        project = scan.ensure_project("http://demo.example.test:8080/")
        line = (project.project_dir / ".scope").read_text(encoding="utf-8").strip()
        self.assertEqual(line, "http://demo.example.test:8080")

        seeds = scope.seed_urls(project.root_target, project.project_dir)
        self.assertTrue(seeds, "a port scope rule must still produce seeds")
        self.assertTrue(all(":8080" in url for url in seeds), seeds)
        self.assertTrue(all(url.startswith("http://") for url in seeds), seeds)
        self.assertIn("http://demo.example.test:8080/", seeds)

    def test_session_host_with_port_is_an_authority_not_ipv6(self):
        """A session is bound to host:port; seed_urls must not bracket it.

        Regression: `seed_urls("demo.example.test:8080", ...)` produced
        `http://[demo.example.test:8080]/`, no rule matched, and every
        authenticated crawl answered "no in-scope crawl start".
        """
        project = scan.ensure_project("http://demo.example.test:8080/")
        seeds = scope.seed_urls("demo.example.test:8080", project.project_dir)
        self.assertIn("http://demo.example.test:8080/", seeds)
        self.assertFalse(any("[" in url for url in seeds), seeds)

    def test_root_target_stays_a_bare_host(self):
        project = scan.ensure_project("http://demo.example.test:8080/")
        self.assertEqual(project.root_target, "demo.example.test")

    def test_a_target_without_a_port_writes_the_bare_host(self):
        project = scan.ensure_project("example.test")
        line = (project.project_dir / ".scope").read_text(encoding="utf-8").strip()
        self.assertEqual(line, "example.test")

    def test_same_project_can_be_reopened_with_the_port_url(self):
        first = scan.ensure_project("http://demo.example.test:8080/")
        second = scan.ensure_project("http://demo.example.test:8080/")
        self.assertEqual(first.project_dir, second.project_dir)
        self.assertEqual(second.root_target, "demo.example.test")

    def test_the_recorded_origin_is_stored_as_base_url(self):
        project = scan.ensure_project("http://demo.example.test:8080/")
        self.assertEqual(scan.project_base_url(project),
                         "http://demo.example.test:8080")

    def test_a_target_without_a_port_records_no_base_url(self):
        project = scan.ensure_project("example.test")
        self.assertEqual(scan.project_base_url(project), "")

    def test_a_context_path_becomes_a_crawl_seed_not_a_scope_narrowing(self):
        project = scan.ensure_project("http://demo.example.test:8080/PracticeD/")
        self.assertEqual(scan.project_seed_paths(project), ["/PracticeD"])
        self.assertEqual(scan.project_start_url(project),
                         "http://demo.example.test:8080/PracticeD")
        # The origin rule keeps the whole host in scope; the path is a start
        # point, so a link to /PracticeD/login is allowed.
        self.assertTrue(scope.is_in_scope(
            "http://demo.example.test:8080/PracticeD/login",
            scope.load_scope_lines(project.project_dir)))


class DiscoveryVersusAuthorizationTests(unittest.TestCase):
    """Discovery must see the host; sending must stay pinned to the port."""

    LINES = ["http://demo.example.test:8080"]

    def test_the_bare_host_is_a_discovery_candidate(self):
        self.assertTrue(scope.host_is_candidate("demo.example.test", self.LINES))

    def test_a_full_url_on_the_port_is_authorized(self):
        self.assertTrue(scope.is_in_scope(
            "http://demo.example.test:8080/login.jsp", self.LINES))

    def test_the_default_port_url_is_still_refused(self):
        # The fix must not widen authorization: only 8080 was named.
        self.assertFalse(scope.is_in_scope(
            "http://demo.example.test/login.jsp", self.LINES))

    def test_a_bare_host_is_not_an_authorization(self):
        self.assertFalse(scope.is_in_scope("demo.example.test", self.LINES))


class ParamDiscoveryBaseTests(unittest.TestCase):
    """The recorded origin replaces the https-then-http:80 guess."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        patcher = mock.patch.object(scan, "PROJECTS_DIR", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_recorded_port_is_used_and_no_scheme_is_guessed(self):
        project = scan.ensure_project("http://demo.example.test:8080/")
        sid = db.create_scan(project.db_path)
        host_id = db.upsert_host(project.db_path, "demo.example.test",
                                 "demo.example.test", sid)
        # A URL creates the service row, which is what marks the endpoint
        # resolved; a path-only legacy row is deliberately skipped by the
        # collector as an inventory note, not a live route.
        db.add_endpoint(project.db_path, host_id, "/p1", sid, "crawler", "GET",
                        url="http://demo.example.test:8080/p1")
        workdir = self.root / "work"
        workdir.mkdir()
        with runtime.run_context(project, sid, scope_lines=[
                "http://demo.example.test:8080"]):
            with mock.patch.object(param_discovery, "_arjun",
                                   return_value=[]) as arjun, \
                 mock.patch.object(param_discovery, "_miner",
                                   return_value=[]), \
                 mock.patch.object(param_discovery, "_get",
                                   return_value=(200, "", "")) as get, \
                 mock.patch.object(param_discovery, "SLEEP", 0):
                param_discovery.run(project, workdir)
        self.assertEqual(arjun.call_args[0][0],
                         "http://demo.example.test:8080/p1")
        # The collector does read the page once to learn its declared fields,
        # and the URL it asks for is the recorded origin verbatim: no
        # https-then-http:80 guess is made on the way.
        calls = [call.args[0] for call in get.call_args_list]
        self.assertTrue(calls, "the declared-field read never fetched the route")
        # Every read goes to the recorded origin, port included. The collector
        # may also read the host root while it resolves a session, which is the
        # same origin and therefore the same assertion.
        for url in calls:
            self.assertTrue(url.startswith("http://demo.example.test:8080"), url)
        self.assertIn("http://demo.example.test:8080/p1", calls)


if __name__ == "__main__":
    unittest.main()
