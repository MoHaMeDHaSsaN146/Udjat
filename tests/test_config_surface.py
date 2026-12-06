"""config_surface: method/WebDAV/framing/policy evidence per route.

The measured gap these tests pin: PracticeB's A5 block (17 entries: XST, WebDAV,
CORS, robots, cross-domain policy) produced zero suggestions because no request
ever asked a route which methods it answers or read its headers.
"""

import json
import unittest
import urllib.parse
from unittest.mock import patch

from app import db
from app.collectors import config_surface
from test_regressions import ProjectCase

ALLOW_PAGE = {
    "/sm_xst.php": {
        "allow": "GET, POST, OPTIONS, TRACE",
        "content-type": "text/html",
    },
    "/sm_webdav.php": {
        "allow": "OPTIONS, PROPFIND",
        "dav": "1",
        "x-frame-options": "SAMEORIGIN",
    },
}


class ConfigSurfaceTests(ProjectCase):
    def _seed(self, paths):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        for path in paths:
            db.add_endpoint(self.project.db_path, host_id, path, scan_id,
                            source="crawler")
        return scan_id

    def _fake(self, seen):
        def request(url, headers, method="GET"):
            seen.append((url, method))
            path = urllib.parse.urlsplit(url).path
            if method == "OPTIONS":
                return 200, dict(ALLOW_PAGE.get(path, {}), **{}), "", ""
            return 200, dict(ALLOW_PAGE.get(path, {})), "<html>ok</html>", ""
        return request

    def test_allow_header_becomes_method_evidence(self):
        self._seed(["/sm_xst.php"])
        seen = []
        with patch.object(config_surface, "_request", self._fake(seen)):
            found = config_surface.run(self.project, self.project.project_dir)
        kinds = {f.kind for f in found}
        self.assertIn("http_allow_methods", kinds)
        self.assertIn("trace_enabled", kinds)
        methods = json.loads(
            next(f for f in found if f.kind == "http_allow_methods").raw_json)["methods"]
        self.assertIn("TRACE", methods)
        self.assertTrue(all(f.category == "CONFIG" for f in found))

    def test_webdav_surface_is_recorded_once(self):
        self._seed(["/sm_webdav.php"])
        with patch.object(config_surface, "_request", self._fake([])):
            found = config_surface.run(self.project, self.project.project_dir)
        self.assertIn("webdav_enabled", {f.kind for f in found})

    def test_missing_frame_protection_is_evidence(self):
        self._seed(["/sm_xst.php"])
        with patch.object(config_surface, "_request", self._fake([])):
            found = config_surface.run(self.project, self.project.project_dir)
        self.assertIn("frame_protection_missing", {f.kind for f in found})

    def test_existing_frame_protection_is_not_reported(self):
        self._seed(["/sm_webdav.php"])
        with patch.object(config_surface, "_request", self._fake([])):
            found = config_surface.run(self.project, self.project.project_dir)
        self.assertNotIn("frame_protection_missing", {f.kind for f in found})

    def test_static_asset_is_not_probed(self):
        self._seed(["/js/app.js", "/images/bee.png"])
        seen = []
        with patch.object(config_surface, "_request", self._fake(seen)):
            config_surface.run(self.project, self.project.project_dir)
        self.assertEqual([s for s in seen if "/js/" in s[0] or "/images/" in s[0]], [])

    def test_scope_refusal_does_not_crash_or_report(self):
        self._seed(["/sm_xst.php"])

        def refuse(url, headers, method="GET"):
            return -1, {}, "", "refused: not in scope"

        with patch.object(config_surface, "_request", refuse):
            found = config_surface.run(self.project, self.project.project_dir)
        self.assertEqual(found, [])

    def test_policy_files_are_read_once_per_host(self):
        self._seed(["/sm_xst.php", "/sm_webdav.php"])
        seen = []

        def request(url, headers, method="GET"):
            seen.append(url)
            path = urllib.parse.urlsplit(url).path
            if path == "/robots.txt":
                return 200, {}, "User-agent: *\nDisallow: /admin\n", ""
            if path == "/crossdomain.xml":
                return 200, {}, '<allow-access-from domain="*"/>', ""
            if method == "OPTIONS":
                return 200, dict(ALLOW_PAGE.get(path, {})), "", ""
            return 200, dict(ALLOW_PAGE.get(path, {})), "<html>ok</html>", ""

        with patch.object(config_surface, "_request", request):
            found = config_surface.run(self.project, self.project.project_dir)
        kinds = {f.kind for f in found}
        self.assertIn("robots_disclosure", kinds)
        self.assertIn("crossdomain_wildcard", kinds)
        self.assertEqual(len([u for u in seen if u.endswith("/robots.txt")]), 1)


if __name__ == "__main__":
    unittest.main()
