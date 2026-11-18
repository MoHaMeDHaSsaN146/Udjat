"""Regression tests for the generic anonymous object-access detector.

The fixture has one exposed object route (anonymous 200) and one protected
route (anonymous 401, shaped like the video API). The detector must replay
both without an Authorization header, flag only the exposed one, and fill a
template placeholder from an identifier an earlier stage already observed.
"""
from __future__ import annotations

import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from app import db, unauth_access
from app.models import Project

BASE = "http://127.0.0.1:9"


class _Response:
    def __init__(self, status: int, payload, ctype: str = "application/json"):
        self.status = status
        self.headers = {"Content-Type": ctype}
        self._body = (payload if isinstance(payload, bytes)
                      else json.dumps(payload).encode())

    def read(self, *_args):
        return self._body

    def geturl(self):
        return ""

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _Fixture:
    def __init__(self):
        self.methods: list[str] = []
        self.urls: list[str] = []
        self.auth_headers: list[str] = []

    def __call__(self, req, timeout=10):
        self.methods.append(req.get_method())
        self.urls.append(req.full_url)
        self.auth_headers.append(req.get_header("Authorization") or "")
        path = urllib.parse.urlsplit(req.full_url).path
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(req.full_url).query)
        if path == "/api/v2/vehicle/101/location":
            return _Response(200, {"id": 101, "location": "garage-a"})
        if path == "/api/v2/user/videos/6":
            return _Response(401, {"error": "unauthorized"})
        if path == "/api/v2/shop/orders" and query.get("order_id") == ["7"]:
            return _Response(200, {"order": {"id": 7, "total": 10}})
        if path == "/api/v2/pages/9":
            return _Response(200, b"<html><body>app shell</body></html>",
                             ctype="text/html")
        if path == "/api/v2/merchant/service_requests/6":
            return _Response(200, {"service_requests": [], "count": 0})
        if path == "/api/v2/merchant/service_requests/XS339RX91PVA18F92":
            return _Response(200, {"service_requests": [{"id": 6}],
                                   "count": 1})
        return _Response(404, {"error": "not found"})


class UnauthAccessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.project = Project(
            name="unauth-fixture", root_target="127.0.0.1",
            project_dir=root, db_path=root / "project.db",
            scope_path=root / ".scope")
        db.init_project_db(self.project.db_path)
        self.fixture = _Fixture()

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, routes, values=None):
        return unauth_access.run(
            self.project, opener=self.fixture, routes=routes,
            object_values=values or [], rate=0, max_requests=20)

    def test_exposed_object_is_a_candidate_and_protected_is_not(self):
        routes = [
            {"route": "/api/v2/vehicle/101/location",
             "url": BASE + "/api/v2/vehicle/101/location"},
            {"route": "/api/v2/user/videos/6",
             "url": BASE + "/api/v2/user/videos/6"},
        ]
        result = self._run(routes)
        self.assertEqual(result["requests"], 2)
        self.assertEqual(result["findings"], 1)
        item = result["findings_list"][0]
        self.assertEqual(item["object_id"], "101")
        self.assertEqual(item["status"], 200)
        self.assertTrue(item["json"])
        self.assertEqual(
            {url for url in self.fixture.urls},
            {BASE + "/api/v2/vehicle/101/location",
             BASE + "/api/v2/user/videos/6"})
        self.assertEqual(set(self.fixture.methods), {"GET"})
        self.assertEqual(set(self.fixture.auth_headers), {""})

    def test_template_is_filled_from_a_stored_identifier(self):
        routes = [{"route": "/api/v2/vehicle/<carId>/location",
                   "url": BASE + "/api/v2/vehicle/<carId>/location"}]
        values = [{"value": "101", "field": "carId", "object_type": "vehicle",
                   "route": "/api/v2/vehicle/vehicles"}]
        result = self._run(routes, values)
        self.assertEqual(result["requests"], 1)
        self.assertEqual(result["findings"], 1)
        self.assertEqual(self.fixture.urls,
                         [BASE + "/api/v2/vehicle/101/location"])

    def test_query_identifier_is_checked(self):
        routes = [{"route": "/api/v2/shop/orders",
                   "url": BASE + "/api/v2/shop/orders?order_id=7"}]
        result = self._run(routes)
        self.assertEqual(result["requests"], 1)
        self.assertEqual(result["findings"], 1)
        self.assertEqual(result["findings_list"][0]["object_id"], "7")

    def test_html_fallback_without_the_identifier_is_not_evidence(self):
        routes = [{"route": "/api/v2/pages/9",
                   "url": BASE + "/api/v2/pages/9"}]
        result = self._run(routes)
        self.assertEqual(result["requests"], 1)
        self.assertEqual(result["findings"], 0)

    def test_empty_json_is_not_evidence(self):
        routes = [{"route": "/api/v2/merchant/service_requests/6",
                   "url": BASE + "/api/v2/merchant/service_requests/6"}]
        result = self._run(routes)
        self.assertEqual(result["requests"], 1)
        self.assertEqual(result["findings"], 0)

    def test_vin_in_the_path_is_an_identifier(self):
        route = "/api/v2/merchant/service_requests/XS339RX91PVA18F92"
        routes = [{"route": route, "url": BASE + route}]
        result = self._run(routes)
        self.assertEqual(result["requests"], 1)
        self.assertEqual(result["findings"], 1)
        self.assertEqual(result["findings_list"][0]["object_id"],
                         "XS339RX91PVA18F92")

    def test_vin_placeholder_rejects_non_vin_values(self):
        routes = [{"route": "/api/v2/merchant/service_requests/<vehicleVIN>",
                   "url": BASE + "/api/v2/merchant/service_requests/<vehicleVIN>"}]
        values = [{"value": "6", "field": "id",
                   "object_type": "service_request",
                   "route": "/api/v2/merchant/service_requests"}]
        result = self._run(routes, values)
        self.assertEqual(result["requests"], 0)
        self.assertEqual(self.fixture.urls, [])

    def test_route_without_an_identifier_sends_nothing(self):
        routes = [{"route": "/api/v2/vehicle/vehicles",
                   "url": BASE + "/api/v2/vehicle/vehicles"}]
        result = self._run(routes)
        self.assertEqual(result["requests"], 0)
        self.assertEqual(self.fixture.urls, [])


if __name__ == "__main__":
    unittest.main()
