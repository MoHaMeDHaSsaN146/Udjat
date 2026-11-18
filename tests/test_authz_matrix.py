"""Regression tests for the GET-only object-id + authorization matrix.

The fixture server logic is a pure opener, so the test proves the real
comparison path: A's identifier is extracted from A's authenticated response,
linked to A's session, replayed as B, and only reported when B receives the
same identifier and JSON shape. A denial (403) must never produce a finding,
and every recorded request must be GET.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from app import authz_matrix, db, sessions
from app.models import Project

BASE = "http://127.0.0.1:9"
HOST = "127.0.0.1:9"
AUTH_A = "Bearer token-a"
AUTH_B = "Bearer token-b"


class _Response:
    def __init__(self, status: int, payload, headers: dict | None = None):
        self.status = status
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self._body = (payload if isinstance(payload, bytes)
                      else json.dumps(payload).encode())
        self._url = ""

    def read(self, *_args):
        return self._body

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _Fixture:
    anon_object_ok = False
    methods: list[str] = []
    urls: list[str] = []

    def __call__(self, req, timeout=10):
        type(self).methods.append(req.get_method())
        type(self).urls.append(req.full_url)
        path = urllib.parse.urlsplit(req.full_url).path
        auth = req.get_header("Authorization") or ""
        if path == "/api/v2/vehicle/vehicles":
            if auth == AUTH_A:
                return _Response(200, {"vehicles": [
                    {"id": 101, "name": "A car"}]})
            if auth == AUTH_B:
                return _Response(200, {"vehicles": [
                    {"id": 202, "name": "B car"}]})
            return _Response(401, {"error": "unauthorized"})
        if path == "/api/v2/vehicle/101/location":
            if auth in (AUTH_A, AUTH_B) or type(self).anon_object_ok:
                return _Response(200, {"id": 101, "location": "garage-a",
                                       "owner": "A"})
            return _Response(401, {"error": "unauthorized"})
        if path == "/api/v2/user/dashboard":
            if auth == AUTH_A:
                return _Response(200, {"id": 7, "email": "a@example.org"})
            if auth == AUTH_B:
                return _Response(403, {"error": "forbidden"})
            return _Response(401, {"error": "unauthorized"})
        if path == "/api/v2/orders/all":
            if auth == AUTH_A:
                return _Response(200, {"orders": [{"orderId": 9001}]})
            if auth == AUTH_B:
                return _Response(200, {"orders": []})
            return _Response(401, {"error": "unauthorized"})
        if path == "/api/v2/posts/recent":
            if auth in (AUTH_A, AUTH_B):
                return _Response(200, {"posts": [{"id": "p5001",
                                                   "title": "hello"}]})
            return _Response(401, {"error": "unauthorized"})
        if path == "/api/v2/vehicle/101/status":
            if auth in (AUTH_A, AUTH_B):
                return _Response(200, {"id": 101, "status": "ok",
                                       "location": "garage-a"})
            return _Response(401, {"error": "unauthorized"})
        if path == "/api/v2/mechanics":
            return _Response(301, b"", {"Location": "/api/v2/mechanics/"})
        if path == "/api/v2/mechanics/":
            if auth in (AUTH_A, AUTH_B):
                return _Response(200, {"mechanics": [{"id": 301,
                                                       "mechanic_code": "M-A"}]})
            return _Response(401, {"error": "unauthorized"})
        if path == "/api/v2/away":
            return _Response(302, b"", {"Location": "http://elsewhere.test/x"})
        if path == "/api/v2/posts/p5001":
            if auth in (AUTH_A, AUTH_B):
                return _Response(200, {"id": "p5001", "title": "hello"})
            return _Response(401, {"error": "unauthorized"})
        return _Response(404, {"error": "not found"})


class AuthzMatrixTests(unittest.TestCase):
    def setUp(self):
        _Fixture.anon_object_ok = False
        _Fixture.methods = []
        _Fixture.urls = []
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        (root / ".scope").write_text(BASE + "/\n", encoding="utf-8")
        self.project = Project(
            name="authz-fixture", root_target="127.0.0.1",
            project_dir=root, db_path=root / "project.db",
            scope_path=root / ".scope")
        db.init_project_db(self.project.db_path)
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(
            self.project.db_path, "127.0.0.1", "127.0.0.1",
            self.scan_id, is_root=True)
        sessions.save_session(self.project, "fixture-a", "customer", HOST, "",
                              bearer="token-a")
        sessions.save_session(self.project, "fixture-b", "customer", HOST, "",
                              bearer="token-b")
        self.routes = [self._route("/api/v2/vehicle/vehicles"),
                       self._route("/api/v2/vehicle/<carId>/location"),
                       self._route("/api/v2/user/dashboard"),
                       self._route("/api/v2/orders/all")]

    def tearDown(self):
        self._td.cleanup()

    def _route(self, path: str) -> dict:
        endpoint_id = db.add_endpoint(
            self.project.db_path, self.host_id, path, self.scan_id,
            source="test", method="GET")
        return {"id": endpoint_id, "hostname": "127.0.0.1", "route": path,
                "url": BASE + path}

    def _run(self, **kwargs):
        kwargs.setdefault("peers", ["fixture-b"])
        kwargs.setdefault("routes", self.routes)
        return authz_matrix.run(
            self.project, opener=_Fixture(), scan_id=self.scan_id,
            session_name="fixture-a", rate=0, **kwargs)

    def test_object_id_is_linked_to_the_session_that_received_it(self):
        self._run()
        rows = db.list_object_ids(self.project.db_path, session="fixture-a")
        pairs = {(row["route"], row["field"], row["value"])
                 for row in rows}
        self.assertIn(("/api/v2/vehicle/vehicles", "id", "101"), pairs)
        self.assertTrue(all(row["source"] == "body" for row in rows
                            if row["value"] == "101"))
        peer = db.list_object_ids(self.project.db_path, session="fixture-b")
        self.assertIn("202", {row["value"] for row in peer})

    def test_bola_candidate_requires_the_peer_to_receive_the_owner_object(self):
        result = self._run()
        checks = {(item["check"], item["route"])
                  for item in result["findings_list"]}
        self.assertIn(("bola_candidate",
                       "/api/v2/vehicle/101/location"), checks)
        finding = next(item for item in result["findings_list"]
                       if item["check"] == "bola_candidate")
        self.assertEqual(finding["raw"]["owner_session"], "fixture-a")
        self.assertEqual(finding["raw"]["peer_session"], "fixture-b")
        self.assertTrue(finding["raw"]["requires_review"])
        self.assertEqual(finding["raw"]["statuses"]["anonymous"], 401)
        # The 403 peer route and the non-overlapping collection must not fire.
        routes = {item["route"] for item in result["findings_list"]}
        self.assertNotIn("/api/v2/user/dashboard", routes)
        self.assertNotIn("/api/v2/orders/all", routes)
        self.assertTrue(_Fixture.methods)
        self.assertEqual(set(_Fixture.methods), {"GET"})
        # A literal template is a substitution target, never a request URL.
        self.assertFalse(any("<" in url for url in _Fixture.urls))
        self.assertNotIn("token-a", json.dumps(result["findings_list"]))
        self.assertNotIn("token-b", json.dumps(result["findings_list"]))

    def test_public_object_is_recorded_as_unauthenticated_not_bola(self):
        _Fixture.anon_object_ok = True
        result = self._run()
        checks = {item["check"] for item in result["findings_list"]}
        self.assertIn("unauth_object_access", checks)
        self.assertNotIn("bola_candidate", checks)

    def test_shared_feed_is_not_reported_as_bola(self):
        routes = self.routes + [self._route("/api/v2/posts/recent"),
                                self._route("/api/v2/posts/<postId>")]
        result = self._run(routes=routes)
        checks = {(item["check"], item["route"])
                  for item in result["findings_list"]}
        self.assertNotIn(("bola_candidate", "/api/v2/posts/p5001"), checks)
        self.assertNotIn(("bola_collection_candidate",
                          "/api/v2/posts/recent"), checks)
        self.assertFalse(authz_matrix._shared_object({"object_type": "order"}))
        self.assertTrue(authz_matrix._shared_object({"object_type": "post"}))

    def test_route_selection_is_fair_across_gateway_prefixes(self):
        out = []
        for prefix in ("identity", "workshop", "community", "chatbot"):
            for i in range(10):
                route = f"/{prefix}/api/v2/items/{i}"
                out.append({"route": route, "url": "http://x" + route})
        out.append({"route": "/api/v2/plain", "url": "http://x/api/v2/plain"})
        out.append({"route": "/identity/api/v2/vehicle/<carId>/location",
                    "url": "http://x/identity/api/v2/vehicle/<carId>/location"})
        selected = authz_matrix._select_routes(out, 12)
        fetched = [row for row in selected if not row.get("template")]
        self.assertEqual({row["route"].split("/")[1] for row in fetched},
                         {"identity", "workshop", "community", "chatbot"})
        self.assertNotIn("/api/v2/plain", {row["route"] for row in fetched})
        self.assertTrue(any(row.get("template") for row in selected))

    def test_prefixed_concrete_routes_rank_before_templates(self):
        self.assertLess(
            authz_matrix._rank({"route": "/identity/api/v2/vehicle/vehicles"}),
            authz_matrix._rank({"route": "/api/v2/vehicle/vehicles"}))
        self.assertGreater(
            authz_matrix._rank({"route": "/identity/api/v2/vehicle/<carId>/location"}),
            authz_matrix._rank({"route": "/api/v2/vehicle/vehicles"}))

    def test_same_origin_trailing_slash_redirect_is_followed_once(self):
        routes = self.routes + [self._route("/api/v2/mechanics")]
        result = self._run(routes=routes)
        rows = db.list_object_ids(self.project.db_path, session="fixture-a")
        self.assertIn(("/api/v2/mechanics", "id", "301"),
                      {(row["route"], row["field"], row["value"])
                       for row in rows})
        self.assertIn("http://127.0.0.1:9/api/v2/mechanics/", _Fixture.urls)
        self.assertEqual(set(_Fixture.methods), {"GET"})
        self.assertEqual(result["requests"], len(_Fixture.urls))

    def test_redirect_to_another_origin_is_never_followed(self):
        self._run(routes=[self._route("/api/v2/away")])
        self.assertFalse(any("elsewhere.test" in url for url in _Fixture.urls))
        self.assertEqual(set(_Fixture.methods), {"GET"})

    def test_slash_redirect_requires_the_same_path(self):
        base = "http://127.0.0.1:9/api/v2/items"
        moved = {"status": 301, "headers": {"location": "/api/v2/other/"}}
        same = {"status": 301, "headers": {"location": "/api/v2/items/"}}
        query = {"status": 301, "headers": {"location": "/api/v2/items/?a=1"}}
        self.assertIsNone(authz_matrix._slash_redirect(base, moved))
        self.assertIsNone(authz_matrix._slash_redirect(base, query))
        self.assertIsNone(authz_matrix._slash_redirect(base, {"status": 200}))
        self.assertEqual(authz_matrix._slash_redirect(base, same),
                         "http://127.0.0.1:9/api/v2/items/")

    def test_each_scan_keeps_its_own_object_id_observations(self):
        self._run()
        second = db.create_scan(self.project.db_path)
        authz_matrix.run(
            self.project, opener=_Fixture(), scan_id=second,
            session_name="fixture-a", peers=["fixture-b"], rate=0,
            routes=self.routes)
        first_rows = db.list_object_ids(self.project.db_path,
                                        session="fixture-a",
                                        scan_id=self.scan_id)
        second_rows = db.list_object_ids(self.project.db_path,
                                         session="fixture-a", scan_id=second)
        self.assertIn("101", {row["value"] for row in first_rows})
        self.assertIn("101", {row["value"] for row in second_rows})

    def test_legacy_object_id_table_is_rebuilt_with_scan_scoped_key(self):
        legacy = Path(self._td.name) / "legacy-project.db"
        con = sqlite3.connect(legacy)
        con.execute(
            "CREATE TABLE object_ids (id INTEGER PRIMARY KEY, "
            "scan_id INTEGER, endpoint_id INTEGER, host TEXT NOT NULL, "
            "route TEXT NOT NULL, url TEXT NOT NULL, session TEXT NOT NULL, "
            "field TEXT NOT NULL, object_type TEXT, value TEXT NOT NULL, "
            "source TEXT NOT NULL, seen_at TEXT NOT NULL, "
            "UNIQUE(host, route, field, value, session))")
        con.commit()
        con.close()
        for scan_id in (1, 2):
            db.add_object_id(legacy, session="s", route="/r",
                             url="http://x/r", field="id", value="1",
                             host="x", scan_id=scan_id)
        rows = db.list_object_ids(legacy, session="s")
        self.assertEqual(len(rows), 2)

    def test_path_literals_do_not_claim_ownership(self):
        result = self._run(routes=[self._route("/api/v2/vehicle/101/status")])
        self.assertEqual(result["findings"], 0)
        self.assertEqual(result["object_candidates"], 0)
        rows = db.list_object_ids(self.project.db_path, session="fixture-a")
        self.assertIn(("path", "101"),
                      {(row["field"], row["value"]) for row in rows})

    def test_resource_families_get_their_own_selection_slot(self):
        self.assertNotEqual(
            authz_matrix._group_key("/identity/api/v2/vehicle/vehicles"),
            authz_matrix._group_key("/identity/api/v2/user/dashboard"))
        out = []
        for i in range(12):
            out.append({"route": f"/identity/api/v2/user/items/{i}",
                        "url": "http://x/u%d" % i})
        out.append({"route": "/identity/api/v2/vehicle/vehicles",
                    "url": "http://x/vehicles"})
        out.append({"route": "/identity/api/v2/vehicle/<carId>/location",
                    "url": "http://x/vehicle"})
        selected = authz_matrix._select_routes(out, 4)
        fetched = {row["route"] for row in selected
                   if not row.get("template")}
        self.assertIn("/identity/api/v2/vehicle/vehicles", fetched)

    def test_capture_proven_routes_are_selected_first(self):
        out = [{"route": f"/chatbot/api/v2/items/{i}",
                "url": "http://x/chat%d" % i} for i in range(8)]
        out += [{"route": "/identity/api/v2/vehicle/vehicles",
                 "url": "http://x/vehicles", "ok": True},
                {"route": "/identity/api/v2/vehicle/1/status",
                 "url": "http://x/v1"},
                {"route": "/identity/api/v2/vehicle/2/status",
                 "url": "http://x/v2"},
                {"route": "/workshop/api/shop/orders/all",
                 "url": "http://x/orders", "ok": True},
                {"route": "/workshop/api/shop/products",
                 "url": "http://x/products"},
                {"route": "/workshop/api/shop/orders",
                 "url": "http://x/order-create"}]
        selected = authz_matrix._select_routes(out, 2)
        self.assertEqual({row["route"] for row in selected},
                         {"/identity/api/v2/vehicle/vehicles",
                          "/workshop/api/shop/orders/all"})

    def test_server_side_action_get_routes_are_not_replayed(self):
        routes = self.routes + [
            self._route("/identity/api/v2/user/videos/convert_video")]
        result = self._run(routes=routes)
        self.assertFalse(any("convert_video" in url for url in _Fixture.urls))
        self.assertEqual(result["routes"], len(routes) - 1)
        self.assertEqual(
            authz_matrix._UNSAFE_GET_RE.search(
                "/identity/api/v2/user/videos/convert_video") is not None,
            True)

    def test_missing_peer_session_sends_no_request(self):
        result = authz_matrix.run(
            self.project, opener=_Fixture(), scan_id=self.scan_id,
            session_name="fixture-a", peers=[], routes=self.routes, rate=0)
        self.assertEqual(result["requests"], 0)
        self.assertEqual(result["findings"], 0)
        self.assertIn("peer", result["reason"])
        self.assertEqual(_Fixture.methods, [])


if __name__ == "__main__":
    unittest.main()
