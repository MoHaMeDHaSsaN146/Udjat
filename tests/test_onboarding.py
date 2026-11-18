"""Regression tests for the one-shot, gated onboarding POST.

The fixture opener is the real request path: a read-only check decides whether
the object exists, the claim row is written before the POST, and a second call
must never send another POST — even when the live check still reports an empty
collection.
"""
from __future__ import annotations

import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from app import db, onboarding, sessions
from app.models import Project

BASE = "http://127.0.0.1:9"
HOST = "127.0.0.1:9"


class _Response:
    def __init__(self, status: int, payload):
        self.status = status
        self.headers = {"Content-Type": "application/json"}
        self._body = (payload if isinstance(payload, bytes)
                      else json.dumps(payload).encode())

    def read(self, *_args):
        return self._body

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _Fixture:
    objects: list = []
    methods: list[str] = []
    bodies: list = []
    auths: list[str] = []
    posts = 0
    post_status = 200

    def __call__(self, req, timeout=10):
        type(self).methods.append(req.get_method())
        type(self).auths.append(req.get_header("Authorization") or "")
        path = urllib.parse.urlsplit(req.full_url).path
        if req.get_method() == "POST" and path == "/identity/api/v2/items/add":
            type(self).posts += 1
            type(self).bodies.append(json.loads((req.data or b"{}").decode()))
            if type(self).post_status != 200:
                return _Response(type(self).post_status, {"error": "no"})
            type(self).objects.append({"id": "item-1"})
            return _Response(200, {"status": 200})
        if path == "/identity/api/v2/items":
            return _Response(200, list(type(self).objects))
        return _Response(404, {"error": "not found"})


class OnboardingTests(unittest.TestCase):
    def setUp(self):
        _Fixture.objects = []
        _Fixture.methods = []
        _Fixture.bodies = []
        _Fixture.auths = []
        _Fixture.posts = 0
        _Fixture.post_status = 200
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        (root / ".scope").write_text(BASE + "/\n", encoding="utf-8")
        self.project = Project(
            name="onboarding-fixture", root_target="127.0.0.1",
            project_dir=root, db_path=root / "project.db",
            scope_path=root / ".scope")
        db.init_project_db(self.project.db_path)
        sessions.save_session(self.project, "fixture-a", "customer", HOST, "",
                              bearer="token-a")
        self.spec = {
            "name": "item",
            "base_url": BASE,
            "check": {"path": "/identity/api/v2/items"},
            "post": {"path": "/identity/api/v2/items/add",
                     "body": {"vin": "{vin}", "pincode": "{pincode}"}},
            "verify": {"path": "/identity/api/v2/items"},
        }
        self.values = {"vin": "VIN-FIXTURE", "pincode": "1234"}

    def tearDown(self):
        self._td.cleanup()

    def _run(self, **kwargs):
        return onboarding.run(
            self.project, self.spec, session="fixture-a",
            values=self.values, opener=_Fixture(), **kwargs)

    def test_one_post_then_verified(self):
        result = self._run()
        self.assertEqual(result["status"], "verified")
        self.assertTrue(result["posted"])
        self.assertEqual(result["post_status"], 200)
        self.assertEqual(result["objects_before"], 0)
        self.assertEqual(result["objects_after"], 1)
        self.assertEqual(_Fixture.posts, 1)
        self.assertEqual(_Fixture.methods, ["GET", "POST", "GET"])
        self.assertEqual(_Fixture.bodies, [{"vin": "VIN-FIXTURE",
                                            "pincode": "1234"}])
        self.assertEqual(_Fixture.auths, ["Bearer token-a"] * 3)
        self.assertNotIn("VIN-FIXTURE", json.dumps(result))

    def test_second_call_never_posts_again(self):
        self._run()
        second = self._run()
        self.assertEqual(second["status"], "already-claimed")
        self.assertFalse(second["posted"])
        self.assertEqual(_Fixture.posts, 1)
        self.assertEqual(_Fixture.methods, ["GET", "POST", "GET"])

    def test_existing_object_skips_the_post(self):
        _Fixture.objects = [{"id": "item-0"}]
        result = self._run()
        self.assertEqual(result["status"], "existing")
        self.assertFalse(result["posted"])
        self.assertEqual(_Fixture.posts, 0)
        self.assertEqual(_Fixture.methods, ["GET"])

    def test_failed_post_is_not_retried(self):
        _Fixture.post_status = 500
        result = self._run()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["post_status"], 500)
        second = self._run()
        self.assertEqual(second["status"], "already-claimed")
        self.assertEqual(_Fixture.posts, 1)

    def test_dry_run_sends_no_post_and_claims_nothing(self):
        dry = self._run(dry_run=True)
        self.assertEqual(dry["status"], "would-post")
        self.assertEqual(_Fixture.posts, 0)
        self.assertIsNone(db.get_onboarding_action(
            self.project.db_path, name="item", session="fixture-a"))
        real = self._run()
        self.assertEqual(real["status"], "verified")
        self.assertEqual(_Fixture.posts, 1)


class _PathValueFixture:
    """Check and POST endpoints that carry a caller value in the path."""

    posts = 0
    methods: list[str] = []
    urls: list[str] = []

    def __call__(self, req, timeout=10):
        type(self).methods.append(req.get_method())
        type(self).urls.append(req.full_url)
        path = urllib.parse.urlsplit(req.full_url).path
        if (req.get_method() == "GET"
                and path == "/identity/api/v2/vehicles/VIN-9/reports"):
            return _Response(200, {"reports": list(getattr(type(self), "items", []))})
        if req.get_method() == "POST" and path == "/identity/api/v2/vehicles/VIN-9/reports":
            type(self).posts += 1
            type(self).items = [{"id": 11}]
            return _Response(200, {"id": 11})
        return _Response(404, {"error": "not found"})


class OnboardingPathValueTests(unittest.TestCase):
    def setUp(self):
        _PathValueFixture.posts = 0
        _PathValueFixture.methods = []
        _PathValueFixture.urls = []
        _PathValueFixture.items = []
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        (root / ".scope").write_text(BASE + "/\n", encoding="utf-8")
        self.project = Project(
            name="onboarding-path", root_target="127.0.0.1",
            project_dir=root, db_path=root / "project.db",
            scope_path=root / ".scope")
        db.init_project_db(self.project.db_path)
        sessions.save_session(self.project, "fixture-a", "customer", HOST, "",
                              bearer="token-a")
        self.spec = {
            "name": "report",
            "base_url": BASE,
            "check": {"path": "/identity/api/v2/vehicles/{vin}/reports",
                      "list_key": "reports"},
            "post": {"path": "/identity/api/v2/vehicles/{vin}/reports",
                     "body": {"vin": "{vin}"}},
            "verify": {"path": "/identity/api/v2/vehicles/{vin}/reports",
                       "list_key": "reports"},
        }

    def tearDown(self):
        self._td.cleanup()

    def test_vin_is_filled_in_check_and_post_urls(self):
        result = onboarding.run(
            self.project, self.spec, session="fixture-a",
            values={"vin": "VIN-9"}, opener=_PathValueFixture())
        self.assertEqual(result["status"], "verified")
        self.assertEqual(_PathValueFixture.posts, 1)
        self.assertTrue(all("VIN-9" in url for url in _PathValueFixture.urls))
        self.assertFalse(any("{" in url for url in _PathValueFixture.urls))

    def test_unfilled_placeholder_sends_nothing(self):
        result = onboarding.run(
            self.project, self.spec, session="fixture-a",
            values={}, opener=_PathValueFixture())
        self.assertEqual(result["status"], "missing-value")
        self.assertEqual(_PathValueFixture.posts, 0)
        self.assertEqual(_PathValueFixture.methods, [])


class _MediaFixture:
    """Field check, multipart upload and verification by the POST id."""

    video_id = 0
    posts = 0
    methods: list[str] = []
    content_types: list[str] = []
    bodies: list[bytes] = []
    auths: list[str] = []

    def __call__(self, req, timeout=10):
        type(self).methods.append(req.get_method())
        type(self).content_types.append(req.get_header("Content-type") or "")
        type(self).auths.append(req.get_header("Authorization") or "")
        path = urllib.parse.urlsplit(req.full_url).path
        if path == "/identity/api/v2/user/dashboard":
            return _Response(200, {"id": 8, "video_id": type(self).video_id})
        if req.get_method() == "POST" and path == "/identity/api/v2/user/videos":
            type(self).posts += 1
            type(self).bodies.append(req.data or b"")
            type(self).video_id = 7
            return _Response(200, {"id": 7, "video_name": "clip.mp4"})
        if path == "/identity/api/v2/user/videos/7":
            return _Response(200, {"id": 7, "video_name": "clip.mp4"})
        return _Response(404, {"error": "not found"})


class OnboardingMediaTests(unittest.TestCase):
    def setUp(self):
        _MediaFixture.video_id = 0
        _MediaFixture.posts = 0
        _MediaFixture.methods = []
        _MediaFixture.content_types = []
        _MediaFixture.bodies = []
        _MediaFixture.auths = []
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        (root / ".scope").write_text(BASE + "/\n", encoding="utf-8")
        self.project = Project(
            name="onboarding-media", root_target="127.0.0.1",
            project_dir=root, db_path=root / "project.db",
            scope_path=root / ".scope")
        db.init_project_db(self.project.db_path)
        sessions.save_session(self.project, "fixture-a", "customer", HOST, "",
                              bearer="token-a")
        self.video = root / "clip.mp4"
        self.video.write_bytes(b"\x00\x00\x00\x18ftypmp42UDJATVIDEO")
        self.spec = {
            "base_url": BASE,
            "actions": [
                {"name": "video",
                 "check": {"path": "/identity/api/v2/user/dashboard",
                           "field": "video_id"},
                 "post": {"path": "/identity/api/v2/user/videos",
                          "format": "multipart",
                          "files": {"file": "{video_file}"}},
                 "verify": {"path": "/identity/api/v2/user/videos/{id}",
                            "id_from": "post.id"}},
            ],
        }
        self.values = {"video_file": str(self.video)}

    def tearDown(self):
        self._td.cleanup()

    def _run(self, **kwargs):
        return onboarding.run_spec(
            self.project, self.spec, session="fixture-a",
            values=self.values, opener=_MediaFixture(), **kwargs)

    def test_field_check_multipart_and_id_verification(self):
        results = self._run()
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["object_id"], "7")
        self.assertEqual(_MediaFixture.posts, 1)
        self.assertEqual(_MediaFixture.methods, ["GET", "POST", "GET"])
        self.assertTrue(_MediaFixture.content_types[1].startswith(
            "multipart/form-data; boundary="))
        body = _MediaFixture.bodies[0]
        self.assertIn(b'name="file"; filename="clip.mp4"', body)
        self.assertIn(b"UDJATVIDEO", body)
        self.assertEqual(_MediaFixture.auths, ["Bearer token-a"] * 3)
        self.assertNotIn("UDJATVIDEO", json.dumps(result))

    def test_existing_field_value_skips_the_post(self):
        _MediaFixture.video_id = 3
        results = self._run()
        self.assertEqual(results[0]["status"], "existing")
        self.assertEqual(_MediaFixture.posts, 0)
        self.assertEqual(_MediaFixture.methods, ["GET"])

    def test_sequence_stops_after_a_failed_action(self):
        item_fixture = _Fixture()
        spec = {
            "base_url": BASE,
            "actions": [
                {"name": "item",
                 "check": {"path": "/identity/api/v2/items"},
                 "post": {"path": "/identity/api/v2/items/add",
                          "body": {"vin": "{vin}", "pincode": "{pincode}"}},
                 "verify": {"path": "/identity/api/v2/items"}},
                {"name": "broken",
                 "check": {"path": "/missing"},
                 "post": {"path": "/missing/add", "body": {}},
                 "verify": {"path": "/missing"}},
            ],
        }
        _Fixture.objects = []
        _Fixture.posts = 0
        results = onboarding.run_spec(
            self.project, spec, session="fixture-a",
            values={"vin": "V", "pincode": "1"}, opener=item_fixture)
        self.assertEqual([row["status"] for row in results],
                         ["verified", "check-failed"])
        self.assertEqual(_Fixture.posts, 1)
        claimed = db.get_onboarding_action(
            self.project.db_path, name="broken", session="fixture-a")
        self.assertIsNone(claimed)


if __name__ == "__main__":
    unittest.main()
