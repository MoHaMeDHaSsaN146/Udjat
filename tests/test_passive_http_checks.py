"""passive_http_checks must report what it measured, and only what it measured."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import db as appdb
from app.collectors import passive_http_checks as m
from app.web import Project


class _Headers(dict):
    def __init__(self, pairs, cookies=()):
        super().__init__({k.lower(): v for k, v in pairs.items()})
        self._cookies = list(cookies)

    def get_all(self, name, default=None):
        if name.lower() == "set-cookie":
            return self._cookies or default
        return default


class _Resp:
    def __init__(self, status, pairs, body=b"", cookies=(), url="https://t.test/"):
        self.status, self.headers, self._body = status, _Headers(pairs, cookies), body
        self._url = url

    def read(self, n=None):
        return self._body

    def geturl(self):
        return self._url

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class PassiveChecksTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "p").mkdir()
        self.db_path = self.tmp / "p" / "project.db"
        appdb.init_project_db(self.db_path)
        self.project = Project(name="p", root_target="t.test", project_dir=self.db_path.parent,
                               db_path=self.db_path, scope_path=self.db_path.parent / ".scope")

    def _run(self, root, spec):
        def fake(url, *a, **k):
            return spec if "swagger" in url or "openapi" in url or "api-docs" in url else root
        with mock.patch.object(m, "_fetch", side_effect=fake):
            return m.run(self.project, self.tmp)

    def test_reports_every_missing_header_banner_cookie_and_spec(self):
        root = _Resp(200, {"Server": "Apache-Coyote/1.1", "Content-Type": "text/html"},
                     b"<html>", cookies=['AltoroAccounts="abc"; Version=1'])
        spec = _Resp(200, {"Content-Type": "application/json"}, b'{"paths":{"\/login":{}}}')
        found = {f.kind: f for f in self._run(root, spec)}
        self.assertIn("security_headers", found)
        self.assertEqual(len(json.loads(found["security_headers"].raw_json)["missing"]), 5)
        self.assertEqual(found["server_banner"].value, "Apache-Coyote/1.1")
        self.assertIn("AltoroAccounts", found["cookie_flags"].value)
        self.assertIn("HttpOnly", found["cookie_flags"].value)
        self.assertEqual(found["api_spec_exposed"].endpoint_path, "/swagger/properties.json")

    def test_clean_host_produces_no_header_or_cookie_noise(self):
        root = _Resp(200, {"Content-Security-Policy": "default-src 'self'",
                           "X-Frame-Options": "DENY", "Strict-Transport-Security": "max-age=1",
                           "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                           "Content-Type": "text/html"},
                     b"<html>", cookies=["JSESSIONID=1; Secure; HttpOnly"])
        spec = _Resp(404, {"Content-Type": "text/plain"}, b"nope")
        kinds = {f.kind for f in self._run(root, spec)}
        self.assertNotIn("security_headers", kinds)
        self.assertNotIn("cookie_flags", kinds)
        self.assertNotIn("api_spec_exposed", kinds)


if __name__ == "__main__":
    unittest.main()
