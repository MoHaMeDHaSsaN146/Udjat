"""Unit tests for app/capture_hints.py.

The point of these tests is the PRIVACY contract as much as the parsing: a
credential value must never appear in the returned dict, in any field, under
any spelling. Everything else is grammar coverage.
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import capture_hints  # noqa: E402

SECRET = "S3cr3t-Pa55w0rd-do-not-store"
ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"


class HostHints(unittest.TestCase):
    def test_url_value_yields_host_port_and_path(self):
        body = json.dumps({
            "spring.data.mongodb.uri":
                f"mongodb://app:{SECRET}@10.4.2.9:27017/appdb",
            "name": "orders"}).encode()
        hints = capture_hints.extract(body, "application/json")
        hosts = [(h["host"], h["port"]) for h in hints["hosts"]]
        self.assertIn(("10.4.2.9", 27017), hosts)
        # userinfo is stripped, never recorded anywhere
        self.assertNotIn(SECRET, json.dumps(hints))

    def test_internal_suffix_host(self):
        body = json.dumps({"backend": "redis-01.cache.svc.cluster.local"}).encode()
        hints = capture_hints.extract(body, "application/json")
        self.assertEqual(hints["hosts"][0]["host"],
                         "redis-01.cache.svc.cluster.local")

    def test_loopback_only_through_key_context(self):
        # 127.0.0.1 in prose is documentation, not a pivot.
        prose = b"Run the agent on 127.0.0.1 and open the dashboard."
        self.assertEqual(capture_hints.extract(prose, "text/plain"), {})
        body = json.dumps({"registry": "http://127.0.0.3:5000"}).encode()
        hints = capture_hints.extract(body, "application/json")
        self.assertEqual((hints["hosts"][0]["host"], hints["hosts"][0]["port"]),
                         ("127.0.0.3", 5000))

    def test_html_page_is_not_mined_for_hosts(self):
        page = (b"<html><body>Tutorial: connect to 10.4.2.9:27017 for the "
                b"demo cluster.</body></html>")
        self.assertEqual(capture_hints.extract(page, "text/html"), {})

    def test_private_ip_regex_in_machine_body(self):
        body = b"host=10.0.5.7\nport=5432\n"
        hints = capture_hints.extract(body, "text/plain")
        self.assertEqual([h["host"] for h in hints["hosts"]], ["10.0.5.7"])

    def test_bare_route_path_value(self):
        body = json.dumps({"deploy_hook": "/internal/deploy"}).encode()
        hints = capture_hints.extract(body, "application/json")
        self.assertEqual(hints["paths"], ["/internal/deploy"])
        self.assertNotIn("hosts", hints)


class CredentialHints(unittest.TestCase):
    def test_credential_value_never_recorded(self):
        body = json.dumps({
            "aws_access_key_id": ACCESS_KEY,
            "aws_secret_access_key": SECRET,
            "password": SECRET,
            "db_host": "10.4.2.9"}).encode()
        hints = capture_hints.extract(body, "application/json")
        self.assertEqual(sorted(hints["cred_keys"]),
                         ["aws_access_key_id", "aws_secret_access_key",
                          "password"])
        blob = json.dumps(hints)
        self.assertNotIn(SECRET, blob)
        self.assertNotIn(ACCESS_KEY, blob)
        self.assertNotIn("AKIA", blob)

    def test_empty_credential_is_not_a_disclosure(self):
        body = json.dumps({"password": "", "token": None}).encode()
        hints = capture_hints.extract(body, "application/json")
        self.assertNotIn("cred_keys", hints)


class FileHints(unittest.TestCase):
    def test_traceback_file_paths(self):
        body = (b"Traceback (most recent call last):\n"
                b'  File "/srv/app/orders/views.py", line 42, in get\n'
                b'  File "/srv/app/config/settings.py", line 7\n'
                b"ValueError: bad id\n")
        hints = capture_hints.extract(body, "text/html")
        self.assertEqual(hints["files"],
                         ["/srv/app/orders/views.py",
                          "/srv/app/config/settings.py"])

    def test_relative_and_url_paths_are_not_files(self):
        body = b"see /api/v1/orders and https://example.com/srv/app/x.py"
        self.assertEqual(capture_hints.extract(body, "text/plain"), {})


class Caps(unittest.TestCase):
    def test_host_cap(self):
        body = json.dumps({"hosts": [f"10.0.0.{i}" for i in range(1, 30)]}
                          ).encode()
        hints = capture_hints.extract(body, "application/json")
        self.assertLessEqual(len(hints["hosts"]), capture_hints.MAX_HOSTS)

    def test_disable_switch(self):
        with patch.dict(os.environ, {"UDYAT_CAPTURE_HINTS": "0"}):
            self.assertEqual(capture_hints.extract(
                json.dumps({"db_host": "10.4.2.9"}).encode(),
                "application/json"), {})

    def test_malformed_body_is_empty(self):
        self.assertEqual(capture_hints.extract(b"{not json", "application/json"), {})


class EnvFile(unittest.TestCase):
    def test_dotenv_discloses_hosts_and_key_names(self):
        body = (b"APP_ENV=production\n"
                b"DATABASE_URL=postgres://app:" + SECRET.encode() +
                b"@127.0.0.2:5432/orders\n"
                b"S3_ENDPOINT=http://127.0.0.2:9000\n"
                b"SMTP_HOST=127.0.0.4\n"
                b"AWS_SECRET_ACCESS_KEY=" + ACCESS_KEY.encode() + b"\n")
        hints = capture_hints.extract(body, "text/plain")
        pairs = {(h["host"], h["port"]) for h in hints["hosts"]}
        self.assertIn(("127.0.0.2", 5432), pairs)
        self.assertIn(("127.0.0.2", 9000), pairs)
        self.assertIn(("127.0.0.4", None), pairs)
        self.assertIn("aws_secret_access_key", hints["cred_keys"])
        blob = json.dumps(hints)
        self.assertNotIn(SECRET, blob)
        self.assertNotIn(ACCESS_KEY, blob)

    def test_single_assignment_is_not_an_env_file(self):
        self.assertEqual(capture_hints.extract(b"FOO=127.0.0.4\n", "text/plain"), {})


class OpenApiPaths(unittest.TestCase):
    def test_path_keys_are_disclosures(self):
        body = json.dumps({
            "openapi": "3.0.1",
            "servers": [{"url": "http://127.0.0.3:8080"}],
            "paths": {"/internal/admin/export": {"get": {}},
                      "/orders/{id}": {"get": {}}},
        }).encode()
        hints = capture_hints.extract(body, "application/json")
        self.assertIn("/internal/admin/export", hints["paths"])
        self.assertEqual(hints["hosts"][0]["host"], "127.0.0.3")


if __name__ == "__main__":
    unittest.main()
