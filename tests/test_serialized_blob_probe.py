"""Serialized blobs: a Java cookie, a ViewState form, a plain twin, a gate."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import serialized_blob_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class SerializedBlobTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/deser/java-cookie"):
        profile = {"routes": {"deser": path}}
        return Context(self.base, profile=profile, opener=urllib.request.urlopen)

    def test_a_java_cookie_is_a_candidate(self):
        results = module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertEqual(results[0].raw["surface"], "cookie")
        self.assertEqual(results[0].raw["format"], "java")
        self.assertFalse(results[0].raw["deserialization_attempted"])

    def test_a_viewstate_field_is_a_candidate(self):
        results = module.run(self.context("/deser/viewstate"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertEqual(results[0].raw["format"], "dotnet")
        self.assertEqual(results[0].raw["surface"], "body")

    def test_a_php_object_in_the_body_is_a_candidate(self):
        results = module.run(self.context("/deser/php"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertEqual(results[0].raw["format"], "php")
        self.assertEqual(results[0].raw["surface"], "body")

    def test_a_plain_session_is_negative(self):
        results = module.run(self.context("/deser/plain"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_gate_is_blocked(self):
        results = module.run(self.context("/deser/gate"))
        self.assertEqual(results[0].verdict, "blocked", results[0].evidence)

    def test_a_missing_route_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("profile.routes.deser", results[0].evidence)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"deser": "/x"}},
                      opener=urllib.request.urlopen, timeout=1)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
