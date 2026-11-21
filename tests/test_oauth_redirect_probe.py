"""OAuth redirect_uri: an external Location, a hardened endpoint, a missing client."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import oauth_redirect_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OAuthRedirectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/oauth/authorize", client_id="client-1"):
        fields = {"oauth_client_id": client_id} if client_id else {}
        profile = {"routes": {"oauth_authorize": path}, "fields": fields}
        opener = urllib.request.build_opener(_NoRedirect()).open
        return Context(self.base, profile=profile, opener=opener)

    def test_an_external_redirect_is_a_candidate(self):
        results = module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn(".invalid", results[0].raw["canary_host"])
        self.assertFalse(results[0].raw["login_attempted"])
        self.assertFalse(results[0].raw["followed_redirect"])

    def test_a_hardened_endpoint_is_negative(self):
        results = module.run(self.context("/oauth/hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_missing_client_id_is_blocked(self):
        results = module.run(self.context(client_id=""))
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("oauth_client_id", results[0].evidence)

    def test_no_endpoint_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.build_opener(
            _NoRedirect()).open)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("oauth_authorize", results[0].evidence)

    def test_an_unreachable_endpoint_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"oauth_authorize": "/x"},
                               "fields": {"oauth_client_id": "c"}},
                      opener=urllib.request.urlopen, timeout=1)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
