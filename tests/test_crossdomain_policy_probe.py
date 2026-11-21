"""Policy surfaces: wildcard, named origins, absent, empty, unparsable, fallback.

The wildcard is the only candidate. A policy that names its origins is
negative, and so is a missing or empty file — a 404 is not a finding. The
Silverlight file is the fallback only when the Flash file is absent, and a
wildcard answer costs one request.
"""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import crossdomain_policy_probe as module
from app.capabilities.base import Context

WILDCARD = ('<?xml version="1.0"?><cross-domain-policy>'
            '<allow-access-from domain="*" to-ports="*"/></cross-domain-policy>')
NAMED = ('<?xml version="1.0"?><cross-domain-policy>'
         '<allow-access-from domain="trusted.example"/></cross-domain-policy>')
SILVERLIGHT = ('<access-policy><cross-domain-access><policy><allow-from>'
               '<domain uri="*"/></allow-from></policy>'
               '</cross-domain-access></access-policy>')
SILVERLIGHT_NAMED = ('<access-policy><cross-domain-access><policy><allow-from>'
                     '<domain uri="trusted.example"/></allow-from></policy>'
                     '</cross-domain-access></access-policy>')

BODIES = {"wildcard": WILDCARD, "named": NAMED, "empty": "",
          "junk": "this is not a policy", "silverlight": SILVERLIGHT,
          "silverlight_named": SILVERLIGHT_NAMED}


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "wildcard"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        if path not in ("/crossdomain.xml", "/clientaccesspolicy.xml"):
            self.send_error(404)
            return
        if Handler.mode == "absent":
            self.send_error(404)
            return
        if Handler.mode.startswith("silverlight") and path == "/crossdomain.xml":
            self.send_error(404)
            return
        raw = BODIES.get(Handler.mode, "").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class CrossdomainPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self):
        return Context(self.base, opener=urllib.request.urlopen)

    def verdict(self, mode):
        Handler.mode = mode
        ctx = self.context()
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_wildcard_policy_is_a_candidate(self):
        result = self.verdict("wildcard")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("wildcard=True", result.evidence)
        self.assertIn("allow_rules=1", result.evidence)

    def test_named_origins_are_negative(self):
        result = self.verdict("named")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("names its allowed origins", result.title)

    def test_a_missing_file_is_negative(self):
        result = self.verdict("absent")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("No cross-domain policy", result.title)
        self.assertIn("clientaccesspolicy.xml=404", result.evidence)

    def test_an_empty_file_is_negative(self):
        result = self.verdict("empty")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("empty", result.title)

    def test_an_unparsable_file_is_inconclusive(self):
        result = self.verdict("junk")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_the_silverlight_file_is_the_fallback(self):
        result = self.verdict("silverlight")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("access-policy", result.evidence)
        self.assertIn("clientaccesspolicy.xml", result.evidence)

    def test_a_named_silverlight_domain_is_negative(self):
        result = self.verdict("silverlight_named")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_wildcard_answer_costs_one_request(self):
        Handler.mode = "wildcard"
        ctx = self.context()
        module.run(ctx)
        self.assertEqual(ctx.requests, 1)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1", opener=urllib.request.urlopen,
                      timeout=1)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
