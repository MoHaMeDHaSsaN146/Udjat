"""Four policy surfaces: wildcard, named origins, absent, and unparsable.

The wildcard is the only candidate.  A policy that names its origins is
negative, and a missing file is negative too — a 404 is not a finding.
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
        body = {"wildcard": WILDCARD, "named": NAMED,
                "junk": "this is not a policy"}.get(Handler.mode, "")
        raw = body.encode("utf-8")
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

    def verdict(self, mode):
        Handler.mode = mode
        ctx = Context(self.base, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_wildcard_policy_is_a_candidate(self):
        result = self.verdict("wildcard")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("wildcard=True", result.evidence)

    def test_named_origins_are_negative(self):
        result = self.verdict("named")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_missing_file_is_negative(self):
        result = self.verdict("absent")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("No cross-domain policy", result.title)

    def test_an_unparsable_file_is_inconclusive(self):
        result = self.verdict("junk")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1", opener=urllib.request.urlopen,
                      timeout=1)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
