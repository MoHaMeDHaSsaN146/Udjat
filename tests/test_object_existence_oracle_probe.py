"""Existence oracle: the same route must answer a known and an unknown id alike."""
from __future__ import annotations

import http.server
import threading
import unittest
import unittest.mock
import urllib.request

from app.capabilities import object_existence_oracle_probe as module
from app.capabilities.base import Context

KNOWN = "42"


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "auth"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        tail = path.rsplit("/", 1)[-1]
        status = 404
        if Handler.mode == "same":
            status = 404
        elif tail == KNOWN:
            status = 403 if Handler.mode == "auth" else 200
        elif Handler.mode == "unstable" and tail.startswith("222"):
            status = 500
        raw = b"{}"
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class ExistenceOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self, mode, path="/api/items/{id}", object_id=KNOWN):
        Handler.mode = mode
        profile = {"routes": {"object": path},
                   "objects": {"object": object_id} if object_id else {}}
        return Context(self.base, profile=profile,
                       routes=[{"method": "GET", "path": path}],
                       opener=urllib.request.urlopen)

    def test_a_403_for_known_and_404_for_unknown_is_a_candidate(self):
        result = module.run(self._ctx("auth"))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("authorisation", result.title.lower())
        self.assertEqual(result.raw["known_status"], 403)

    def test_a_200_for_known_and_404_for_unknown_is_a_candidate(self):
        result = module.run(self._ctx("public"))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertNotIn("authorisation", result.title.lower())

    def test_the_same_answer_for_both_is_negative(self):
        result = module.run(self._ctx("same"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_two_random_ids_that_disagree_are_inconclusive(self):
        with unittest.mock.patch.object(module.random, "randint",
                                        side_effect=[111111111, 222222222]):
            result = module.run(self._ctx("unstable"))[0]
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_object_id_is_blocked(self):
        result = module.run(self._ctx("auth", object_id=""))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("object id", result.title)

    def test_no_object_route_is_blocked(self):
        ctx = Context(self.base, profile={"routes": {}}, routes=[],
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("object-shaped", result.title)

    def test_budget_is_three_requests(self):
        calls = []
        original = module.Context.get

        def counting(self, url, **kw):
            calls.append(url)
            return original(self, url, **kw)

        with unittest.mock.patch.object(module.Context, "get", counting):
            module.run(self._ctx("auth"))
        self.assertEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main()
