"""Token randomness: a counter, a repeated value, and random samples."""
from __future__ import annotations

import hashlib
import http.server
import threading
import unittest
import urllib.request

from app.capabilities import token_randomness_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class _PostTokenHandler(http.server.BaseHTTPRequestHandler):
    counter = 0

    def log_message(self, *args):
        pass

    def do_POST(self):  # noqa: N802 - http.server contract
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        type(self).counter += 1
        body = b"ok"
        self.send_response(200)
        self.send_header("Set-Cookie", f"PracticeASession={type(self).counter}; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _DerivedTokenHandler(http.server.BaseHTTPRequestHandler):
    counter = 0

    def log_message(self, *args):
        pass

    def do_POST(self):  # noqa: N802 - http.server contract
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        type(self).counter += 1
        value = hashlib.md5(str(type(self).counter).encode()).hexdigest()
        body = b"ok"
        self.send_response(200)
        self.send_header("Set-Cookie", f"PracticeASession={value}; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _DriftTokenHandler(http.server.BaseHTTPRequestHandler):
    """Consecutive for the first six samples, then jumps: prediction misses."""
    counter = 0

    def log_message(self, *args):
        pass

    def do_POST(self):  # noqa: N802 - http.server contract
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        type(self).counter += 1
        value = (type(self).counter if type(self).counter <= 6
                 else type(self).counter + 5)
        body = b"ok"
        self.send_response(200)
        self.send_header("Set-Cookie", f"PracticeASession={value}; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TokenRandomnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/token/weak"):
        return Context(self.base, profile={"routes": {"token": path}},
                       opener=urllib.request.urlopen)

    def test_a_counter_is_predicted_and_confirmed(self):
        result = module.run(self.context())[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("predicted", result.title.lower())
        self.assertTrue(result.raw.get("predicted"))

    def test_a_repeated_value_is_predicted_and_confirmed(self):
        result = module.run(self.context("/token/repeat"))[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("predicted", result.title.lower())

    def test_random_samples_are_negative(self):
        result = module.run(self.context("/token/strong"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_short_cookie_value_is_still_a_sample(self):
        match = module._COOKIE_VALUE.search("PracticeASession=1; path=/")
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), "1")

    def test_a_run_of_unix_timestamps_is_predictable(self):
        import time
        now = int(time.time())
        values = [str(now - offset) for offset in (5, 4, 3, 2, 1, 0)]
        self.assertTrue(module._time_based(values))
        self.assertFalse(module._time_based(["1", "2", "3", "4"]))

    def test_a_button_issued_short_cookie_is_a_counter(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                 _PostTokenHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            ctx = Context(base, opener=urllib.request.urlopen,
                          profile={"routes": {"token": "/weak"},
                                   "settings": {"token_method": "POST",
                                                "token_extra": {"Generate": "Generate"}}})
            result = module.run(ctx)[0]
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("predicted", result.title.lower())

    def test_a_hashed_counter_is_predicted_and_confirmed(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                 _DerivedTokenHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            ctx = Context(base, opener=urllib.request.urlopen,
                          profile={"routes": {"token": "/hashed"},
                                   "settings": {"token_method": "POST"}})
            result = module.run(ctx)[0]
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.raw.get("shape"), "derived-counter")
        self.assertEqual(result.raw.get("algorithm"), "md5")
        self.assertTrue(result.raw.get("predicted"))

    def test_a_counter_whose_next_value_drifts_stays_a_candidate(self):
        _DriftTokenHandler.counter = 0
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                 _DriftTokenHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            ctx = Context(base, opener=urllib.request.urlopen,
                          profile={"routes": {"token": "/drift"},
                                   "settings": {"token_method": "POST"}})
            result = module.run(ctx)[0]
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIs(result.raw.get("predicted"), False)
        self.assertIn("did not match", result.evidence)

    def test_no_declared_route_is_blocked(self):
        result = module.run(Context(self.base,
                                    opener=urllib.request.urlopen))[0]
        self.assertEqual(result.verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
