"""Rounding: truncating, rounding-up and integer-only quote endpoints."""
from __future__ import annotations

import json
import math
import threading
import unittest
import urllib.request
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import rounding_probe as module
from app.capabilities.base import Context

PRICE = Decimal("0.99")


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 - http.server contract
        size = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            body = {}
        try:
            quantity = Decimal(str(body.get("quantity")))
        except Exception:
            quantity = Decimal("0")

        if self.path == "/quote-int" and quantity != quantity.to_integral_value():
            payload, code = {"error": "integer quantity only"}, 400
        elif self.path == "/quote-missing":
            payload, code = {"currency": "USD"}, 200
        else:
            exact = PRICE * quantity
            cents = exact * 100
            if self.path == "/quote-up":
                total = Decimal(math.ceil(cents)) / 100
            else:
                total = Decimal(math.floor(cents)) / 100
            payload, code = {"total": float(total)}, 200

        raw = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


class RoundingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self, path):
        return Context(self.base, profile={"settings": {"rounding": {
            "path": path, "quantity_field": "quantity",
            "total_field": "total"}}},
            opener=urllib.request.urlopen)

    def test_opt_in_is_required(self):
        self.assertEqual(module.run(Context(self.base)), [])

    def test_truncation_is_a_candidate(self):
        result = module.run(self._ctx("/quote"))[0]
        self.assertEqual(result.verdict, "candidate", result.as_dict())
        self.assertIn("below the linear price", result.title)

    def test_rounding_up_is_a_negative(self):
        result = module.run(self._ctx("/quote-up"))[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())
        self.assertIn("seller's favour", result.evidence)

    def test_integer_only_endpoint_is_a_negative(self):
        result = module.run(self._ctx("/quote-int"))[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())
        self.assertIn("rejected", result.title)

    def test_missing_total_is_inconclusive(self):
        result = module.run(self._ctx("/quote-missing"))[0]
        self.assertEqual(result.verdict, "inconclusive", result.as_dict())
        self.assertIn("no numeric", result.title)


if __name__ == "__main__":
    unittest.main()
