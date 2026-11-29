"""One parametrized test over every article fixture.

Each fixture records what the article shows — the request and the response the
server gave — and the verdict the technique implies.  The stub replays that
response, the detector runs against it, and the verdict is compared.  The
fixture is never adjusted to match the detector: a mismatch is a detector gap,
reported as a failure here and fixed by a general improvement.
"""
from __future__ import annotations

import http.server
import json
import pathlib
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities.base import Context

FIXTURES = pathlib.Path("tests/fixtures/articles")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep the 3xx: a redirect's whole evidence is the Location header."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def _load() -> list[dict]:
    if not FIXTURES.is_dir():
        return []
    items = []
    for path in sorted(FIXTURES.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        data["_file"] = path.name
        items.append(data)
    return items


def _handler(fixture: dict):
    default = fixture.get("response") or {}
    routes = {str(k): v for k, v in (fixture.get("routes") or {}).items()}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _serve(self):
            split = urllib.parse.urlsplit(self.path)
            path = split.path
            spec = routes.get(path) or routes.get("*") or default
            behaviour = str(spec.get("behaviour") or "static")
            if behaviour == "echo_query_location":
                # The article's server sends the caller's value back as the
                # redirect target; the stub reproduces that one behaviour.
                param = str(spec.get("param") or "url")
                value = urllib.parse.parse_qs(split.query).get(param, [""])[0]
                self.send_response(302)
                self.send_header("Location", value or "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if behaviour == "echo_origin":
                origin = self.headers.get("Origin") or ""
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
                return
            body = str(spec.get("body") or "").encode()
            self.send_response(int(spec.get("status") or 200))
            for key, value in (spec.get("headers") or {}).items():
                self.send_header(str(key), str(value))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _serve
        do_POST = _serve
        do_HEAD = _serve

    return Handler


class ArticleCorpusTests(unittest.TestCase):
    fixtures = _load()

    def test_every_fixture_is_well_formed(self):
        for fixture in self.fixtures:
            with self.subTest(fixture=fixture["_file"]):
                for key in ("id", "source", "url", "technique", "detector", "expected"):
                    self.assertIn(key, fixture, fixture["_file"])
                self.assertIn(fixture["expected"],
                              ("confirmed", "candidate", "negative", "inconclusive", "blocked"))

    def test_every_fixture_reaches_its_verdict(self):
        import importlib

        for fixture in self.fixtures:
            with self.subTest(fixture=fixture["_file"]):
                module = importlib.import_module(f"app.capabilities.{fixture['detector']}")
                server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(fixture))
                threading.Thread(target=server.serve_forever, daemon=True).start()
                try:
                    base = f"http://127.0.0.1:{server.server_port}"
                    profile = fixture.get("profile") or {}
                    context = Context(base, profile=profile, opener=OPENER.open)
                    results = module.run(context)
                    verdicts = {str(r.verdict) for r in results}
                    self.assertIn(fixture["expected"], verdicts,
                                  f"{fixture['id']}: got {sorted(verdicts)} — "
                                  f"{[r.evidence for r in results][:2]}")
                finally:
                    server.shutdown()
                    server.server_close()


if __name__ == "__main__":
    unittest.main()
