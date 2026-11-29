"""One parametrized test over every article fixture.

Each fixture records what the article shows — the request the technique sends
and the response the server gave — and the verdict that technique implies.  The
stub replays that response, the detector runs against it, and the verdict is
compared.  The fixture is never adjusted to match the detector: a mismatch is a
detector gap, reported as a failure here and fixed by a general improvement.

A response spec may be static (``status``/``headers``/``body``) or reactive:

* ``echo_headers``: response header -> request header whose value is copied, so
  a technique that reflects the caller's ``Origin`` or ``Host`` is modelled
  faithfully instead of being frozen at one value;
* ``behaviour: echo_origin``: the CORS shape — echo ``Origin`` into
  ``Access-Control-Allow-Origin``, and add ``Access-Control-Allow-Credentials``
  when the spec sets ``allow_credentials``;
* ``body_json``: a JSON body, serialised with the matching content type.

``routes`` maps a path to its own spec; ``*`` is the fallback, and
``fixture["response"]`` is the default when neither matches.
"""
from __future__ import annotations

import http.server
import importlib
import json
import pathlib
import re
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities.base import Context

FIXTURES = pathlib.Path("tests/fixtures/articles")
VERDICTS = ("confirmed", "candidate", "negative", "inconclusive", "blocked")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The production transport reads the first hop instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect).open


def _load() -> list[dict]:
    if not FIXTURES.is_dir():
        return []
    items = []
    for path in sorted(FIXTURES.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        data["_file"] = path.name
        items.append(data)
    return items


def _spec_for(fixture: dict, path: str) -> dict:
    routes = {str(k): v for k, v in (fixture.get("routes") or {}).items()}
    spec = routes.get(path) or routes.get("*") or fixture.get("response") or {}
    return spec if isinstance(spec, dict) else {}


def _handler(fixture: dict):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _serve(self):
            split = urllib.parse.urlsplit(self.path)
            path = split.path
            spec = _spec_for(fixture, path)
            headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
            behaviour = str(spec.get("behaviour") or "")
            if behaviour == "error_on_quote":
                # A parser that receives an unbalanced quote answers with its
                # own error text; the same request without it stays 200.
                value = urllib.parse.unquote(split.query)
                if "'" in value or "%27" in split.query:
                    body = b"XPathException: invalid expression near '"
                    self.send_response(500)
                else:
                    body = b"<html>ok</html>"
                    self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "session_gate":
                # A page that answers only to a session: 200 with the cookie,
                # 302 to the login form without it.
                if not self.headers.get("Cookie"):
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"<html>welcome</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "dangling_reflect":
                # The page reflects the parameter inside an unclosed attribute,
                # exactly the shape the article describes.  The whole query is
                # echoed so whichever parameter the caller used is reflected.
                body = (f"<html><img src='https://victim.example/track?"
                        f"{urllib.parse.unquote(split.query)}"
                        f"<img src=https://victim.example/collect>"
                        f"</html>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "echo_filename":
                # The article's download route names the file after the
                # caller's parameter; the stub echoes it the same way.
                value = urllib.parse.parse_qs(split.query).get(
                    str(spec.get("param") or "file"), [""])[0]
                body = b"@echo off"
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition",
                                 f'attachment; filename="{value}"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "traversal_read":
                # The article's download route joins the parameter to its
                # directory: a value with parent segments reaches the root file.
                value = urllib.parse.parse_qs(split.query).get("file", [""])[0]
                if ".." in value and value.endswith("robots.txt"):
                    body, status = b"User-agent: *\nDisallow: /admin\n", 200
                else:
                    body, status = b"not found", 404
                self.send_response(status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "echo_origin":
                origin = self.headers.get("Origin")
                if origin:
                    headers["Access-Control-Allow-Origin"] = origin
                    if spec.get("allow_credentials"):
                        headers["Access-Control-Allow-Credentials"] = "true"
            for name, source in (spec.get("echo_headers") or {}).items():
                value = self.headers.get(str(source))
                if value:
                    headers[str(name)] = value
            if behaviour == "crlf_header" and re.search(r"%0d%0a|%0D%0A", self.path):
                headers[str(spec.get("header") or "X-Udjat-Crlf")] = str(
                    spec.get("value") or "mark")
            if behaviour == "echo_query_location":
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                value = (query.get(str(spec.get("param") or "url")) or [""])[0]
                if value:
                    headers[str(spec.get("header") or "Location")] = value
            if spec.get("body_from_header"):
                body = str(self.headers.get(str(spec["body_from_header"]))
                           or spec.get("fallback_body") or "").encode()
                headers.setdefault("Content-Type", "text/html")
            elif "body_json" in spec:
                body = json.dumps(spec["body_json"]).encode()
                headers.setdefault("Content-Type", "application/json")
            else:
                body = str(spec.get("body") or "").encode()
            self.send_response(int(spec.get("status") or 200))
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _serve
        do_POST = _serve
        do_HEAD = _serve
        do_PUT = _serve

    return Handler


class ArticleCorpusTests(unittest.TestCase):
    fixtures = _load()

    def test_every_fixture_is_well_formed(self):
        for fixture in self.fixtures:
            with self.subTest(fixture=fixture["_file"]):
                for key in ("id", "source", "url", "technique", "detector", "expected"):
                    self.assertIn(key, fixture, fixture["_file"])
                self.assertIn(fixture["expected"], VERDICTS, fixture["_file"])
                self.assertTrue((FIXTURES.parent.parent.parent /
                                 "app" / "capabilities").is_dir())

    def test_every_fixture_reaches_its_verdict(self):
        for fixture in self.fixtures:
            with self.subTest(fixture=fixture["_file"]):
                module = importlib.import_module(
                    f"app.capabilities.{fixture['detector']}")
                server = http.server.ThreadingHTTPServer(
                    ("127.0.0.1", 0), _handler(fixture))
                threading.Thread(target=server.serve_forever, daemon=True).start()
                try:
                    base = f"http://127.0.0.1:{server.server_port}"
                    profile = json.loads(json.dumps(fixture.get("profile") or {})
                                         .replace("{base}", base))
                    context = Context(
                        base, profile=profile, opener=OPENER,
                        headers=dict(fixture.get("headers") or {}),
                        allow_state_change=bool(fixture.get("allow_state_change")),
                        allow_critical=bool(fixture.get("allow_critical")))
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
