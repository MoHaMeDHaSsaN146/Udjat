"""Client-side path traversal: source + sink + prefix, and the guards that stop it."""
from __future__ import annotations

import unittest

from app.capabilities import client_side_path_traversal_probe as module
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"
HTML = "text/html; charset=utf-8"
JS = "application/javascript; charset=utf-8"


def _context(fixture, route="/"):
    return Context(BASE, profile={"routes": {"cspt": route}}, routes=[],
                   opener=fixture, max_requests=12)


def _page(script: str) -> bytes:
    return f"<html><body><script src=\"{script}\"></script></body></html>".encode()


def _run(script_body: str, *, page="/", script="/static/app.js", inline=False):
    body = (f"<html><body><script>{script_body}</script></body></html>".encode()
            if inline else _page(script))
    fixture = Fixture({
        ("GET", page): Response(200, body=body, ctype=HTML),
        ("GET", script): Response(200, body=script_body.encode(), ctype=JS),
    })
    return module.run(_context(fixture, page)), fixture


class ClientSidePathTraversalTests(unittest.TestCase):
    def test_exact_hash_to_fetch_is_a_candidate(self):
        results, fixture = _run(
            "const noteId = location.hash.slice(1);\n"
            "fetch('/api/notes/' + noteId).then(r => r.json());")
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertEqual(results[0].raw["sink"], "fetch")
        self.assertEqual(results[0].raw["source"], "hash")
        self.assertEqual(results[0].raw["prefix"], "/api/notes/")
        self.assertIn("app.js", results[0].raw["script"])
        self.assertTrue(fixture.calls)
        self.assertEqual(set(fixture.methods()), {"GET"})

    def test_renamed_helper_to_axios_is_a_candidate(self):
        results, _ = _run(
            "function refFromQuery() {\n"
            "  return new URLSearchParams(location.search).get('ref');\n"
            "}\n"
            "const item = refFromQuery();\n"
            "axios.get('/api/items/' + item);")
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertEqual(results[0].raw["sink"], "axios.get")
        self.assertEqual(results[0].raw["variable"], "item")

    def test_structural_template_then_fetch_is_a_candidate(self):
        results, _ = _run(
            "const endpoint = `/api/notes/${window.location.pathname."
            "split('/').pop()}`;\n"
            "fetch(endpoint).then(r => r.json());")
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertEqual(results[0].raw["sink"], "fetch")
        self.assertEqual(results[0].raw["source"], "pathname")

    def test_inline_script_is_scanned(self):
        results, _ = _run(
            "const id = location.hash.slice(1); fetch('/api/notes/' + id);",
            inline=True)
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertTrue(results[0].raw["script"].startswith("inline"))

    def test_numeric_guard_is_not_a_candidate(self):
        results, _ = _run(
            "const noteId = location.hash.slice(1);\n"
            "if (!/^\\d+$/.test(noteId)) { throw new Error('bad'); }\n"
            "fetch('/api/notes/' + noteId);")
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_encoding_guard_is_not_a_candidate(self):
        results, _ = _run(
            "const noteId = encodeURIComponent(location.hash.slice(1));\n"
            "fetch('/api/notes/' + noteId);")
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_constant_path_has_no_source(self):
        results, _ = _run("fetch('/api/notes/42');")
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_window_open_is_not_a_network_sink(self):
        results, _ = _run(
            "window.open('/docs/' + location.hash.slice(1));")
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_xhr_open_with_a_method_is_a_candidate(self):
        results, _ = _run(
            "const xhr = new XMLHttpRequest();\n"
            "xhr.open('GET', '/api/notes/' + location.hash.slice(1));\n"
            "xhr.send();")
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertEqual(results[0].raw["sink"], "XMLHttpRequest.open")

    def test_page_without_scripts_is_negative(self):
        fixture = Fixture({("GET", "/"): Response(200, body=b"<html></html>",
                                                  ctype=HTML)})
        results = module.run(_context(fixture))
        self.assertEqual([r.verdict for r in results], ["negative"])
        self.assertIn("scripts=0", results[0].evidence)

    def test_missing_page_is_blocked(self):
        fixture = Fixture({})
        results = module.run(_context(fixture))
        self.assertEqual([r.verdict for r in results], ["blocked"])

    def test_request_budget_is_bounded(self):
        fixture = Fixture({
            ("GET", "/"): Response(200, body=_page("/0.js"), ctype=HTML),
        })
        for index in range(10):
            fixture.routes[("GET", f"/{index}.js")] = Response(
                200, body=b"const i = location.hash; fetch('/api/' + i);",
                ctype=JS)
        results = module.run(_context(fixture))
        self.assertLessEqual(len(fixture.calls), 7)
        self.assertEqual([r.verdict for r in results], ["candidate"])


if __name__ == "__main__":
    unittest.main()
