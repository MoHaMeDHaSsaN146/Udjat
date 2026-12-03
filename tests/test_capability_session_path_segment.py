"""Session tokens in the path: unbound, enforced, public, and the /bin dossier."""
from __future__ import annotations

import unittest
import urllib.parse

from app.capabilities import session_path_segment_probe
from app.capabilities.base import Context

from capability_support import Response

PAGE = {"page": "dashboard", "user": "alice"}
DENIED = {"error": "session required"}
ASP = "/(S(abc123))/dashboard"


class SegmentTransport:
    """Transport that answers by shape, not by exact path."""

    def __init__(self, mode: str):
        self.mode = mode
        self.calls: list[str] = []

    def __call__(self, req, timeout=10):
        path = urllib.parse.urlsplit(req.full_url).path
        self.calls.append(path)
        if ";jsessionid=" in path:
            token = path.split(";jsessionid=", 1)[1]
            if token == "ABC123":
                return Response(200, PAGE)
            return Response(200, PAGE) if self.mode == "jvm" else Response(403, DENIED)
        if "(S(" in path:
            token = path.split("(S(", 1)[1].split(")", 1)[0]
            if token == "abc123":
                return Response(200, PAGE)
            return Response(200, PAGE) if self.mode == "unbound" else Response(403, DENIED)
        if path == "/dashboard":
            return Response(200, PAGE) if self.mode == "public" else Response(403, DENIED)
        return Response(404, {"error": "not found"})


def _context(mode: str, route: str = ASP):
    return Context("http://app.test", profile={"routes": {"dashboard": route}},
                   routes=[], opener=SegmentTransport(mode), headers={},
                   max_requests=20)


class SessionPathSegmentTests(unittest.TestCase):
    def test_a_random_token_served_the_same_page_is_a_candidate(self):
        results = session_path_segment_probe.run(_context("unbound"))
        candidate = next(item for item in results
                         if item.verdict == "candidate")
        self.assertIn("not validated", candidate.title)
        self.assertEqual(candidate.raw["shape"], "aspnet")

    def test_a_validated_token_is_negative(self):
        results = session_path_segment_probe.run(_context("enforced"))
        session_result = next(item for item in results
                              if item.category == "SESS")
        self.assertEqual(session_result.verdict, "negative")
        self.assertIn("enforced", session_result.title)

    def test_a_public_route_is_negative_with_the_reason(self):
        results = session_path_segment_probe.run(_context("public"))
        session_result = next(item for item in results
                              if item.category == "SESS")
        self.assertEqual(session_result.verdict, "negative")
        self.assertIn("does not require", session_result.title)

    def test_an_aspnet_route_also_yields_the_bin_dossier(self):
        results = session_path_segment_probe.run(_context("enforced"))
        dossiers = [item for item in results if item.verdict == "dossier"]
        self.assertEqual(len(dossiers), 1)
        rendered = dossiers[0].raw["dossier"]
        self.assertTrue(rendered.startswith(
            "MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN"))
        self.assertIn("/b/(S(abc123))in/", dossiers[0].raw["requests"][0])
        self.assertIn("decompile", rendered.lower())

    def test_the_shape_table_covers_jsessionid(self):
        results = session_path_segment_probe.run(
            _context("jvm", route="/app/dashboard;jsessionid=ABC123"))
        candidate = next(item for item in results
                         if item.verdict == "candidate")
        self.assertEqual(candidate.raw["shape"], "jvm")

    def test_no_session_bearing_route_is_blocked_not_silent(self):
        context = Context("http://app.test", routes=[], profile={}, headers={})
        results = session_path_segment_probe.run(context)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("session token", results[0].title.lower())


if __name__ == "__main__":
    unittest.main()
