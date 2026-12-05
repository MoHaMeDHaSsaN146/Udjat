"""Transports behind the last capability gaps: TRACE, SSE and a browser probe.

Each case is a unit of the gate that makes the card honest: TRACE is treated
as read-only, an SSE card samples a stream instead of reading a body, and a
browser probe only runs where a real page and a browser transport exist.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from app.differential import Response
from app.technique_runner import ControlSpec, TargetContext, TechniqueRunner
from app.techniques import parse_pack


def _now() -> datetime:
    return datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


class TransportTests(unittest.TestCase):

    def _pack(self, **overrides):
        data = {
            "id": "technique-transport-test",
            "title": "Technique transport test",
            "category": "AUTHZ",
            "severity": "medium",
            "safety_class": "read_only",
            "preconditions": ["endpoint_reachable"],
            "endpoint_archetype": "object_read",
            "probe": {"type": "http", "method": "GET", "mutate": {}},
            "oracle": {
                "type": "status_delta",
                "expect": "200",
                "control": "401",
            },
            "controls": ["a plain request returns the page"],
            "references": ["https://owasp.org/"],
            "lab_fixture": None,
            "tier": "draft",
        }
        data.update(overrides)
        return parse_pack(data)

    def _context(self, pack, **overrides):
        values = {
            "target": "omni",
            "endpoint": "/api/me",
            "facts": {name: True for name in pack.preconditions},
            "controls": (ControlSpec("default", "default", "allow"),),
            "owner_identity": "default",
            "lab": True,
            "run_id": "test-transport",
            "now": _now,
        }
        values.update(overrides)
        return TargetContext(**values)

    def test_trace_runs_as_a_read_only_method(self):
        pack = self._pack(
            probe={"type": "http", "method": "TRACE",
                   "mutate": {"header.X-Canary": "{marker}"}},
            oracle={"type": "reflection",
                    "expect": "the body echoes the canary",
                    "control": "no echo"})
        calls: list = []

        def fetch(request):
            calls.append(request)
            # A real TRACE echo includes the request line and Host, so the
            # control's body is never empty.
            body = (f"TRACE {request.endpoint} HTTP/1.1\r\n"
                    + "\r\n".join(f"{k}: {v}"
                                   for k, v in request.headers.items()))
            return Response(200, body=body, url="http://omni.lab" + request.endpoint)

        result = TechniqueRunner(pack, self._context(pack), fetch).run()

        self.assertEqual(result.verdict, "candidate")
        probe = next(call for call in calls if call.phase == "probe")
        self.assertEqual(probe.method, "TRACE")

    def test_sse_candidate_reads_a_data_event(self):
        pack = self._pack(
            oracle={"type": "sse",
                    "expect": "an anonymous request receives an event",
                    "control": "no event without a session"})
        calls: list = []

        def fetch(request):
            calls.append(request)
            return Response(200, body='id: 1\ndata: {"user": "lab"}\n\n',
                            url="http://omni.lab" + request.endpoint)

        result = TechniqueRunner(pack, self._context(pack), fetch).run()

        self.assertEqual(result.verdict, "candidate")
        probe = next(call for call in calls if call.phase == "probe")
        self.assertTrue(probe.stream)

    def test_sse_without_a_data_line_is_negative(self):
        pack = self._pack(
            oracle={"type": "sse",
                    "expect": "an anonymous request receives an event",
                    "control": "no event without a session"})

        result = TechniqueRunner(
            pack, self._context(pack),
            lambda request: Response(200, body="plain text",
                                     url="http://omni.lab" + request.endpoint)
        ).run()

        self.assertEqual(result.verdict, "negative")

    def test_browser_probe_is_skipped_outside_the_lab(self):
        pack = self._pack(
            probe={"type": "browser", "script": "() => ({})"},
            oracle={"type": "content_match", "expect": "marker",
                    "control": "no marker", "json_path": "polluted",
                    "json_contains": ["yes"]})

        result = TechniqueRunner(pack, self._context(pack, lab=False),
                                 lambda request: None,
                                 browser=lambda request: None).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("lab", result.reason)

    def test_browser_probe_needs_a_transport(self):
        pack = self._pack(
            probe={"type": "browser", "script": "() => ({})"},
            oracle={"type": "content_match", "expect": "marker",
                    "control": "no marker", "json_path": "polluted",
                    "json_contains": ["yes"]})

        result = TechniqueRunner(pack, self._context(pack),
                                 lambda request: None).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("browser transport", result.reason)

    def test_browser_probe_reads_the_script_result(self):
        pack = self._pack(
            probe={"type": "browser", "script": "() => ({})"},
            oracle={"type": "content_match", "expect": "marker",
                    "control": "no marker", "json_path": "polluted",
                    "json_contains": ["yes"]})

        def browser(request):
            self.assertTrue(request.script)
            return Response(200, body='{"polluted": ["yes"]}',
                            url=request.endpoint)

        result = TechniqueRunner(pack, self._context(pack),
                                 lambda request: None, browser=browser).run()

        self.assertEqual(result.verdict, "candidate")


if __name__ == "__main__":
    unittest.main()
