"""The state, timing and OOB oracles in the runner.

``state_delta`` and ``time_delay`` are lab-only: a real target needs a
state-changing probe and a controlled timing baseline, both operator
decisions.  ``oob`` needs a listener URL and a callback counter supplied by
the caller; without them it is skipped, never guessed.
"""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.differential import Response
from app.technique_runner import ControlSpec, TargetContext, TechniqueRunner
from app.techniques import parse_pack


def _now() -> datetime:
    return datetime(2026, 12, 4, 20, 30, tzinfo=timezone.utc)


def _data(oracle: dict, *, mutate=None, **overrides):
    data = {
        "id": "state-timing-test",
        "title": "State and timing",
        "category": "CONFIG",
        "severity": "low",
        "safety_class": "read_only",
        "preconditions": ["http_target"],
        "endpoint_archetype": "html_document",
        "probe": {"type": "http", "method": "GET",
                  "mutate": mutate or {}},
        "oracle": oracle,
        "controls": ["a plain GET is the baseline"],
        "references": ["https://owasp.org/"],
        "tier": "draft",
    }
    data.update(overrides)
    return data


def _promoted(data: dict):
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "fixture.json").write_text("{}", encoding="utf-8")
        data = dict(data)
        data["tier"] = "tested"
        data["lab_fixture"] = "fixture.json"
        return parse_pack(data, root=tmp)


def _context(pack, **overrides) -> TargetContext:
    values = {
        "target": "state-lab",
        "endpoint": "http://lab.test/state",
        "facts": {name: True for name in pack.preconditions},
        "controls": (ControlSpec("default", "http://lab.test/state",
                                 "allow", "plain GET baseline"),),
        "lab": True,
        "run_id": "state-timing-test",
        "now": _now,
    }
    values.update(overrides)
    return TargetContext(**values)


class StateDeltaTests(unittest.TestCase):

    def _pack(self, *, token: str | None = r"state=(\d+)",
              change: str = "changed"):
        oracle = {"type": "state_delta",
                  "expect": "the state moved",
                  "control": "the state stayed"}
        if token is not None:
            oracle["token"] = token
            oracle["change"] = change
        return parse_pack(_data(oracle,
                                mutate={"query.change": "1"}))

    def test_a_changed_token_is_a_candidate(self):
        pack = self._pack()

        def fetch(request):
            state = "state=2" if "change=1" in request.endpoint else "state=1"
            return Response(200, body=state, url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "candidate")
        self.assertEqual(len(result.requests), 2)

    def test_an_unchanged_token_is_negative(self):
        pack = self._pack()

        def fetch(request):
            return Response(200, body="state=1", url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()
        self.assertEqual(result.verdict, "negative")

    def test_a_missing_token_is_inconclusive(self):
        pack = self._pack()

        def fetch(request):
            return Response(200, body="no state here", url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_card_without_a_token_is_skipped(self):
        pack = self._pack(token=None)
        calls: list = []
        result = TechniqueRunner(
            pack, _context(pack), lambda request: calls.append(request)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("token", result.reason)
        self.assertEqual(calls, [])

    def test_a_real_target_is_skipped(self):
        pack = _promoted(_data({
            "type": "state_delta",
            "token": r"state=(\d+)",
            "expect": "the state moved",
            "control": "the state stayed",
        }, mutate={"query.change": "1"}))
        calls: list = []
        result = TechniqueRunner(
            pack, _context(pack, lab=False),
            lambda request: calls.append(request)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("lab-only", result.reason)
        self.assertEqual(calls, [])


class TimeDelayTests(unittest.TestCase):

    def _pack(self):
        return parse_pack(_data(
            {"type": "time_delay", "expect": "a delay",
             "control": "a fast baseline"},
            mutate={"query.delay": "0.6"}))

    def test_a_stable_delay_is_a_candidate(self):
        pack = self._pack()

        def fetch(request):
            elapsed = 900.0 if "delay=0.6" in request.endpoint else 5.0
            return Response(200, body="ok", url=request.endpoint,
                            elapsed_ms=elapsed)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "candidate")
        self.assertGreaterEqual(
            sum(row["phase"] == "probe" for row in result.requests), 3)

    def test_a_missing_elapsed_time_is_inconclusive(self):
        pack = self._pack()
        seen: list = []

        def fetch(request):
            seen.append(request)
            if "delay=0.6" in request.endpoint and len(seen) > 2:
                return Response(200, body="ok", url=request.endpoint,
                                elapsed_ms=None)
            elapsed = 900.0 if "delay=0.6" in request.endpoint else 5.0
            return Response(200, body="ok", url=request.endpoint,
                            elapsed_ms=elapsed)

        result = TechniqueRunner(pack, _context(pack), fetch).run()
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_real_target_is_skipped(self):
        pack = _promoted(_data(
            {"type": "time_delay", "expect": "a delay",
             "control": "a fast baseline"},
            mutate={"query.delay": "0.6"}))
        calls: list = []
        result = TechniqueRunner(
            pack, _context(pack, lab=False),
            lambda request: calls.append(request)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("lab-only", result.reason)
        self.assertEqual(calls, [])


class OobTests(unittest.TestCase):

    def _pack(self, *, mutate=None):
        if mutate is None:
            mutate = {"query.callback": "{callback}"}
        return parse_pack(_data(
            {"type": "oob", "expect": "a callback",
             "control": "no callback"},
            mutate=mutate))

    def _context(self, pack, **overrides):
        values = {
            "callback_url": "http://127.0.0.1:9999/cb",
            "oob_count": lambda: 0,
        }
        values.update(overrides)
        return _context(pack, **values)

    def test_a_callback_confirms(self):
        pack = self._pack()
        seen: list = []
        hits = {"count": 0}

        def fetch(request):
            seen.append(request)
            hits["count"] += 1
            return Response(200, body="ok", url=request.endpoint)

        result = TechniqueRunner(
            pack, self._context(pack, oob_count=lambda: hits["count"]),
            fetch).run()

        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("callback=", seen[-1].endpoint)
        self.assertIn("127.0.0.1", seen[-1].endpoint)

    def test_zero_callbacks_with_a_listener_is_negative(self):
        pack = self._pack()
        result = TechniqueRunner(
            pack, self._context(pack),
            lambda request: Response(200, body="ok",
                                     url=request.endpoint)).run()
        self.assertEqual(result.verdict, "negative")

    def test_without_a_listener_url_is_skipped(self):
        pack = self._pack()
        calls: list = []
        result = TechniqueRunner(
            pack, self._context(pack, callback_url=None),
            lambda request: calls.append(request)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("callback", result.reason)
        self.assertEqual(calls, [])

    def test_without_a_callback_placeholder_is_skipped(self):
        pack = self._pack(mutate={})
        calls: list = []
        result = TechniqueRunner(
            pack, self._context(pack),
            lambda request: calls.append(request)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("placeholder", result.reason)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
