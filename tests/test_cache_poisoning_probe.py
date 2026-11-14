"""cache-poisoning-probe: critical live cache-key probe (operator directive 2026-10-20)."""

import json
import unittest
import urllib.error
import urllib.parse
from unittest.mock import patch

from app import checks, db, playbook_engine
from test_regressions import ProjectCase


class _CacheHTTP:
    """Tiny stateful cache double; the probe adds its own unique query key."""

    def __init__(self, mode="confirmed"):
        self.mode = mode
        self.calls = []
        self.state = {}

    def __call__(self, method, url, **kwargs):
        headers = {k.lower(): str(v) for k, v in (kwargs.get("headers") or {}).items()}
        canary = headers.get("x-forwarded-host", "")
        self.calls.append((url, canary))
        if self.mode == "transport_fail" and not self.calls[:-1]:
            raise urllib.error.URLError("boom")
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        key = query.get("udjat_cache_probe", "")
        # The probe key is a 10-char hex tag, so it can itself end in "c"
        # (1/16 runs). The control key is that same tag plus one "c", so it is
        # the only "c"-suffixed key whose prefix is already in the state.
        control = key.endswith("c") and key[:-1] in self.state
        body = "clean"
        hdrs = {"x-cache": "MISS", "cache-control": "public, max-age=60"}
        code = 200
        if canary:
            if self.mode != "opaque":
                body = f"absolute-host={canary}"
            if self.mode == "reflect_only":
                body = f"absolute-host={canary}"
            else:
                self.state[key] = body
            hdrs = {"x-cache": "MISS", "cache-control": "public, max-age=60"}
        elif key in self.state and not control:
            body = self.state[key]
            hdrs = {"x-cache": "HIT", "age": "12"}
        elif self.mode == "control_dirty" and control:
            body = f"absolute-host={canary or next(iter(self.state.values()), '')}"
            hdrs = {"x-cache": "HIT"}
        if self.mode == "no_shared" and key in self.state and not control and not canary:
            hdrs = {}
        if self.mode == "age_only" and key in self.state and not control and not canary:
            hdrs = {"age": "12"}
        if self.mode == "replay_304" and key in self.state and not control and not canary:
            code, hdrs, body = 304, {}, ""
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(
                f"{method} {url}", f"HTTP {code}\n\n{body}"))
        return code, hdrs, body


class CachePoisoningProbeTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/",
                "category": "CONFIG", "kind": "live_host",
                "value": "example.test [200] Home", "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = (inputs if inputs is not None
                  else {"url": "https://example.test/", "confirm": "on"})
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_cache_poisoning_probe(self._finding(), inputs,
                                                      self.project)

    def test_canary_replayed_on_same_key_confirms(self):
        fake = _CacheHTTP()
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 4)
        self.assertIn("purge", result.summary)
        self.assertIn("canary_present=True", result.evidence)
        self.assertIn("udjat_cache_probe=", result.request_line)
        self.assertIn("x-cache=MISS", result.evidence)
        for url, _ in fake.calls:
            self.assertIn("udjat_cache_probe=", url)
        baseline_key = dict(urllib.parse.parse_qsl(
            urllib.parse.urlsplit(fake.calls[0][0]).query))["udjat_cache_probe"]
        probe_key = dict(urllib.parse.parse_qsl(
            urllib.parse.urlsplit(fake.calls[1][0]).query))["udjat_cache_probe"]
        self.assertNotEqual(baseline_key, probe_key)
        self.assertEqual(result.request_line, f"GET {fake.calls[2][0]}")
        self.assertEqual(result.request_line.count("udjat_cache_probe="), 1)

    def test_reflection_without_replay_is_not_found(self):
        fake = _CacheHTTP(mode="reflect_only")
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("not replayed", result.summary)
        self.assertEqual(len(fake.calls), 3)

    def test_unreflected_header_is_not_found(self):
        fake = _CacheHTTP(mode="opaque")
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("not reflected", result.summary)
        self.assertEqual(len(fake.calls), 2)

    def test_replay_without_shared_cache_signal_is_inconclusive(self):
        fake = _CacheHTTP(mode="no_shared")
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("shared-cache", result.summary)

    def test_age_only_replay_is_inconclusive(self):
        fake = _CacheHTTP(mode="age_only")
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("no cache-status HIT", result.summary)

    def test_304_replay_is_inconclusive(self):
        fake = _CacheHTTP(mode="replay_304")
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("304", result.summary)

    def test_missing_confirmation_sends_nothing(self):
        fake = _CacheHTTP()
        result = self._run(fake, {"url": "https://example.test/"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("second confirmation", result.summary)
        self.assertEqual(fake.calls, [])

    def test_canary_on_control_key_invalidates_cache_claim(self):
        fake = _CacheHTTP(mode="control_dirty")
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("application state", result.summary)

    def test_transport_failure_is_inconclusive_not_negative(self):
        fake = _CacheHTTP(mode="transport_fail")
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("baseline", result.summary)

    def test_scope_refusal_sends_nothing(self):
        fake = _CacheHTTP()
        result = self._run(fake, {"url": "https://foreign.test/",
                                  "confirm": "on"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)
        self.assertEqual(fake.calls, [])

    def test_header_outside_allowlist_is_rejected(self):
        fake = _CacheHTTP()
        result = self._run(fake, {"url": "https://example.test/",
                                  "header": "X-Original-URL", "confirm": "on"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("header must be one of", result.summary)
        self.assertEqual(fake.calls, [])

    def test_registry_inputs_and_critical_contract(self):
        self.assertTrue(checks.is_automated("cache-poisoning-probe"))
        self.assertTrue(checks.needs_second_confirmation("cache-poisoning-probe"))
        self.assertIsNone(checks._validate_inputs(
            "cache-poisoning-probe", {"url": "https://example.test/",
                                      "confirm": "on"}))
        self.assertIsNotNone(checks._validate_inputs(
            "cache-poisoning-probe", {"url": "https://example.test/"}))
        self.assertIsNotNone(checks._validate_inputs(
            "cache-poisoning-probe", {"url": "https://example.test/",
                                      "confirm": "on",
                                      "cookie": "sid=secret"}))
        fields = {f.name: f for f in checks.needs_input("cache-poisoning-probe")}
        self.assertTrue(fields["url"].required)
        self.assertTrue(fields["confirm"].required)
        self.assertEqual(fields["header"].default, "X-Forwarded-Host")
        pbs = {pb.id: pb for pb in playbook_engine.load_playbooks()}
        pb = pbs["cache-poisoning-probe"]
        self.assertFalse(pb.auto_try)
        self.assertTrue(pb.requires_second_confirmation)
        self.assertIn("CRITICAL", pb.notes)
        self.assertEqual(pb.category, "CONFIG")


if __name__ == "__main__":
    unittest.main()
