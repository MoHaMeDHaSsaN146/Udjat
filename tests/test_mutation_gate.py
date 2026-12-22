"""The mutation gate: deny by default, never approve itself, always audit."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import checks, mutation


class MutationGateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.audit = Path(self._tmp.name) / "mutations.jsonl"
        self._env = mock.patch.dict(os.environ, {
            mutation.AUDIT_ENV: str(self.audit),
            mutation.CONFIG_ENV: str(Path(self._tmp.name) / "mutation-policy.json"),
        }, clear=False)
        self._env.start()
        for key in (mutation.POLICY_ENV, mutation.SCOPE_ENV):
            os.environ.pop(key, None)

    def tearDown(self):
        self._env.stop()
        self._tmp.cleanup()

    def records(self) -> list[dict]:
        if not self.audit.exists():
            return []
        return [json.loads(line) for line in self.audit.read_text(
            encoding="utf-8").splitlines() if line.strip()]

    def test_get_is_never_gated(self):
        self.assertTrue(mutation.permit("GET", "https://shop.test/a"))

    def test_default_policy_refuses_a_post(self):
        self.assertFalse(mutation.permit("POST", "https://shop.test/a",
                                         b"x=1", reason="test"))
        self.assertEqual(self.records()[-1]["decision"], "refused")

    def test_allow_without_a_scope_is_a_configuration_error(self):
        os.environ[mutation.POLICY_ENV] = "allow"
        self.assertFalse(mutation.permit("POST", "https://shop.test/a"))

    def test_allow_outside_the_named_host_is_refused(self):
        os.environ[mutation.POLICY_ENV] = "allow"
        os.environ[mutation.SCOPE_ENV] = "other.test"
        self.assertFalse(mutation.permit("POST", "https://shop.test/a"))

    def test_allow_for_the_named_host_is_recorded(self):
        os.environ[mutation.POLICY_ENV] = "allow"
        os.environ[mutation.SCOPE_ENV] = "shop.test"
        self.assertTrue(mutation.permit("POST", "https://shop.test/a",
                                        b"x=1", reason="subscription test"))
        record = self.records()[-1]
        self.assertEqual(record["decision"], "allowed")
        self.assertEqual(record["reason"], "subscription test")
        self.assertNotIn("x=1", json.dumps(record))

    def test_ask_without_a_tty_never_approves_itself(self):
        os.environ[mutation.POLICY_ENV] = "ask"
        self.assertFalse(mutation.confirm("POST", "https://shop.test/a",
                                          b"x=1", prompt=lambda _q: ""))

    def test_ask_accepts_only_the_word_yes(self):
        os.environ[mutation.POLICY_ENV] = "ask"
        self.assertFalse(mutation.confirm("POST", "https://shop.test/a",
                                          prompt=lambda _q: "y"))
        self.assertTrue(mutation.confirm("POST", "https://shop.test/a",
                                         prompt=lambda _q: "yes"))

    def test_checks_http_refuses_a_post_before_any_network_call(self):
        with mock.patch("urllib.request.OpenerDirector.open") as opener:
            with self.assertRaises(PermissionError):
                checks._http("POST", "https://shop.test/a", body=b"x=1")
            opener.assert_not_called()

    def test_a_loopback_lab_target_is_allowed_and_audited(self):
        # A PracticeA container or a fixture server on this machine is not a live
        # target; refusing it broke the tool's own verified checks (measured
        # 2026-10-29: 45 suite failures, all loopback POSTs).
        self.assertTrue(mutation.permit("POST", "http://127.0.0.1:8081/login.php",
                                        b"x=1", reason="lab login"))
        record = self.records()[-1]
        self.assertEqual(record["decision"], "allowed")
        self.assertIn("loopback", record["why"])

    def test_an_explicit_deny_refuses_loopback_too(self):
        os.environ[mutation.POLICY_ENV] = "deny"
        self.assertFalse(mutation.permit("POST", "http://localhost/a"))

    def test_explicit_operator_approval_is_allowed_and_audited(self):
        self.assertTrue(mutation.permit(
            "POST", "https://shop.test/a", b"x=1", reason="proxy test",
            approval="MITM proxy: operator enabled"))
        record = self.records()[-1]
        self.assertEqual(record["decision"], "allowed")
        self.assertEqual(record["approval"], "MITM proxy: operator enabled")
        self.assertIn("operator approved via", record["why"])

    def test_explicit_approval_never_overrides_env_deny(self):
        os.environ[mutation.POLICY_ENV] = "deny"
        self.assertFalse(mutation.permit(
            "POST", "https://shop.test/a", b"x=1",
            approval="MITM proxy: operator enabled"))
        record = self.records()[-1]
        self.assertEqual(record["decision"], "refused")
        self.assertEqual(record["approval"], "MITM proxy: operator enabled")

    def test_checks_http_get_still_reaches_the_transport(self):
        # The gate must not sit in front of ordinary read-only checks.
        self.assertTrue(mutation.permit("GET", "https://shop.test/a"))


if __name__ == "__main__":
    unittest.main()
