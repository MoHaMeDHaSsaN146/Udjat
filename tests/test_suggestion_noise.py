"""Suggestion-noise gate and collector-coverage regressions (2026-11-07).

Measured on Juice Shop: one default scan produced 48 suggestions from 38
playbooks, 40 of them drafts that matched words like "access", "check" and
"api" inside the human-readable finding value. A Joomla CVE was suggested on
"Access log is downloadable"; an Ivanti CVE on "Administrative application
configuration is public". Those are not leads, they are noise, and noise is
what teaches an operator to ignore the queue.
"""

import unittest

from app import playbook_engine as pe
from app import runtime, scan


def _pb(indicator, context=None, *, pid="t-draft", tier="draft", **over):
    data = {
        "id": pid,
        "category": "INFO",
        "trigger": {"indicator": indicator, "context": context},
        "technique": "test technique",
        "confidence": "low",
        "severity": "info",
        "source": "test",
        "tier": tier,
    }
    data.update(over)
    return pe.Playbook.model_validate(data)


def _finding(value, *, kind="active_web_access_log_exposure", path="/support/logs/access.log"):
    return {"id": 1, "hostname": "example.test", "kind": kind,
            "value": value, "endpoint_path": path, "category": "INFO",
            "raw_json": "{}"}


class DraftIdentityTests(unittest.TestCase):
    def test_a_draft_matching_only_generic_words_is_refused(self):
        draft = _pb("access log check", pid="cve-2023-23752-joomla-webservice")
        self.assertTrue(pe._draft_without_identity(
            draft, _finding("Access log is downloadable")))

    def test_a_draft_naming_what_the_finding_shows_is_kept(self):
        draft = _pb("forged feedback comment", pid="forged-feedback")
        self.assertFalse(pe._draft_without_identity(
            draft, _finding("Public feedback exposes user identifiers",
                            kind="active_web_public_pii",
                            path="/api/Feedbacks")))

    def test_a_draft_with_no_identity_at_all_is_refused(self):
        draft = _pb("check the server response", pid="opencode4-generic-check")
        self.assertTrue(pe._draft_without_identity(
            draft, _finding("Anything at all")))

    def test_a_tested_playbook_keeps_its_behaviour(self):
        tested = _pb("access log check", pid="tested-check", tier="tested")
        self.assertFalse(pe._draft_without_identity(
            tested, _finding("Access log is downloadable")))


class RecoveryTests(unittest.TestCase):
    def test_a_covered_refusal_is_withdrawn_and_noted(self):
        state = [("partial", "tool exited 126: BUDGET BLOCKED: adapter has no "
                             "enforceable shared per-request transport")]
        token = runtime.outcome.set(state)
        try:
            runtime.mark_recovered("dnsx refused; dnspython answered")
        finally:
            runtime.outcome.reset(token)
        self.assertEqual([s for s, _ in state], ["note"])
        self.assertIn("dnspython", state[0][1])

    def test_an_unrelated_partial_is_kept(self):
        state = [("partial", "missing tool: nuclei")]
        token = runtime.outcome.set(state)
        try:
            runtime.mark_recovered("dnsx refused; dnspython answered")
        finally:
            runtime.outcome.reset(token)
        self.assertEqual([s for s, _ in state], ["partial", "note"])


class DefaultPlanTests(unittest.TestCase):
    def test_unmeterable_collectors_are_not_in_the_default_plan(self):
        for name in ("wayback_urls", "osint_emails", "screenshot"):
            self.assertIn(name, scan.UNMETERED_OPT_IN)
            self.assertNotIn(name, scan.DEFAULT_ORDER)
            self.assertIn(name, scan.COLLECTORS)  # still selectable

    def test_wafw00f_is_admitted_by_transport_not_by_its_name(self):
        from app.collectors import _shell
        profile = _shell.BOUNDED_PROFILES.get("wafw00f") or {}
        self.assertEqual(profile.get("loopback_flag"), "-p")
        self.assertTrue(profile.get("transport_only"))


if __name__ == "__main__":
    unittest.main()
