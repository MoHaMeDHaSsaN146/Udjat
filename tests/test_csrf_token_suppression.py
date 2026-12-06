"""A draft that says "no anti-CSRF token" must not fire when one is visible.

Measured 2026-10-28 on PracticeA: at `high` and `impossible` the csrf draft was
suggested on `/vulnerabilities/csrf/`, whose form carries
`<input type="hidden" name="user_token">`. The draft's own
`verification.false_positive` says "or requires a per-session token", but
nothing in the matcher enforced it, so two of the four levels were scored on a
false positive.

The rule has to be two-sided: it must NOT suppress a draft that tests an
*invalid* token (that class needs the token to be present), and it must not
touch the levels where the form really has no token.
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import playbook_engine as pe  # noqa: E402

MISSING = "csrf-detection-methodology-state-changing-endpoint-with-no-a"
MISSING_2 = "opencode4-csrf-token-missing"
# `csrf-form-surface` reads the form and says "no hidden anti-CSRF token"; a
# visible token denies that premise exactly as it denies the two drafts above,
# so the scope has to name it too.
FORM_SURFACE = "csrf-form-surface"
INVALID = "opencode4-csrf-token-invalid"

# No SameSite on the session cookie is what carries the draft to the threshold
# on a page that genuinely has no token (this is PracticeA at `low`/`medium`).
NO_SAMESITE = [{"name": "PHPSESSID", "samesite": "", "httponly": True,
                "secure": False}]


def finding(fid: int, *, fields=(), path="/vulnerabilities/csrf/") -> dict:
    """A stored capture shaped like the collector writes it."""
    return {
        "id": fid, "hostname": "127.0.0.1", "value": f"127.0.0.1{path}",
        "endpoint_path": path, "kind": "endpoint", "category": "AUTHZ",
        "raw_json": json.dumps({"response": {"anon": {
            "status": 200, "formats": [], "headers": {}, "params": [],
            "json_keys": [], "hints": {},
            "cookies": NO_SAMESITE,
            "forms": [{"action": path, "method": "post",
                       "fields": [{"name": n, "type": t} for n, t in fields]}],
        }}}),
    }


WITH_TOKEN = (("password_new", "password"), ("password_conf", "password"),
              ("user_token", "hidden"))
WITHOUT_TOKEN = (("password_new", "password"), ("password_conf", "password"))


class CsrfTokenSuppressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pbs = {pb.id: pb for pb in pe.load_playbooks()}

    def hits(self, fid, **kw):
        return [s.playbook_id for s in pe.match_all(list(self.pbs.values()),
                                                    [finding(fid, **kw)])]

    def test_a_visible_token_suppresses_the_missing_token_draft(self):
        got = self.hits(1, fields=WITH_TOKEN)
        self.assertNotIn(MISSING, got)
        self.assertNotIn(MISSING_2, got)
        self.assertNotIn(FORM_SURFACE, got)

    def test_no_token_still_reaches_the_draft(self):
        # Positive control: PracticeA at `low`/`medium` has no token field, and the
        # draft is correct there. Removing it would be the regression.
        got = self.hits(2, fields=WITHOUT_TOKEN)
        self.assertIn(MISSING, got)

    def test_an_invalid_token_draft_is_never_suppressed(self):
        # "token not validated" needs the token present; suppressing it would
        # delete a whole class to fix a different one.
        pb = self.pbs[INVALID]
        evidence = pe._finding_evidence(finding(3, fields=WITH_TOKEN))
        self.assertTrue(pe._csrf_token_fields(evidence))
        self.assertFalse(pe._describes_missing_token(pb))
        self.assertFalse(pe._csrf_contradicted(pb, evidence))

    def test_common_token_names_are_recognised(self):
        for name in ("csrf_token", "_token", "authenticity_token",
                     "csrfmiddlewaretoken", "__RequestVerificationToken"):
            with self.subTest(field=name):
                evidence = {f"form-param:{name}": 1.0}
                self.assertTrue(pe._csrf_token_fields(evidence))

    def test_a_hidden_token_like_field_is_recognised(self):
        evidence = {"form-param:_nonce[hidden]": 1.0}
        self.assertTrue(pe._csrf_token_fields(evidence))

    def test_a_visible_field_merely_called_token_is_not_enough(self):
        # A visible input named `token` is ambiguous (PracticeA's crypto module has
        # one). Only the hidden type makes the name decisive.
        evidence = {"form-param:token": 1.0}
        self.assertFalse(pe._csrf_token_fields(evidence))

    def test_a_draft_that_is_not_about_csrf_is_untouched(self):
        pb = self.pbs["login-throttle-probe"]
        evidence = pe._finding_evidence(finding(4, fields=WITH_TOKEN))
        self.assertFalse(pe._csrf_contradicted(pb, evidence))

    def test_a_websocket_handshake_draft_is_untouched(self):
        # `opencode2-websocket-cswsh` says "no CSRF token" about a HANDSHAKE.
        # A token seen in a form says nothing about the upgrade request, and
        # the first version of the rule wrongly caught it.
        pb = self.pbs["opencode2-websocket-cswsh"]
        evidence = pe._finding_evidence(finding(5, fields=WITH_TOKEN))
        self.assertTrue(pe._csrf_token_fields(evidence))
        self.assertFalse(pe._describes_missing_token(pb))

    def test_only_the_two_missing_token_drafts_are_in_scope(self):
        scope = {pb.id for pb in self.pbs.values()
                 if pe._describes_missing_token(pb)}
        self.assertEqual(scope, {MISSING, MISSING_2, FORM_SURFACE})

    def test_a_route_with_no_captured_input_is_not_a_state_change(self):
        # PracticeA's `/vulnerabilities/csrf/test_credentials.php` was suggested at
        # 0.377 at `impossible` with no form and no POST action captured: only
        # the word "csrf" in its own path carried it. There is no request to
        # replay, so the premise is unproven.
        bare = finding(6, fields=(), path="/vulnerabilities/csrf/test_credentials.php")
        evidence = pe._finding_evidence(bare)
        self.assertFalse(pe._has_input_evidence(evidence))
        self.assertTrue(pe._csrf_contradicted(self.pbs[MISSING], evidence))

    def test_a_form_without_a_token_keeps_the_draft(self):
        evidence = pe._finding_evidence(finding(7, fields=WITHOUT_TOKEN))
        self.assertTrue(pe._has_input_evidence(evidence))
        self.assertFalse(pe._csrf_contradicted(self.pbs[MISSING], evidence))


if __name__ == "__main__":
    unittest.main()
