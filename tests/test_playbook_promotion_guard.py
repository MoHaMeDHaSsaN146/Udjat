"""Promotion guard: a playbook that ships a check must stay matchable.

Measured regression (2026-11-11): the CSRF draft scored 0.7975 against the finding
class it targets, while its promoted copy — same prose, detail moved into ``notes`` —
scored 0.0, because ``playbook_engine._playbook_evidence`` reads ``steps`` and
``verification`` and never ``notes``. Nothing failed: four CSRF matches simply stopped
appearing, and only a suggestion-level test noticed the empty set.

These tests make that shape impossible to repeat without a red run:

* a promoted playbook with a fixture must clear SUGGEST_THRESHOLD on it, and the
  winning tokens must include a Tier B hit (the tier gate is what zeroed it before);
* a newly automated playbook must add a fixture, or record an explicit exemption with
  a reason — the ratchet is what turns "someone promoted a check" into "someone proved
  it still matches";
* the two suggesting checks must keep a Tier B token in their matcher evidence, so
  "clean the steps up into notes" fails loudly instead of silently.
"""

import json
import unittest

from app import playbook_engine as pe
from app.checks import CHECK_FUNCS

CSRF = "csrf-detection-methodology-state-changing-endpoint-with-no-a"
PHPINFO = "phpinfo-page-exposed"
SECOND_ORDER = "second-order-injection-candidate"

# Every automated check that existed before the 2026-11-11 promotion, frozen. A check
# added after this line has to bring a fixture (or a documented exemption) with it.
LEGACY = frozenset({
    "authorization-matrix",
    "cache-poisoning-probe",
    "clickjacking-frame-protection-missing",
    "command-injection-probe",
    "cors-live-probe",
    "dalfox-xss-probe",
    "encoding-oracle-probe",
    "file-upload-probe",
    "graphql-introspection-exposure",
    "header-route-override",
    "heartbleed-weak-ssl",
    "http-methods-xst",
    "http-smuggling-probe",
    "iis-shortname-enum",
    "jwt-alg-none-bypass",
    "lfi-canary-probe",
    "lfi-traversal-probe",
    "login-throttle-probe",
    "oauth-redirect-uri-check",
    "open-redirect-probe",
    "otp-rate-limit-check",
    "password-spray-check",
    "price-tamper-reflect",
    "role-page-access-probe",
    "session-fixation-check",
    "session-invalidation-replay",
    "shellshock-cgi-probe",
    "sqlmap-injection-probe",
    "ssrf-oob-probe",
    "ssti-probe",
    "stored-markup-probe",
    "timing-attack-user-enum",
    "transport-hygiene-check",
    "weak-session-id-probe",
    "xxe-oob-probe",
})

# Playbooks whose matcher fixture is a real finding shape (see `_fixtures`).
FIXTURES = (CSRF,)

# Playbooks that cannot have a deterministic fixture, each with the reason. The reason
# is asserted to be a sentence, not a placeholder: an exemption is a decision, and the
# next author has to read it before adding another one.
EXEMPT = {
    PHPINFO: ("its observation is the served phpinfo body, so a fixture needs a "
              "captured body sample; the live confirmation is match 640 in "
              "labs/bwapp/LIVE_CHECKS_2026-11-11.md"),
    SECOND_ORDER: ("semi-manual by design: it needs an operator write before a sink "
                   "can be judged, and auto_checks.inputs_for refuses it, so it is "
                   "never suggested from a finding alone"),
}


def _csrf_finding() -> dict:
    """A state-changing page with a session cookie that has no SameSite."""
    entry = {
        "status": 200,
        "final_url": "http://target.test/vulnerabilities/csrf/",
        "headers": {},
        "cookies": [{"name": "PHPSESSID", "samesite": "", "secure": False,
                     "httponly": True}],
        "forms": [{"action": "/vulnerabilities/csrf/", "method": "post",
                   "fields": [{"name": "password_new", "type": "password"},
                              {"name": "password_conf", "type": "password"}]}],
    }
    return {
        "id": 1,
        "kind": "endpoint",
        "value": "target.test/vulnerabilities/csrf/",
        "endpoint_path": "/vulnerabilities/csrf/",
        "raw_json": json.dumps({"response": {"anon": entry}}),
    }


def _fixtures() -> dict:
    return {CSRF: _csrf_finding}


def _playbooks() -> dict:
    return {pb.id: pb for pb in pe.load_playbooks()}


class PromotionFixtureGuardTest(unittest.TestCase):
    def test_promoted_csrf_playbook_scores_on_its_finding(self):
        """The exact regression: 0.7975 in the draft, 0.0 after promotion."""
        pb = _playbooks()[CSRF]
        score, matched = pe.match_score(pb, _fixtures()[CSRF]())
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD,
                                f"score={score} matched={matched}")
        self.assertTrue(any("[Tier B]" in m for m in matched),
                        f"no Tier B hit, the suggestion gate would zero it: {matched}")

    def test_new_automated_check_declares_a_fixture(self):
        known = LEGACY | set(FIXTURES) | set(EXEMPT)
        missing = sorted(set(CHECK_FUNCS) - set(known))
        self.assertEqual([], missing,
                         "new automated playbook(s) without a matcher fixture: "
                         f"{missing} — add one to FIXTURES, or an EXEMPT reason")

    def test_exemptions_carry_a_real_reason(self):
        for playbook_id, reason in EXEMPT.items():
            self.assertGreaterEqual(len(reason.strip()), 20, playbook_id)
            self.assertIn(" ", reason.strip(), playbook_id)

    def test_suggesting_promoted_checks_keep_a_tier_b_token(self):
        """`notes` is not matcher input; the Tier B observation must stay in the file."""
        books = _playbooks()
        for playbook_id in (CSRF, PHPINFO):
            evidence = pe._playbook_evidence(books[playbook_id])
            tier_b = [tok for tok, (_w, cls) in evidence.items()
                      if cls in pe.TIER_B_CLASSES]
            self.assertTrue(tier_b, f"{playbook_id} lost its Tier B token: "
                                    f"{sorted(evidence)}")


if __name__ == "__main__":
    unittest.main()
