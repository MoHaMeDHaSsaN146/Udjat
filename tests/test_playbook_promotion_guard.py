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
from pathlib import Path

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
FIXTURES = (CSRF, PHPINFO)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "labs" / "bwapp" / "fixtures"

# Playbooks that cannot have a deterministic fixture, each with the reason. The reason
# is asserted to be a sentence, not a placeholder: an exemption is a decision, and the
# next author has to read it before adding another one.
EXEMPT = {
    SECOND_ORDER: ("semi-manual by design: it needs an operator write before a sink "
                   "can be judged, and auto_checks.inputs_for refuses it, so it is "
                   "never suggested from a finding alone"),
    "host-header-injection": ("class probe keyed on the request's Host handling; it "
                             "needs no body-format token, and its verdict is decided "
                             "by a URL sink in the response (fixture tests in "
                             "tests/test_class_detectors_2026_11_11.py)"),
    "traversal-file-read": ("class probe whose signal is a file's own first line in "
                           "a 2xx response; body formats do not describe it, and a "
                           "dirty control invalidates the run by design (fixture in "
                           "tests/test_class_detectors_2026_11_11.py)"),
    "java-deserialization-surface": ("read-only surface check: it identifies a "
                                     "serialized stream or ObjectInputStream "
                                     "marker but deliberately never submits an "
                                     "object, so no body-format fixture can stand "
                                     "in for a confirmation (fixture in "
                                     "tests/test_class_detectors_2026_11_11.py)"),
    "ldap-injection": ("differential search check (control vs `*` wildcard); "
                       "its signal is a page-size delta, not a body format "
                       "(fixture in tests/test_ldap_idor_detectors.py)"),
    "xpath-injection": ("two-GET error differential: a quoted canary must add "
                        "an XPath parser signature absent from the inert baseline; "
                        "no body-format token names that transition (fixture in "
                        "tests/test_xpath_probe.py)"),
    "backup-file-probe": ("path-variant check whose signal is a backup body "
                         "that differs from the page; no body-format token names "
                         "it (fixture in tests/test_backup_wsdl_checks.py)"),
    "wsdl-endpoint": ("single-document check whose signal is a WSDL definitions "
                      "root (fixture in tests/test_backup_wsdl_checks.py)"),
    "captcha-reuse": ("two-submission check whose signal is the success marker "
                      "on the second POST; no body-format token describes it "
                      "(fixture in tests/test_captcha_reuse.py)"),
    "upload-canary": ("upload check whose signal is a fixed plain-text canary "
                      "served back at a read URL; no body-format fixture can stand "
                      "in for the marker (fixture in "
                      "tests/test_upload_logout_detectors.py)"),
    "price-tamper-accepted": ("business-logic check whose signal is a server total "
                              "falling to the client price; no body format names "
                              "that (fixture in tests/test_price_stored_header.py)"),
    "stored-header-markup": ("stored-header check whose signal is the inert marker "
                             "reappearing on a fresh normal-header GET; no body "
                             "format describes it (fixture in "
                             "tests/test_price_stored_header.py)"),
    "logout-invalidation": ("session check whose signal is a protected marker "
                            "surviving a logout; the body format of the page is "
                            "irrelevant (fixture in "
                            "tests/test_upload_logout_detectors.py)"),
    "idor-swap": ("assisted authorization check: the operator supplies the "
                  "other object's marker, so no body-format fixture can stand "
                  "in for it (fixture in tests/test_ldap_idor_detectors.py)"),
    "reflected-marker": ("reflection check whose signal is the exact marker "
                         "markup in the body; body formats do not describe a "
                         "reflection (fixture in "
                         "tests/test_reflection_xxe_detectors.py)"),
    "xxe-file-read": ("read-back check: a file's own first line in the response, "
                      "with a clean control; no body-format token can express it "
                      "(fixture in tests/test_reflection_xxe_detectors.py)"),
    "disclosure-endpoint": ("content-shaped disclosure check (robots rules, "
                           "crossdomain wildcard, version-bearing header); its "
                           "signal is not a body format (fixture in "
                           "tests/test_class_detectors_2026_11_11.py)"),
    "reflected-script-xss": ("reflection check whose signal is the exact inert "
                             "script payload in an HTML body; body formats do not "
                             "describe a reflection (fixture in "
                             "tests/test_pending_2026_11_12.py)"),
    "boolean-param-access": ("two-value access check whose signal is a denial "
                             "marker disappearing and a success marker appearing; "
                             "no body format names that transition (fixture in "
                             "tests/test_pending_2026_11_12.py)"),
    "session-id-in-url": ("redirect check whose signal is the live PHPSESSID in "
                           "a Location query; it is not a body format (fixture in "
                           "tests/test_pending_2026_11_12.py)"),
    "traversal-directory-list": ("directory traversal check whose signal is a "
                                 "known set of entries in a listed directory; no "
                                 "body format describes the listing (fixture in "
                                 "tests/test_pending_2026_11_12.py)"),
    "reflected-json-sink": ("JSON reflection check whose signal is a parsed "
                           "JSON value plus a DOM sink; no body-format token "
                           "describes that pair (fixture in "
                           "tests/test_detection_probes.py)"),
    "direct-file-access": ("anonymous file-read check whose signal is a served "
                          "non-HTML file behind a page-declared restriction; no "
                          "body format describes the restriction (fixture in "
                          "tests/test_detection_probes.py)"),
    "user-agent-access": ("two-UA access check whose signal is a denial marker "
                         "disappearing and a success marker appearing; no body "
                         "format names that transition (fixture in "
                         "tests/test_detection_probes.py)"),
    "cookie-markup-sink": ("cookie-storage check whose signal is raw markup in "
                          "Set-Cookie and a consumer page rendering it; no body "
                          "format describes that pair (fixture in "
                          "tests/test_detection_probes.py)"),
    "jwt-weak-secret-probe": ("needs an operator-supplied signed token and a "
                              "protected GET endpoint; the signal is a forged-claim "
                              "replay accepted against anonymous/invalid controls, "
                              "not a body format (fixture in "
                              "tests/test_class_detectors_2026_11_14.py)"),
    "java-deserialization-acceptance": ("differential acceptance check: a benign "
                                         "serialized String must be distinguished "
                                         "from a non-stream control; no body-format "
                                         "token describes that pair (fixture in "
                                         "tests/test_class_detectors_2026_11_14.py)"),
    "log-injection-probe": ("two-submission check whose signal is a random marker "
                            "rendered on a new line inside a log container; no "
                            "body format describes that transition (fixture in "
                            "tests/test_class_detectors_2026_11_14.py)"),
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


def _phpinfo_finding() -> dict:
    """A route that served the saved phpinfo sample, as the capture stores it.

    The sample is a synthetic, value-free body (labs/bwapp/fixtures/); the test
    runs the real `detect_body_formats` over it so the fixture cannot drift from
    the detector it is supposed to feed.
    """
    sample = (FIXTURES_DIR / "phpinfo_body.html").read_text(encoding="utf-8")
    entry = {
        "status": 200,
        "final_url": "https://target.test/admin/phpinfo.php",
        "headers": {"content-type": "text/html"},
        "cookies": [],
        "forms": [],
        "formats": pe.detect_body_formats(sample),
    }
    return {
        "id": 2,
        "kind": "endpoint",
        "value": "target.test/admin/phpinfo.php",
        "endpoint_path": "/admin/phpinfo.php",
        "raw_json": json.dumps({"response": {"anon": entry}}),
    }


def _fixtures() -> dict:
    return {CSRF: _csrf_finding, PHPINFO: _phpinfo_finding}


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

    def test_promoted_phpinfo_playbook_scores_on_the_saved_sample(self):
        """The phpinfo verdict is body-shaped; the saved sample must carry it."""
        sample = (FIXTURES_DIR / "phpinfo_body.html").read_text(encoding="utf-8")
        self.assertIn("phpinfo", pe.detect_body_formats(sample),
                      "the fixture no longer matches BODY_FORMATS['phpinfo']")
        pb = _playbooks()[PHPINFO]
        score, matched = pe.match_score(pb, _phpinfo_finding())
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD,
                                f"score={score} matched={matched}")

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
