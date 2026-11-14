"""The capture may contradict a draft's own confirmation rule.

Measured on ginandjuice (2026-10-30): `broad-trace-method-enabled` fired on
`Allow: POST` with no TRACE anywhere, and `clickjacking-frame-protection-missing`
fired BECAUSE `X-Frame-Options` was present. Both drafts state the opposite
rule in their own steps; the matcher only saw the header name. These tests pin
the contradiction gates.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402

DRAFTS = ROOT / 'playbooks_drafts'


def load(name: str):
    playbook, error = pe._load_one(DRAFTS / f'{name}.yaml')
    assert playbook is not None, error
    return playbook


def finding(allow: str | None = None, frame: str | None = None,
            csp: str | None = None, status: int = 405) -> dict:
    headers = {'Content-Type': 'text/html'}
    if allow is not None:
        headers['Allow'] = allow
    if frame is not None:
        headers['X-Frame-Options'] = frame
    if csp is not None:
        headers['Content-Security-Policy'] = csp
    raw = {'response': {'anon': {'status': status, 'headers': headers,
                                 'final_url': 'http://host.test/catalog/product/stock'}}}
    return {'kind': 'endpoint', 'hostname': 'host.test',
            'value': 'host.test/catalog/product/stock',
            'endpoint_path': '/catalog/product/stock',
            'raw_json': json.dumps(raw)}


class MethodClaimTest(unittest.TestCase):
    def setUp(self):
        self.trace = load('broad-trace-method-enabled')
        self.allow = load('broad-allow-header-methods')

    def test_trace_draft_is_contradicted_by_post_only(self):
        facts = pe.observed_http_facts(finding(allow='POST'))
        self.assertEqual(facts['allow_methods'], {'post'} if 'post' in pe._HTTP_VERBS else set())
        self.assertTrue(pe._contradicted_by_capture(self.trace, facts))

    def test_trace_draft_survives_when_trace_is_advertised(self):
        facts = pe.observed_http_facts(finding(allow='GET, TRACE'))
        self.assertIn('trace', facts['allow_methods'])
        self.assertFalse(pe._contradicted_by_capture(self.trace, facts))

    def test_method_draft_without_allow_header_is_not_contradicted(self):
        facts = pe.observed_http_facts(finding())
        self.assertFalse(facts['has_allow'])
        self.assertFalse(pe._contradicted_by_capture(self.trace, facts))

    def test_end_to_end_trace_draft_scores_zero_on_post_only(self):
        score, matched = pe.match_score(self.trace, finding(allow='POST'))
        self.assertEqual((score, matched), (0.0, []))

    def test_end_to_end_trace_draft_still_scores_on_trace(self):
        score, matched = pe.match_score(self.trace, finding(allow='GET, TRACE'))
        self.assertGreater(score, 0.0)
        self.assertTrue(any('allow' in item for item in matched))

    def test_allow_draft_needs_its_named_write_verbs(self):
        facts = pe.observed_http_facts(finding(allow='POST'))
        self.assertTrue(pe._contradicted_by_capture(self.allow, facts))
        facts = pe.observed_http_facts(finding(allow='GET, PUT, DELETE'))
        self.assertFalse(pe._contradicted_by_capture(self.allow, facts))


class StatusClaimTest(unittest.TestCase):
    def load_book(self, name):
        for base in (ROOT / 'playbooks', ROOT / 'playbooks_drafts'):
            path = base / f'{name}.yaml'
            if path.exists():
                playbook, error = pe._load_one(path)
                assert playbook is not None, error
                return playbook
        raise AssertionError(name)

    def test_xst_draft_is_contradicted_by_a_4xx(self):
        xst = self.load_book('http-methods-xst')
        facts = pe.observed_http_facts(finding(allow='POST', status=405))
        self.assertEqual(facts['status'], 405)
        self.assertTrue(pe._contradicted_by_capture(xst, facts))

    def test_oauth_draft_is_contradicted_by_a_4xx(self):
        oauth = self.load_book('oauth-redirect-uri-check')
        facts = pe.observed_http_facts(finding(allow='POST', status=405))
        self.assertTrue(pe._contradicted_by_capture(oauth, facts))

    def test_crossdomain_draft_requires_its_200(self):
        cross = self.load_book('crossdomain-wildcard-trust-observation')
        facts = pe.observed_http_facts(finding(allow='POST', status=405))
        self.assertTrue(pe._contradicted_by_capture(cross, facts))

    def test_xst_draft_is_not_contradicted_by_a_200(self):
        xst = self.load_book('http-methods-xst')
        facts = pe.observed_http_facts(finding(allow='GET, TRACE', status=200))
        self.assertFalse(pe._contradicted_by_capture(xst, facts))

    def test_a_draft_without_a_status_claim_is_untouched(self):
        allow = load('broad-allow-header-methods')
        facts = pe.observed_http_facts(finding(allow='GET, PUT, DELETE', status=405))
        self.assertFalse(pe._contradicted_by_capture(allow, facts))


class AbsenceClaimTest(unittest.TestCase):
    def setUp(self):
        self.click = load('clickjacking-frame-protection-missing')

    def test_present_x_frame_options_contradicts_the_absence_claim(self):
        facts = pe.observed_http_facts(finding(frame='DENY'))
        self.assertTrue(pe._contradicted_by_capture(self.click, facts))

    def test_absent_protection_is_not_contradicted(self):
        facts = pe.observed_http_facts(finding())
        self.assertFalse(pe._contradicted_by_capture(self.click, facts))

    def test_csp_with_frame_ancestors_contradicts_the_absence_claim(self):
        facts = pe.observed_http_facts(
            finding(csp="frame-ancestors 'self'"))
        self.assertTrue(pe._contradicted_by_capture(self.click, facts))

    def test_csp_without_frame_ancestors_is_not_a_contradiction(self):
        facts = pe.observed_http_facts(finding(csp="default-src 'self'"))
        self.assertFalse(pe._contradicted_by_capture(self.click, facts))

    def test_end_to_end_clickjacking_scores_zero_when_header_present(self):
        score, matched = pe.match_score(self.click, finding(frame='SAMEORIGIN'))
        self.assertEqual((score, matched), (0.0, []))


def page(path: str, query: str = '', content_type: str = 'text/html') -> dict:
    raw = {'response': {'anon': {'status': 200, 'params': [],
                                 'headers': {'Content-Type': content_type},
                                 'final_url': f'http://host.test{path}{query}'}}}
    return {'kind': 'endpoint', 'hostname': 'host.test',
            'value': f'host.test{path}{query}', 'endpoint_path': path,
            'raw_json': json.dumps(raw)}


class ReflectionClaimTest(unittest.TestCase):
    """`response-file-download-json`: confirm needs a reflected canary.

    On ginandjuice it fired on `/blog`'s search FORM FIELD (0.463) while the
    page was never asked to reflect anything. Measured 2026-10-26: four
    suggestions, two drafts; this closes one of the two.
    """

    def setUp(self):
        self.draft = load('response-file-download-json')

    def test_form_only_observation_is_contradicted(self):
        facts = pe.observed_http_facts(page('/blog'))
        self.assertFalse(facts['has_query'])
        self.assertTrue(pe._contradicted_by_capture(self.draft, facts))

    def test_a_real_query_is_not_contradicted(self):
        facts = pe.observed_http_facts(page('/blog', '?search=canary'))
        self.assertTrue(facts['has_query'])
        self.assertFalse(pe._contradicted_by_capture(self.draft, facts))

    def test_end_to_end_scores_zero_without_a_query(self):
        score, matched = pe.match_score(self.draft, page('/blog'))
        self.assertEqual((score, matched), (0.0, []))


class ServedArtifactClaimTest(unittest.TestCase):
    """`opencode2-info-backup-source`: confirm needs the served `.bak`.

    It fired on `/robots.txt` because "robots" is in its identity. The gate
    must not touch `broad-wp-config-backup-served`, which names a body format
    and whose RENAMED fixture deliberately loses the `.bak` suffix.
    """

    def setUp(self):
        self.backup = load('opencode2-info-backup-source')
        self.wp = load('broad-wp-config-backup-served')

    def test_robots_discovery_page_is_not_the_artifact(self):
        facts = pe.observed_http_facts(page('/robots.txt', content_type='text/plain'))
        self.assertTrue(pe._contradicted_by_capture(self.backup, facts))

    def test_the_served_bak_file_is_not_contradicted(self):
        facts = pe.observed_http_facts(
            page('/backup/ProductTemplate.java.bak', content_type='application/octet-stream'))
        self.assertFalse(pe._contradicted_by_capture(self.backup, facts))

    def test_a_format_claiming_draft_is_judged_on_its_body_not_the_suffix(self):
        # The RENAMED fixture for this class is a random path with no `.bak`.
        facts = pe.observed_http_facts(page('/x/123/qzkvbnmrtx'))
        self.assertFalse(pe._contradicted_by_capture(self.wp, facts))

    def test_end_to_end_backup_draft_scores_zero_on_robots(self):
        score, matched = pe.match_score(
            self.backup, page('/robots.txt', content_type='text/plain'))
        self.assertEqual((score, matched), (0.0, []))


if __name__ == '__main__':
    unittest.main()
