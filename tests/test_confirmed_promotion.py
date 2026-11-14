"""A confirmed check must survive as a security finding, not just a log line.

Measured gap (round 2026-10-30): a check returning `confirmed` wrote its verdict
only into playbook_matches.result and the learning stats, so `findings` held
evidence rows (`INFO`) and the report could not show a single confirmed
security finding — the five confirmed vulns on testaspnet were all "INFO".
"""

import json
import unittest

from app import checks, db
from test_regressions import ProjectCase


class PromotionTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, 'example.test',
                                      'example.test', self.scan_id)
        self.endpoint_id = db.add_endpoint(self.project.db_path, self.host_id,
                                           '/ReadNews.aspx', self.scan_id,
                                           'crawler', 'GET')
        self.finding_id = db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, self.endpoint_id,
            'INFO', 'discovered_param', 'example.test/ReadNews.aspx ? id',
            json.dumps({'host': 'example.test', 'param': 'id'}))
        self.match_id = db.add_match(self.project.db_path, self.finding_id,
                                     'sqlmap-injection-probe', 'suggested')

    def _promoted(self):
        return db.query_findings(self.project.db_path, kind=checks.PROMOTED_KIND)

    def test_confirmed_verdict_becomes_a_finding(self):
        checks.record_manual_verdict(self.project, self.match_id,
                                     'sqlmap-injection-probe', 'confirmed',
                                     'boolean differential 3/3', 'operator')
        rows = self._promoted()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row['category'], 'INPVAL')          # playbook category
        self.assertEqual(row['value'], 'example.test/ReadNews.aspx ? id')
        payload = json.loads(row['raw_json'])
        self.assertEqual(payload['severity'], 'critical')     # playbook severity
        self.assertEqual(payload['playbook_id'], 'sqlmap-injection-probe')
        self.assertEqual(payload['source_finding_id'], self.finding_id)
        self.assertEqual(payload['verdict'], 'confirmed')
        self.assertIn('boolean differential', payload['summary'])
        self.assertEqual(payload['sources'], ['playbook-execution'])

    def test_promotion_keeps_the_evidence_subject(self):
        checks.record_manual_verdict(self.project, self.match_id,
                                     'sqlmap-injection-probe', 'confirmed',
                                     'note', 'operator')
        subject = db.finding_subject(self.project.db_path, self.finding_id)
        conn = db.get_conn(self.project.db_path)
        try:
            row = conn.execute(
                "SELECT scan_id, host_id, endpoint_id FROM findings WHERE kind=?",
                (checks.PROMOTED_KIND,)).fetchone()
        finally:
            conn.close()
        self.assertEqual(int(row['scan_id']), int(subject['scan_id']))
        self.assertEqual(int(row['host_id']), int(subject['host_id']))
        self.assertEqual(int(row['endpoint_id']), int(subject['endpoint_id']))

    def test_not_found_never_promotes(self):
        checks.record_manual_verdict(self.project, self.match_id,
                                     'sqlmap-injection-probe', 'not_found',
                                     'payload reflected, not executed', 'operator')
        self.assertEqual(self._promoted(), [])

    def test_repeat_confirmation_dedupes_onto_one_row(self):
        for _ in range(2):
            checks.record_manual_verdict(self.project, self.match_id,
                                         'sqlmap-injection-probe', 'confirmed',
                                         'same evidence', 'operator')
        self.assertEqual(len(self._promoted()), 1)

    def test_unknown_playbook_falls_back_to_info_category(self):
        match_id = db.add_match(self.project.db_path, self.finding_id,
                                'no-such-playbook', 'suggested')
        checks.record_manual_verdict(self.project, match_id,
                                     'no-such-playbook', 'confirmed', 'x', 'operator')
        rows = self._promoted()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['category'], 'INFO')
        self.assertIsNone(json.loads(rows[0]['raw_json'])['severity'])

    def test_promote_ignores_non_confirmed_results(self):
        result = checks.CheckResult('inconclusive', 'no signal', '', 'example.test',
                                    checks._now())
        self.assertIsNone(checks.promote_confirmed(
            self.project, self.match_id, 'sqlmap-injection-probe',
            self.finding_id, result, 'operator'))
        self.assertEqual(self._promoted(), [])


if __name__ == '__main__':
    unittest.main()
