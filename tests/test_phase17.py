"""Phase 17 regressions: real loopback evidence plus explicit negative controls."""
from datetime import datetime, timezone
from email.utils import format_datetime
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from test_regressions import ProjectCase
from app import checks, runtime, scope
from app.http_signals import otp_throttle_signal, retry_after_seconds
from lab_app import otp_server


class RetryAfterTests(unittest.TestCase):
    def test_seconds_and_http_date(self):
        self.assertEqual(retry_after_seconds('30'), 30)
        self.assertEqual(retry_after_seconds('0'), 0)
        date = format_datetime(datetime.fromtimestamp(120, timezone.utc), usegmt=True)
        self.assertEqual(retry_after_seconds(date, now=90), 30)

    def test_invalid_header_is_not_evidence(self):
        for value in (None, '', '-1', 'nan', 'inf', '1.5', '١٢', '0; sleep', 'x'*200):
            with self.subTest(value=value):
                self.assertIsNone(retry_after_seconds(value))

    def test_ambiguous_text_not_throttle(self):
        for body in ('Forbidden', 'CSRF failure', 'Invalid OTP', 'rate limit configuration',
                     'no rate limiting', 'Access denied'):
            with self.subTest(body=body):
                self.assertIsNone(otp_throttle_signal(403, {}, body))

    def test_header_case_date_and_positive_message(self):
        self.assertEqual(otp_throttle_signal(403, {'Retry-After': '15'}, ''), 'retry_after')
        for body in ('Too many requests', 'rate-limit exceeded', 'Request limit reached'):
            self.assertEqual(otp_throttle_signal(403, {}, body), 'explicit_rate_limit')
        self.assertEqual(otp_throttle_signal(429, {}, ''), 'http_429')


class OTPVerdictTests(ProjectCase):
    def test_ground_truth_matrix_over_real_http(self):
        matrix = json.loads((Path(__file__).parent/'lab_app/ground_truth.json').read_text())
        scope.write_scope(self.root, ['=127.0.0.1'])
        for fixture in matrix['fixtures']:
            with self.subTest(fixture=fixture['id']), otp_server(
                    fixture['status'], fixture['body'], fixture['headers']) as (url, requests):
                with runtime.run_context(self.project), patch.object(checks.time, 'sleep'), \
                     patch('app.budget.store_path', return_value=self.root/(fixture['id']+'.sqlite3')):
                    result = checks.check_otp_rate_limit(
                        {'hostname':'127.0.0.1'}, {'url':url, 'attempts':'2'}, self.project)
                self.assertEqual(result.verdict, fixture['expected_verdict'])
                self.assertNotIn(result.verdict, fixture['forbidden_verdicts'])
                self.assertTrue(requests)
                self.assertTrue(all(r['csrf_and_cookie'] for r in requests))
                self.assertLessEqual(1 + len(requests), fixture['request_cap'])
                self.assertNotIn('fixture-session', result.evidence)
                self.assertNotIn('fixture-csrf', result.evidence)

    def test_scope_refusal_precedes_network(self):
        with patch.object(checks, '_http') as request, patch.object(checks, 'fetch_form_state') as form:
            result = checks.check_otp_rate_limit(
                {'hostname':'example.test'}, {'url':'http://outside.test/otp'}, self.project)
        self.assertEqual(result.verdict, 'error')
        request.assert_not_called()
        form.assert_not_called()

    def test_403_stops_without_another_guess_or_delay(self):
        with patch.object(checks, 'fetch_form_state', return_value=({}, {})), \
             patch.object(checks, '_http', return_value=(403, {}, 'CSRF failed')) as request, \
             patch.object(checks.time, 'sleep') as sleep:
            result = checks.check_otp_rate_limit(
                {'hostname':'example.test'}, {'url':'http://example.test/otp','attempts':'20'}, self.project)
        self.assertEqual(result.verdict, 'inconclusive')
        self.assertIn('CSRF', result.summary)
        self.assertEqual(request.call_count, 1)
        sleep.assert_not_called()
