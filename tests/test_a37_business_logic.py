"""A-37: bounded suggest-only price-reflect business-logic lane."""
import json
from unittest.mock import patch

from app import checks, playbook_engine
from test_regressions import ProjectCase


def _exchange(method, url):
    return checks.HTTPExchange(request_line=f"{method} {url}",
                               response_excerpt="HTTP/1.1 200 OK")


class PriceReflectTests(ProjectCase):
    finding = {'hostname': 'example.test'}

    def _run(self, bodies, **inputs):
        seen = []

        def fake_http(method, url, **kwargs):
            seen.append(url)
            capture = kwargs.get('capture')
            if capture is not None:
                capture.append(_exchange(method, url))
            body = bodies['tampered' if '0.5' in url else 'baseline']
            return 200, {}, body

        data = {'url': 'https://example.test/cart?price=50', 'param': 'price'}
        data.update(inputs)
        with patch.object(checks, '_http', fake_http):
            result = checks.check_price_tamper_reflect(self.finding, data,
                                                       self.project)
        return result, seen

    def test_reflected_amount_against_unchanged_total_is_inconclusive(self):
        bodies = {'baseline': json.dumps({'total': 100, 'price': 50}),
                  'tampered': json.dumps({'total': 100, 'price': 0.5})}
        result, seen = self._run(bodies, amount='0.5', total_field='total')
        self.assertEqual(result.verdict, 'inconclusive')
        self.assertIn('stayed unchanged', result.summary)
        self.assertEqual(len(seen), 2)
        self.assertIn('price=0.5', seen[1])
        self.assertIn('price=50', seen[0])

    def test_total_following_the_tampered_amount_needs_independent_confirmation(self):
        bodies = {'baseline': json.dumps({'total': 100, 'price': 50}),
                  'tampered': json.dumps({'total': 0.5, 'price': 0.5})}
        result, _ = self._run(bodies, amount='0.5', total_field='total')
        self.assertEqual(result.verdict, 'inconclusive')
        self.assertIn('declared server total changed', result.summary)

    def test_arbitrary_total_field_content_is_not_echoed_as_numeric_evidence(self):
        for value in ('PRIVATE-ACCOUNT-SECRET', {'secret':'PRIVATE-ACCOUNT-SECRET'}, float('inf'), True):
            bodies={'baseline':json.dumps({'total':value,'price':50}),
                    'tampered':json.dumps({'total':value,'price':0.5})}
            result,_=self._run(bodies,amount='0.5',total_field='total')
            self.assertEqual(result.verdict,'inconclusive')
            self.assertNotIn('PRIVATE-ACCOUNT-SECRET',result.summary+result.evidence)

    def test_reflection_without_total_field_is_inconclusive(self):
        bodies = {'baseline': 'price 50', 'tampered': 'price 0.5'}
        result, _ = self._run(bodies, amount='0.5')
        self.assertEqual(result.verdict, 'inconclusive')
        self.assertIn('supply the JSON field', result.summary)

    def test_no_reflection_is_not_found(self):
        bodies = {'baseline': 'price 50', 'tampered': 'price 50'}
        result, _ = self._run(bodies, amount='0.5', total_field='total')
        self.assertEqual(result.verdict, 'not_found')

    def test_non_numeric_amount_is_refused_before_network(self):
        seen = []
        with patch.object(checks, '_http',
                          side_effect=lambda *a, **k: seen.append(a)):
            result = checks.check_price_tamper_reflect(
                self.finding, {'url': 'https://example.test/cart?price=1',
                               'param': 'price', 'amount': '1; DROP TABLE'},
                self.project)
        self.assertEqual(result.verdict, 'error')
        self.assertEqual(seen, [])

    def test_playbook_is_suggest_only_and_keyword_tagged(self):
        lib = {pb.id: pb for pb in playbook_engine.load_playbooks()}
        pb = lib['price-tamper-reflect']
        self.assertFalse(pb.auto_try)
        self.assertFalse(pb.requires_second_confirmation)
        self.assertIn('price', pb.keywords)
        self.assertIn('price-tamper-reflect', checks.CHECK_FUNCS)
        self.assertIn('price-tamper-reflect', checks.INPUT_SPECS)
