"""A-6 negative twins for generic Bearer middleware and baseline failures."""
from unittest.mock import patch
from app import checks
from test_regressions import ProjectCase


class JWTControlsTests(ProjectCase):
    token='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.c2ln'

    def run_case(self,responses):
        with patch.object(checks,'_base_url',return_value='https://example.test'),patch.object(checks,'_http',side_effect=responses) as request:
            result=checks.check_jwt_alg_none({'hostname':'example.test'},{'token':self.token},self.project)
        self.assertTrue(all(call.kwargs['follow_redirects'] is False for call in request.call_args_list))
        self.assertEqual(request.call_args_list[1].kwargs['headers']['Authorization'],'Bearer '+self.token)
        self.assertNotIn(self.token,result.summary+result.evidence)
        return result,request.call_args_list

    def test_both_unsigned_shapes_and_rejecting_controls_confirm_only_matching_private_body(self):
        result,calls=self.run_case([(401,{},'denied'),(200,{},'private fixture'),(403,{},'bad signature'),(401,{},'denied'),(200,{},'private fixture')])
        self.assertEqual(result.verdict,'confirmed')
        self.assertIn('two-segment',result.summary)
        self.assertEqual(len(calls),5)
        self.assertEqual(calls[3].kwargs['headers']['Authorization'].count('.'),2)
        self.assertEqual(calls[4].kwargs['headers']['Authorization'].count('.'),1)

    def test_any_bearer_soft_fail_is_inconclusive(self):
        result,calls=self.run_case([(401,{},'denied'),(200,{},'login shell'),(200,{},'login shell')])
        self.assertEqual(result.verdict,'inconclusive')
        self.assertEqual(len(calls),3)

    def test_bad_original_status_or_same_denial_body_stops_before_unsigned_probes(self):
        for code,body in [(302,'redirect'),(404,'missing'),(429,'busy'),(500,'error'),(200,'denied'),(200,'')]:
            with self.subTest(code=code,body=body):
                result,calls=self.run_case([(401,{},'denied'),(code,{},body)])
                self.assertEqual(result.verdict,'inconclusive')
                self.assertEqual(len(calls),2)

    def test_only_two_explicit_rejections_produce_not_found(self):
        for tail,expected in [([(401,{},'denied'),(403,{},'denied')],'not_found'), ([(302,{},'login'),(401,{},'denied')],'inconclusive'), ([(500,{},'error')],'inconclusive'), ([(200,{},'different'),(200,{},'different')],'inconclusive')]:
            result,calls=self.run_case([(401,{},'denied'),(200,{},'private'),(401,{},'bad signature')]+tail)
            self.assertEqual(result.verdict,expected)
            self.assertLessEqual(len(calls),5)

    def test_query_transport_keeps_the_same_controls(self):
        responses=[(401,{},'denied'),(200,{},'private fixture'),(403,{},'bad signature'),(401,{},'denied'),(200,{},'private fixture')]
        with patch.object(checks,'_base_url',return_value='https://example.test'),patch.object(checks,'_http',side_effect=responses) as request:
            result=checks.check_jwt_alg_none(
                {'hostname':'example.test'},
                {'token':self.token,'endpoint':'/api/me','location':'query','param':'jwt'},
                self.project)
        self.assertEqual(result.verdict,'confirmed')
        self.assertIn('/api/me?jwt=',request.call_args_list[1].args[1])
        self.assertNotIn('Authorization',request.call_args_list[1].kwargs.get('headers') or {})
        self.assertIn('location=query',result.evidence)

    def test_unknown_transport_is_refused_without_requests(self):
        with patch.object(checks,'_base_url',return_value='https://example.test'),patch.object(checks,'_http') as request:
            result=checks.check_jwt_alg_none(
                {'hostname':'example.test'},
                {'token':self.token,'location':'body'},
                self.project)
        self.assertEqual(result.verdict,'error')
        self.assertFalse(request.called)
