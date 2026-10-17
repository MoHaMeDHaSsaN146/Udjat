"""Policy suite branch controls, cleanup, redaction and bounded execution."""
import json
from unittest.mock import patch
from app import budget,db,policy_suite,runtime,scope
from test_regressions import ProjectCase
from lab_app.policy_lab import policy_server


class PolicyTests(ProjectCase):
    def inputs(self,url,branches=None):
        result={'url':url,'disposable':'on','fixture_contract':'udjat-policy-v1'}
        if branches is not None:
            result['branches']=branches
        return result

    def run_suite(self,inputs):
        prepared=policy_suite.plan(self.project,inputs)
        inputs.update(confirm='on',preview_digest=prepared['digest'])
        with runtime.run_context(self.project,db.create_scan(self.project.db_path)):
            return policy_suite.execute(self.project,inputs)

    def test_every_branch_vulnerable_and_secure_with_cleanup(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        budget.Budget().configure('127.0.0.1',rate=100,burst=100,inflight=2)
        for mode in ('vulnerable','secure'):
            with self.subTest(mode=mode),policy_server(mode) as (url,states,seen):
                result=self.run_suite(self.inputs(url))
                expected='confirmed' if mode=='vulnerable' else 'not_found'
                self.assertEqual(result['verdict'],expected,result)
                self.assertTrue(all(r['verdict']==expected for r in result['evidence']['branches'].values()),result)
                self.assertEqual(states,{})
                self.assertEqual(len(seen),23)
                self.assertEqual(result['evidence']['requests'],23)
                text=json.dumps(result)
                self.assertNotIn('Bearer',text)
                self.assertNotIn('BEGIN PUBLIC KEY',text)
                self.assertNotIn('udjat_canary=',text)

    def test_wildcard_credentials_not_browser_readable(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        with policy_server('wildcard') as (url,states,seen):
            result=self.run_suite(self.inputs(url,['cors']))
            self.assertEqual(result['verdict'],'not_found')

    def test_policy_intersection_report_only_nonce_and_duplicate_directives(self):
        inspect=policy_suite.csp_observation
        self.assertEqual(inspect({'content-security-policy-report-only':"script-src 'none'"})['verdict'],'confirmed')
        self.assertEqual(inspect({'content-security-policy':"script-src 'unsafe-inline', script-src 'none'"})['verdict'],'not_found')
        self.assertEqual(inspect({'content-security-policy':"script-src 'nonce-canary' 'unsafe-inline'"})['verdict'],'not_found')
        self.assertEqual(inspect({'content-security-policy':"script-src 'unsafe-inline'; script-src 'none'"})['verdict'],'confirmed')

    def test_confirmation_scope_disposable_and_invalid_branch_refuse(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        with policy_server() as (url,states,seen):
            with runtime.run_context(self.project),self.assertRaises(PermissionError):
                policy_suite.execute(self.project,self.inputs(url))
            with self.assertRaises(PermissionError):
                policy_suite.plan(self.project,dict(self.inputs(url),disposable=''))
            with self.assertRaises(ValueError):
                policy_suite.plan(self.project,self.inputs(url,['jwt','jwt']))
            self.assertEqual(seen,[])

    def test_cleanup_failure_does_not_claim_complete(self):
        original=policy_suite.http_request
        def request(method,*args,**kwargs):
            if method=='DELETE':
                raise OSError('fixture cleanup unavailable')
            return original(method,*args,**kwargs)
        scope.write_scope(self.root,['127.0.0.1/32'])
        with policy_server() as (url,states,seen),patch.object(policy_suite,'http_request',side_effect=request):
            result=self.run_suite(self.inputs(url,['csp']))
            self.assertEqual(result['verdict'],'inconclusive')
            self.assertFalse(result['evidence']['cleanup_ok'])

    def test_oast_optin_only_adds_callback_request_not_signature_proof(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        budget.Budget().configure('127.0.0.1',rate=100,burst=100,inflight=2)
        with policy_server('secure') as (url,states,seen),patch('app.oast.new_probe',return_value={'callback':'canary.callback.invalid'}) as probe:
            inputs=dict(self.inputs(url,['jwt']),oast_session='fixture-optin')
            result=self.run_suite(inputs)
            probe.assert_called_once()
            self.assertEqual(result['verdict'],'not_found')
            self.assertEqual(len(seen),8)
            self.assertIn('review correlated',result['evidence']['branches']['jwt']['callback'])
            self.assertNotIn('canary.callback.invalid',json.dumps(result))
