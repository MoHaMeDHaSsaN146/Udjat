"""Real loopback authorization matrix, denial controls and pre-send refusals."""
import json
from unittest.mock import patch
from app import authz, scope, runtime, budget, checks, db
from test_regressions import ProjectCase
from lab_app import authz_server


def matrix_inputs(base, variant='horizontal'):
    sessions = {'A': {'role': 'admin' if variant == 'vertical' else 'user', 'tenant': 'one', 'user_id': 'alice'},
                'B': {'role': 'user', 'tenant': 'two' if variant == 'tenant' else 'one', 'user_id': 'bob'}}
    objects = [{'url': base + path, 'owner': 'A', 'allowed_sessions': ['A'],
                'canary': 'fixture-canary-' + str(i), 'owner_field': 'owner', 'tenant_field': 'tenant',
                'canary_field': 'canary', 'negative_control': bool(i)}
               for i, path in enumerate(('/object/1', '/control/2'))]
    objects.append(dict(objects[1],url=base+'/control/b',owner='B',allowed_sessions=['B'],canary='fixture-canary-2'))
    return {'matrix': json.dumps({'sessions': sessions, 'objects': objects}),
            'cookie_a': 'session=alice', 'cookie_b': 'session=bob', 'confirm': 'on'}


class AuthorizationTests(ProjectCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ['127.0.0.1'])
        self.assertTrue(checks.needs_second_confirmation('authorization-matrix'))
        budget.Budget().configure('127.0.0.1', rate=100, burst=2)

    def test_horizontal_vertical_tenant_anonymous_and_secure(self):
        from pathlib import Path
        truth=json.loads((Path(__file__).parent/'lab_app/authz_ground_truth.json').read_text())
        for case in truth['fixtures']:
            scenario,expected=case['scenario'],case['expected_verdict']
            with self.subTest(scenario=scenario), authz_server(scenario) as (base, visits):
                inputs=matrix_inputs(base,scenario)
                data=json.loads(inputs['matrix'])
                data['objects'][0].update(method='POST', read_only=True)
                inputs['matrix']=json.dumps(data)
                inputs['preview_digest']=authz.plan(self.project,inputs)['digest']
                with runtime.run_context(self.project):
                    result=authz.execute({},inputs,self.project)
                self.assertEqual(result.verdict,expected)
                self.assertEqual(len(visits),9)
                self.assertEqual(json.loads(result.evidence)['requests'],9)
                self.assertNotIn('fixture-canary-',result.evidence)
                self.assertEqual(visits, ['A','B','anonymous']*3)

    def test_missing_confirmation_stale_preview_and_scope_refuse_before_network(self):
        with authz_server() as (base,visits):
            inputs=matrix_inputs(base)
            inputs['preview_digest']=authz.plan(self.project,inputs)['digest']
            with runtime.run_context(self.project):
                for key,value in [('confirm',''),('preview_digest','wrong'),('cookie_b','session=new')]:
                    changed=dict(inputs,**{key:value})
                    with self.assertRaises(ValueError):
                        authz.execute({},changed,self.project)
            scope.write_scope(self.root,['example.test'])
            with self.assertRaises(PermissionError):
                authz.plan(self.project,inputs)
            self.assertEqual(visits,[])

    def test_matrix_cap_and_identity_validation(self):
        inputs=matrix_inputs('http://127.0.0.1:1234')
        original=json.loads(inputs['matrix'])
        cases=[]
        data=json.loads(inputs['matrix']);data['objects']*=11;cases.append(data)
        data=json.loads(inputs['matrix']);data['objects'][1]['url']='http://127.0.0.1:1235/control';cases.append(data)
        data=json.loads(inputs['matrix']);data['objects'][1]['negative_control']=False;data['objects'][2]['negative_control']=False;cases.append(data)
        data=json.loads(inputs['matrix']);data['sessions']['B']=data['sessions']['A'];cases.append(data)
        for data in cases:
            with self.assertRaises(ValueError):
                authz.plan(self.project,dict(inputs,matrix=json.dumps(data)))
        self.assertEqual(len(original['objects']),3)

    def test_known_id_mutations_and_exact_cap(self):
        from urllib.parse import parse_qs,urlsplit
        cases=[('decimal','10','11',['10','11']),('base64','YWxpY2U=','bob',['alice','bob']),
               ('hex','616c696365','bob',['alice','bob']),
               ('uuid','00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000002',
                ['00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000002'])]
        for encoding,original,value,known in cases:
            mutation={'parameter':'id','encoding':encoding,'value':value,'known_values':known}
            url=authz.mutate_known_id('http://127.0.0.1/item?id='+original+'&keep=one&keep=two',mutation)
            self.assertEqual(parse_qs(urlsplit(url).query)['keep'],['one','two'])
            self.assertNotEqual(parse_qs(urlsplit(url).query)['id'],[original])
            with self.assertRaises(ValueError):
                authz.mutate_known_id('http://127.0.0.1/item?id='+original,dict(mutation,value='unknown'))
        with self.assertRaises(ValueError):
            authz.mutate_known_id('http://127.0.0.1/item?id=10',{'parameter':'id','encoding':'decimal','value':'12','known_values':['10','12']})
        inputs=matrix_inputs('http://127.0.0.1:1234')
        data=json.loads(inputs['matrix'])
        while len(data['objects'])<20:
            index=len(data['objects'])
            data['objects'].append(dict(data['objects'][0],url=f'http://127.0.0.1:1234/object/{index}',canary=f'unique-canary-{index}'))
        self.assertEqual(authz.plan(self.project,dict(inputs,matrix=json.dumps(data)))['count'],60)

    def test_transport_cap_and_redirect_do_not_leak_sessions(self):
        with authz_server('redirect') as (base,visits):
            with runtime.run_context(self.project) as ctx:
                ctx['request_cap']=1
                checks._http('GET',base+'/object/1',headers={'Cookie':'session=alice'},follow_redirects=False)
                with self.assertRaises(PermissionError):
                    checks._http('GET',base+'/control/2')
            self.assertEqual(visits,['A'])

    def test_declared_method_is_preview_bound(self):
        # A-33: an operator-declared method only exists inside the digest-
        # bound matrix and applies to every session row of that object.
        inputs = matrix_inputs('http://127.0.0.1:1234')
        data = json.loads(inputs['matrix'])
        data['objects'][0]['method'] = 'POST'
        with self.assertRaisesRegex(ValueError, 'read_only'):
            authz.plan(self.project, dict(inputs, matrix=json.dumps(data)))
        data['objects'][0]['read_only'] = True
        declared = dict(inputs, matrix=json.dumps(data))
        plan_get = authz.plan(self.project, inputs)
        plan_post = authz.plan(self.project, declared)
        self.assertNotEqual(plan_get['digest'], plan_post['digest'])
        posted = [r for r in plan_post['requests'] if r['object'] == 0]
        self.assertEqual({r['method'] for r in posted}, {'POST'})
        self.assertEqual({r['method'] for r in plan_post['requests']
                          if r['object'] != 0}, {'GET'})
        data['objects'][0]['method'] = 'DELETE'
        with self.assertRaises(ValueError):
            authz.plan(self.project, dict(inputs, matrix=json.dumps(data)))

    def test_evidence_carries_the_observed_row_matrix(self):
        with authz_server('horizontal') as (base, _visits):
            inputs = matrix_inputs(base)
            inputs['preview_digest'] = authz.plan(self.project, inputs)['digest']
            with runtime.run_context(self.project):
                result = authz.execute({}, inputs, self.project)
        evidence = json.loads(result.evidence)
        self.assertEqual(len(evidence['rows']), 9)
        row = evidence['rows'][0]
        self.assertEqual(set(row), {'object', 'session', 'method',
                                    'expected', 'status', 'matches'})
        self.assertTrue(all(r['method'] == 'GET' for r in evidence['rows']))
        self.assertNotIn('fixture-canary-', result.evidence)

    def test_dead_cookie_is_named_in_the_inconclusive_summary(self):
        # A-13: a 200 login page for the owned-object baseline means the
        # session is dead — the summary must say so instead of leaving the
        # operator with a bare inconclusive.
        with authz_server('login') as (base, _visits):
            inputs = matrix_inputs(base)
            inputs['preview_digest'] = authz.plan(self.project, inputs)['digest']
            with runtime.run_context(self.project):
                result = authz.execute({}, inputs, self.project)
        self.assertEqual(result.verdict, 'inconclusive')
        self.assertIn('cookie may be expired or rotated', result.summary)
        self.assertIn('session(s) A, B', result.summary)
        failures = json.loads(result.evidence)['baseline_failures']
        self.assertEqual({f['session'] for f in failures}, {'A', 'B'})

    def test_web_preview_is_separate_and_execution_is_audited(self):
        from fastapi.testclient import TestClient
        from app import web
        with authz_server('secure') as (base,visits):
            sid=db.create_scan(self.project.db_path)
            hid=db.upsert_host(self.project.db_path,'127.0.0.1','127.0.0.1',sid)
            fid=db.add_finding(self.project.db_path,sid,hid,None,'AUTHZ','endpoint','fixture','{}')
            mid=db.add_match(self.project.db_path,fid,'authorization-matrix','suggested')
            inputs=matrix_inputs(base)
            with patch.object(web,'get_project_or_404',return_value=self.project):
                client=TestClient(web.app,base_url='http://localhost',client=('127.0.0.1',50000))
                response=client.post(f'/projects/fixture/suggestions/{mid}/approve',data=inputs)
                self.assertEqual(response.status_code,200)
                self.assertIn('Review authorization matrix',response.text)
                self.assertEqual(response.headers['cache-control'],'no-store')
                self.assertIn('<th>Method</th>',response.text)
                self.assertEqual(visits,[])
                inputs['preview_digest']=authz.plan(self.project,inputs)['digest']
                response=client.post(f'/projects/fixture/suggestions/{mid}/approve',data=inputs)
                self.assertEqual(response.status_code,200)
                self.assertEqual(len(visits),9)
            saved=db.get_match(self.project.db_path,mid)
            self.assertEqual(saved['status'],'executed')
            self.assertNotIn('session=alice',saved['result'])
