"""Bounded framing checks: inert controls, admission, isolation and honest coverage."""
from contextlib import closing
from unittest.mock import patch
from app import budget,desync,raw_http,runtime,scope
from test_regressions import ProjectCase
from lab_app.desync_lab import desync_server


class DesyncTests(ProjectCase):
    def inputs(self,url,classification='CL.TE'):
        return {'url':url,'classification':classification,'isolated':'on','fixture_contract':'udjat-framing-v1'}

    def run_check(self,inputs):
        prepared = desync.plan(self.project,inputs)
        inputs.update(confirm='on',preview_digest=prepared['digest'])
        with runtime.run_context(self.project):
            return desync.execute(self.project,inputs)

    def test_four_classifications_positive_secure_and_latency_controls(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        budget.Budget().configure('127.0.0.1',rate=100,burst=100,inflight=2)
        for classification in desync.CLASSIFICATIONS:
            for mode in ('vulnerable','secure','slow'):
                with self.subTest(classification=classification,mode=mode),desync_server(classification,mode) as (url,seen):
                    result = self.run_check(self.inputs(url,classification))
                    self.assertEqual(result['verdict'],'confirmed' if mode=='vulnerable' else 'not_found',result)
                    self.assertEqual(len(seen),6)
                    self.assertEqual(len({row['peer'] for row in seen}),6)
                    if classification!='H2-downgrade':
                        self.assertTrue(all(row['headers']['connection']=='close' for row in seen))
                    self.assertTrue(all(b'HTTP/' not in row['body'] for row in seen))

    def test_new_framing_classes_carry_the_duplicate_or_the_extension(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        budget.Budget().configure('127.0.0.1',rate=100,burst=100,inflight=2)
        cases = (
            ('CL.CL', lambda row: sum(1 for key,_ in row['lines']
                                      if key=='content-length')==2),
            ('TE.TE', lambda row: sum(1 for key,_ in row['lines']
                                      if key=='transfer-encoding')==2),
            ('TE.CL-ext', lambda row: row['body'].startswith(b'6;ext=1')),
        )
        for classification, shape in cases:
            with self.subTest(classification=classification), \
                    desync_server(classification,'vulnerable') as (url,seen):
                result = self.run_check(self.inputs(url,classification))
                self.assertEqual(result['verdict'],'confirmed',result)
                probe = [row for row in seen if row['phase']=='probe'][0]
                self.assertTrue(shape(probe),probe)

    def test_confirmation_scope_and_isolation_refuse_before_socket(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        with desync_server() as (url,seen),patch.object(raw_http.socket,'create_connection') as connect:
            inputs = self.inputs(url)
            with runtime.run_context(self.project),self.assertRaises(PermissionError):
                desync.execute(self.project,inputs)
            with self.assertRaises(PermissionError):
                desync.plan(self.project,dict(inputs,isolated=''))
            with self.assertRaises(PermissionError):
                desync.plan(self.project,self.inputs('http://foreign.test/udjat-desync/x'))
            scope.write_scope(self.root,['example.test'])
            with self.assertRaises(PermissionError):
                desync.plan(self.project,self.inputs('http://example.test/udjat-desync/x'))
            connect.assert_not_called()

    def test_disturbance_and_missing_oracle_are_inconclusive(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        for mode in ('disturbed','no-evidence'):
            with desync_server(mode=mode) as (url,seen):
                result = self.run_check(self.inputs(url))
                self.assertEqual(result['verdict'],'inconclusive')
                self.assertEqual(len(seen),1)

    def test_raw_cap_scope_timeout_and_circuit_release(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        with runtime.run_context(self.project) as ctx,patch.object(raw_http.socket,'create_connection') as connect:
            ctx.update(request_cap=12,request_count=12)
            with self.assertRaises(PermissionError):
                raw_http.exchange('http://127.0.0.1/udjat-desync/x',{'Content-Length':'0'},b'')
            connect.assert_not_called()
            ctx['request_count']=0
            connect.side_effect=TimeoutError('fixture timeout')
            with self.assertRaises(TimeoutError):
                raw_http.exchange('http://127.0.0.1/udjat-desync/x',{'Content-Length':'0'},b'')
            manager=budget.Budget()
            with closing(manager.connect()) as con:
                self.assertEqual(con.execute('SELECT COUNT(*) FROM permits').fetchone()[0],0)
            with manager.transaction() as con:
                state=manager.state(con,'127.0.0.1',manager.clock())
                state['retry_at']=manager.clock()+60
                manager.save(con,'127.0.0.1',state)
            connect.reset_mock()
            with self.assertRaises(TimeoutError):
                raw_http.exchange('http://127.0.0.1/udjat-desync/x',{'Content-Length':'0'},b'')
            connect.assert_not_called()
