"""Race detection acceptance, real parallel sends and atomic budget admission."""
from contextlib import closing
import json
import uuid
from unittest.mock import patch
from app import advanced,budget,race,runtime,scope,db
from test_regressions import ProjectCase
from lab_app.race_lab import race_server


class RaceTests(ProjectCase):
    def inputs(self,url,n=5):
        return {'url':url,'concurrency':str(n),'classification':'single-use-canary','disposable':'on'}

    def test_actual_parallel_invariant_positive_and_controls(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        for mode,expected in [('vulnerable','confirmed'),('secure','not_found'),('slow','not_found')]:
            with self.subTest(mode=mode),race_server(mode) as (url,requests,state,maximum):
                manager=budget.Budget()
                manager.configure('127.0.0.1',rate=100,burst=5,inflight=5)
                inputs=self.inputs(url)
                plan=race.plan(self.project,inputs)
                inputs.update(confirm='on',preview_digest=plan['digest'])
                with runtime.run_context(self.project,db.create_scan(self.project.db_path)):
                    result=race.execute(self.project,inputs)
                self.assertEqual(result['verdict'],expected)
                self.assertEqual(len(requests),18)
                self.assertEqual(result['evidence']['requests'],18)
                self.assertGreaterEqual(maximum(),2)
                self.assertEqual(state,{})
                with closing(manager.connect()) as con:
                    self.assertEqual(con.execute('SELECT COUNT(*) FROM permits').fetchone()[0],0)

    def test_refuses_auth_ambiguous_excess_and_insufficient_budget_before_network(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        with race_server() as (url,requests,_,__):
            with self.assertRaises(ValueError):
                race.plan(self.project,self.inputs(url))  # default shared capacity 2
            budget.Budget().configure('127.0.0.1',rate=100,burst=10,inflight=10)
            for changed in [dict(self.inputs(url),concurrency='11'),dict(self.inputs(url),classification='unknown'),
                            dict(self.inputs(url),disposable=''),self.inputs(url.replace('/canary/','/login/')),
                            dict(self.inputs(url),source_check='otp-rate-limit-check')]:
                with self.assertRaises(ValueError):
                    race.plan(self.project,changed)
            inputs=self.inputs(url)
            with runtime.run_context(self.project),self.assertRaises(PermissionError):
                race.execute(self.project,inputs)
            self.assertEqual(requests,[])

    def test_reservations_are_atomic_one_use_and_respect_circuit(self):
        manager=budget.Budget()
        manager.configure('example.test',rate=100,burst=5,inflight=5)
        with manager.transaction() as con:
            state=manager.state(con,'example.test',manager.clock())
            state['tokens']=5;manager.save(con,'example.test',state)
        tokens=manager.reserve_group('example.test',['profile']*5,max_wait=0)
        token,wait=manager.try_acquire('example.test','other')
        self.assertIsNone(token)
        with self.assertRaises(TimeoutError):
            manager.reserve_group('example.test',['profile']*2,max_wait=0)
        manager.claim_reserved(tokens[0],'example.test','profile')
        with self.assertRaises(PermissionError):
            manager.claim_reserved(tokens[0],'example.test','profile')
        with self.assertRaises(PermissionError):
            manager.claim_reserved(tokens[1],'other.test','profile')
        manager.cancel_reservations(tokens)
        with manager.transaction() as con:
            state=manager.state(con,'example.test',manager.clock());state['retry_at']=manager.clock()+60
            manager.save(con,'example.test',state)
        with self.assertRaises(TimeoutError):
            manager.reserve_group('example.test',['profile']*2,max_wait=0)

    def test_ten_concurrency_stays_below_thirty_and_job_replay_is_not_execution(self):
        scope.write_scope(self.root,['127.0.0.1/32'])
        budget.Budget().configure('127.0.0.1',rate=100,burst=10,inflight=10)
        with race_server('secure') as (url,requests,state,maximum):
            inputs=self.inputs(url,10)
            plan=advanced.preview(self.project,'race',inputs)
            self.assertEqual(plan['count'],28)
            inputs.update(confirm='on',preview_digest=plan['digest'])
            job_id=uuid.uuid4().hex
            result=advanced.run(self.project,'race',inputs,'fixture-operator',job_id)
            self.assertEqual(result['verdict'],'not_found')
            self.assertEqual(len(requests),28)
            advanced.run(self.project,'race',inputs,'fixture-operator',job_id)
            self.assertEqual(len(requests),28)
            with closing(db.get_conn(self.project.db_path)) as con:
                self.assertEqual(con.execute('SELECT COUNT(*) FROM execution_events').fetchone()[0],1)

    def test_web_preview_second_confirmation_and_audit(self):
        from fastapi.testclient import TestClient
        from app import web
        scope.write_scope(self.root,['127.0.0.1/32'])
        budget.Budget().configure('127.0.0.1',rate=100,burst=5,inflight=5)
        with race_server('vulnerable') as (url,requests,state,maximum),patch.object(web,'get_project_or_404',return_value=self.project):
            client=TestClient(web.app,base_url='http://localhost',client=('127.0.0.1',50000))
            inputs=self.inputs(url)
            page=client.post('/projects/fixture/advanced',data={'kind':'race','inputs':json.dumps(inputs)})
            self.assertEqual(page.status_code,200)
            self.assertIn('Review race plan',page.text)
            self.assertEqual(requests,[])
            plan=advanced.preview(self.project,'race',inputs)
            response=client.post('/projects/fixture/advanced',data={'kind':'race','inputs':json.dumps(inputs),
                'confirm':'on','preview_digest':plan['digest'],'job_id':uuid.uuid4().hex,'approved_by':'fixture'})
            self.assertEqual(response.status_code,200)
            rows=advanced.history(self.project)
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]['status'],'done')
            self.assertEqual(json.loads(rows[0]['result'])['verdict'],'confirmed')
            self.assertEqual(len(db.query_findings(self.project.db_path)),1)
