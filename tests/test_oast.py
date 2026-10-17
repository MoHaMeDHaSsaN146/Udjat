"""OAST protocol interoperability fixture, consent, privacy and correlation."""
from contextlib import closing
from datetime import datetime,timezone
import json
from pathlib import Path
import time
from unittest.mock import patch
from app import oast,db,scope,services,budget
from app.models import Project
from test_regressions import ProjectCase
from lab_app import oast_server


class OASTTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan=db.create_scan(self.project.db_path)
        self.host=db.upsert_host(self.project.db_path,'example.test','example.test',self.scan)
        self.service=services.ensure_service(self.project.db_path,self.host,'https://example.test/')
        budget.Budget().configure('127.0.0.1',rate=100,burst=2)

    def tearDown(self):
        oast.revoke(self.project)
        super().tearDown()

    def prepare(self,base):
        oast.configure(self.project,base,'oast.fixture.test',True)
        session=oast.register(self.project,'provider-secret')
        probe=oast.new_probe(self.project,session,self.scan,self.service,'fixture','canary-1','https://example.test/item?token=target-secret')
        event={'unique-id':probe['token'],'protocol':'dns','timestamp':datetime.now(timezone.utc).isoformat(),
               'raw-request':'Cookie: target-secret','raw-response':'private data','remote-address':'10.10.10.10','full-id':'secret.example.test'}
        return session,probe,event

    def test_real_encrypted_poll_metadata_only_and_duplicate(self):
        with oast_server() as (base,records,queue):
            session,probe,event=self.prepare(base)
            queue.extend([event,event])
            result=oast.poll(self.project,session)
            self.assertEqual(result['events'],['accepted','duplicate'])
            findings=db.query_findings(self.project.db_path)
            self.assertEqual(len(findings),1)
            saved=json.dumps(findings)
            for secret in ('target-secret','provider-secret','10.10.10.10','private data','secret.example.test'):
                self.assertNotIn(secret,saved)
            sent=json.dumps(records)
            self.assertNotIn('example.test',sent)
            self.assertNotIn('target-secret',sent)
            self.assertEqual(set(records[0]['payload']),{'public-key','secret-key','correlation-id'})
            self.assertEqual(set(records[1]['params']),{'id','secret'})
            self.assertIn('not proof',findings[0]['raw_json'])
            self.assertEqual(oast.close(self.project,session),'closed')
            self.assertEqual(records[-1]['path'],'/deregister')

    def test_uniqueness_ttl_replay_unmatched_and_cross_project(self):
        with oast_server() as (base,records,queue):
            session,probe,event=self.prepare(base)
            tokens={probe['token']}
            for n in range(20):
                tokens.add(oast.new_probe(self.project,session,self.scan,self.service,'fixture',str(n),'https://example.test/item')['token'])
            self.assertEqual(len(tokens),21)
            self.assertEqual(oast.consume(self.project,session,event,now=probe['expires']+1),'expired')
            old=dict(event,timestamp='2000-01-01T00:00:00+00:00')
            self.assertEqual(oast.consume(self.project,session,old),'replayed-or-invalid-time')
            self.assertEqual(oast.consume(self.project,session,dict(event,**{'unique-id':'a'*33})),'unmatched')
            otherdir=self.root/'other';otherdir.mkdir()
            other=Project('other','example.test',otherdir,otherdir/'project.db',otherdir/'.scope')
            db.init_project_db(other.db_path);scope.write_scope(otherdir,['example.test'])
            oast.configure(other,base,'oast.fixture.test',True)
            with self.assertRaises(ValueError):
                oast.consume(other,session,event)

    def test_consent_scope_revocation_and_timeout_are_explicit(self):
        with oast_server() as (base,records,queue):
            with self.assertRaises(PermissionError):
                oast.configure(self.project,base,'oast.fixture.test',False)
            with self.assertRaises(PermissionError):
                oast.register(self.project)
            self.assertEqual(records,[])
            session,probe,event=self.prepare(base)
            client,_=oast.active_client(self.project,session)
            with patch.object(client,'poll',side_effect=TimeoutError()):
                self.assertEqual(oast.poll(self.project,session)['verdict'],'inconclusive')
            scope.write_scope(self.root,['different.test'])
            count=len(records)
            with self.assertRaises(PermissionError):
                oast.poll(self.project,session)
            self.assertEqual(len(records),count)
            self.assertEqual(oast.consume(self.project,session,event),'scope-revoked')
            oast.revoke(self.project)
            with self.assertRaises(PermissionError):
                oast.new_probe(self.project,session,self.scan,self.service,'fixture','new','https://example.test/')
            self.assertEqual(records[-1]['path'],'/deregister')

    def test_public_http_and_unknown_service_refused(self):
        with self.assertRaises(ValueError):
            oast.configure(self.project,'http://oast.example.test','oast.example.test',True)
        with oast_server() as (base,records,queue):
            session,_,_=self.prepare(base)
            with self.assertRaises(ValueError):
                oast.new_probe(self.project,session,self.scan,self.service,'fixture','p','http://example.test/')

    def test_web_controls_consent_registration_and_revoke(self):
        from fastapi.testclient import TestClient
        from app import web
        with oast_server() as (base,records,queue), patch.object(web,'get_project_or_404',return_value=self.project):
            client=TestClient(web.app,base_url='http://localhost',client=('127.0.0.1',50000))
            page=client.get('/projects/fixture/oast')
            self.assertEqual(page.status_code,200)
            self.assertIn('outbound traffic',page.text)
            denied=client.post('/projects/fixture/oast',data={'action':'register'})
            self.assertEqual(denied.status_code,400)
            response=client.post('/projects/fixture/oast',data={'action':'configure','server':base,'domain':'oast.fixture.test','consent':'on'})
            self.assertEqual(response.status_code,200)
            response=client.post('/projects/fixture/oast',data={'action':'register','token':'provider-secret'})
            self.assertEqual(response.status_code,200)
            sid=response.json()['session_id']
            response=client.post('/projects/fixture/oast',data={'action':'probe','session_id':sid,'scan_id':self.scan,'service_id':self.service,'target':'https://example.test/item','check_id':'fixture','payload_id':'canary'})
            self.assertEqual(response.status_code,200)
            self.assertTrue(response.json()['callback'].endswith('.oast.fixture.test'))
            response=client.post('/projects/fixture/oast',data={'action':'revoke'})
            self.assertEqual(response.status_code,200)
            self.assertEqual(records[-1]['path'],'/deregister')
