"""Evidence acceptance: secrets before disk, immutable hashes, retention and failure modes."""
from contextlib import closing
from datetime import datetime,timedelta,timezone
import hashlib
import json
from pathlib import Path
from unittest.mock import patch
from app import db,evidence_store as evidence,runtime,scope,services
from test_regressions import ProjectCase


class EvidenceTests(ProjectCase):
    def test_redaction_before_blob_manifest_and_index_known_secret(self):
        secret='CANARY-SECRET-28901'
        raw=json.dumps({'password':secret,'nested':[{'access_token':secret}],'message':'Bearer '+secret,'echo':secret,'public':'searchable apple'}).encode()
        result=evidence.save(self.project,raw,'application/json',secrets=[secret])
        metadata,text=evidence.read(self.project,result['id'])
        self.assertNotIn(secret,text)
        self.assertEqual(metadata['hash'],hashlib.sha256(text.encode()).hexdigest())
        for path in (self.root/'evidence').rglob('*'):
            if path.is_file():
                self.assertNotIn(secret.encode(),path.read_bytes(),str(path))
        self.assertEqual(len(evidence.search(self.project,'apple')['results']),1)
        self.assertEqual(evidence.search(self.project,'"'+secret+'"')['results'],[])

    def test_dedup_integrity_and_project_identifiers(self):
        one=evidence.save(self.project,b'public text','text/plain')
        two=evidence.save(self.project,b'public text','text/plain')
        self.assertNotEqual(one['id'],two['id'])
        self.assertEqual(one['hash'],two['hash'])
        self.assertEqual(len(list((self.root/'evidence'/'blobs').iterdir())),1)
        with self.assertRaises(evidence.EvidenceError):
            evidence.save(self.project,b'text','text/plain',service_id=999)
        evidence.blob_path(self.project,one['hash']).write_bytes(b'corrupted')
        with self.assertRaises(evidence.EvidenceError):
            evidence.read(self.project,one['id'])

    def test_binary_huge_unparseable_and_html_masked_fully(self):
        for body,kind in [(b'\xffSECRET','text/plain'),(b'{secret: broken}','application/json'),
                          (b'<input value="SECRET">','text/html'),(b'SECRET'*200000,'text/plain')]:
            result=evidence.save(self.project,body,kind)
            _,text=evidence.read(self.project,result['id'])
            self.assertTrue(text.startswith('[BODY OMITTED'),text)
            self.assertNotIn('SECRET',text)

    def test_quota_and_disk_full_fail_explicitly(self):
        evidence.configure(self.project,True,quota=5)
        with self.assertRaises(evidence.EvidenceError):
            evidence.save(self.project,b'longer than quota','text/plain')
        evidence.configure(self.project,True)
        original=Path.open
        def fail(path,*args,**kwargs):
            if args and args[0]=='xb':
                raise OSError(28,'No space left on device')
            return original(path,*args,**kwargs)
        with patch.object(Path,'open',fail),self.assertRaises(evidence.EvidenceError):
            evidence.save(self.project,b'public','text/plain')
        self.assertEqual(evidence.list_evidence(self.project),[])

    def test_no_fts_still_readable_and_search_unavailable(self):
        with patch.object(evidence,'enable_fts',return_value=False):
            result=evidence.save(self.project,b'visible without search','text/plain')
            self.assertIn('visible',evidence.read(self.project,result['id'])[1])
            self.assertFalse(evidence.search(self.project,'visible')['available'])
        self.assertEqual(len(evidence.search(self.project,'visible')['results']),1)

    def test_retention_updates_index_and_preserves_pins_and_retests(self):
        evidence.configure(self.project,True,retention_days=1)
        normal=evidence.save(self.project,b'old apple','text/plain')
        pinned=evidence.save(self.project,b'pinned banana','text/plain',protected=True)
        future=datetime.now(timezone.utc)+timedelta(days=3)
        scan=db.create_scan(self.project.db_path)
        host=db.upsert_host(self.project.db_path,'example.test',self.project.root_target,scan)
        finding=db.add_finding(self.project.db_path,scan,host,None,'INFO','canary','canary',None)
        with closing(db.get_conn(self.project.db_path)) as con,con:
            con.execute("INSERT INTO retests(finding_id,playbook_id,status,created_at) VALUES(?,?,'planned',?)",(finding,'fixture',datetime.now(timezone.utc).isoformat()))
        self.assertEqual(evidence.retain(self.project,future)['deleted'],0)
        with closing(db.get_conn(self.project.db_path)) as con,con:
            con.execute("UPDATE retests SET status='passed'")
        self.assertEqual(evidence.retain(self.project,future)['deleted'],1)
        self.assertEqual(evidence.search(self.project,'apple')['results'],[])
        self.assertEqual(evidence.read(self.project,pinned['id'])[1],'pinned banana')
        self.assertFalse(evidence.blob_path(self.project,normal['hash']).exists())

    def test_capture_redacts_session_and_records_storage_failure(self):
        evidence.configure(self.project,True)
        scan=db.create_scan(self.project.db_path)
        host=db.upsert_host(self.project.db_path,'example.test',self.project.root_target,scan)
        service=services.ensure_service(self.project.db_path,host,'https://example.test/')
        with runtime.run_context(self.project,scan) as ctx:
            evidence.capture(ctx,'https://example.test/',{'Cookie':'sid=CANARYVALUE'},
                {'Content-Type':'text/plain'},b'echo CANARYVALUE')
            self.assertEqual(len(ctx['evidence_ids']),1)
            row,text=evidence.read(self.project,ctx['evidence_ids'][0])
            self.assertNotIn('CANARYVALUE',text)
            self.assertEqual(row['service_id'],service)
            with patch.object(evidence,'save',side_effect=evidence.EvidenceError('fixture disk full')):
                evidence.capture(ctx,'https://example.test/',{}, {},b'public')
            self.assertEqual(ctx['evidence_coverage'],['capture incomplete'])

    def test_other_project_cannot_read_evidence_id(self):
        from app.models import Project
        result=evidence.save(self.project,b'project one','text/plain')
        other_root=self.root/'other'
        other_root.mkdir()
        other=Project('other','example.test',other_root,other_root/'project.db',other_root/'.scope')
        db.init_project_db(other.db_path)
        with self.assertRaises(evidence.EvidenceError):
            evidence.read(other,result['id'])

    def test_capture_during_parallel_reviewed_job_uses_separate_store_lock(self):
        import uuid
        from app import advanced,budget
        from lab_app.race_lab import race_server
        scope.write_scope(self.root,['127.0.0.1/32'])
        budget.Budget().configure('127.0.0.1',rate=100,burst=5,inflight=5)
        evidence.configure(self.project,True)
        with race_server('secure') as (url,seen,state,maximum):
            inputs={'url':url,'concurrency':'5','classification':'single-use-canary','disposable':'on'}
            prepared=advanced.preview(self.project,'race',inputs)
            inputs.update(confirm='on',preview_digest=prepared['digest'])
            result=advanced.run(self.project,'race',inputs,'fixture',uuid.uuid4().hex)
            self.assertEqual(result['verdict'],'not_found')
            self.assertEqual(len(evidence.list_evidence(self.project)),18)
            self.assertGreaterEqual(maximum(),2)

    def test_transport_capture_optin_and_web_search_escaped(self):
        from fastapi.testclient import TestClient
        from app import web,checks
        from lab_app.policy_lab import policy_server
        scope.write_scope(self.root,['127.0.0.1/32'])
        evidence.configure(self.project,True)
        with policy_server('secure') as (url,states,seen),runtime.run_context(self.project,db.create_scan(self.project.db_path)) as ctx:
            checks._http('GET',url.replace('{namespace}','public')+'/missing',follow_redirects=False)
            self.assertEqual(len(ctx['evidence_ids']),1)
        saved=evidence.save(self.project,b'<script>alert(1)</script> searchapple','text/plain')
        with patch.object(web,'get_project_or_404',return_value=self.project):
            client=TestClient(web.app,base_url='http://localhost',client=('127.0.0.1',50000))
            page=client.get('/projects/fixture/evidence',params={'q':'searchapple'})
            self.assertEqual(page.status_code,200)
            self.assertIn(str(saved['id']),page.text)
            page=client.get('/projects/fixture/evidence/'+str(saved['id']))
            self.assertIn('&lt;script&gt;',page.text)
            self.assertNotIn('<script>alert(1)</script>',page.text)


    def test_duplicate_set_cookie_values_redacted_before_disk(self):
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        import threading
        from app import checks
        scope.write_scope(self.root,['127.0.0.1/32'])
        evidence.configure(self.project,True)
        first,second='FIRST-CANARY-SECRET','SECOND-CANARY-SECRET'
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def do_GET(self):
                body=(first+' '+second).encode()
                self.send_response(200)
                self.send_header('Set-Cookie','sid='+first+'; HttpOnly')
                self.send_header('Set-Cookie','other='+second+'; Secure')
                self.send_header('Content-Type','text/plain')
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                with runtime.run_context(self.project,db.create_scan(self.project.db_path)) as ctx:
                    checks._http('GET',f'http://127.0.0.1:{server.server_port}/',follow_redirects=False)
                    _,text=evidence.read(self.project,ctx['evidence_ids'][0])
                    self.assertNotIn(first,text)
                    self.assertNotIn(second,text)
            finally:
                server.shutdown()
                thread.join()
