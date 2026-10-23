"""Local HTTP, persistence, evidence and lifecycle regression tests; no remote traffic."""
import json
import os
import socket
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from test_regressions import ProjectCase
from app import db, evidence, runtime, scan, scope
from app.collectors import broken_links_check, crawler
from app.fuzzer import runner


class IntegrationTests(ProjectCase):
    def test_http_redirect_blocked_before_request(self):
        visited = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                visited.append(self.path)
                self.send_response(302)
                self.send_header('Location', f'http://localhost:{self.server.server_port}/outside')
                self.end_headers()
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with runtime.run_context(self.project, scope_lines=['=127.0.0.1']):
                with self.assertRaises(PermissionError):
                    scope.urlopen(f'http://127.0.0.1:{server.server_port}/', timeout=2)
            self.assertEqual(visited, ['/'])
        finally:
            server.shutdown()
            thread.join(2)
            server.server_close()

    def test_fallback_crawls_nested_pages_and_sitemap(self):
        pages = {
            'https://example.test/': '<a href="/first">first</a><a href="http://foreign.test/no">no</a>',
            'https://example.test/first': '<a href="/second?x=1">second</a>',
            'https://example.test/sitemap.xml': '<urlset><url><loc>https://example.test/map</loc></url></urlset>',
        }
        with runtime.run_context(self.project), patch.object(crawler, '_fetch_text', side_effect=lambda u, **kw: pages.get(u,'')), patch.object(runner.RateLimiter, 'wait'):
            pairs = crawler._python('example.test', self.project)
        self.assertIn(('example.test', 'https://example.test:443/second?x=1'), pairs)
        self.assertIn(('example.test', 'https://example.test:443/map'), pairs)
        self.assertFalse(any(h == 'foreign.test' for h,p in pairs))

    def test_dns_transient_is_inconclusive(self):
        with patch.object(broken_links_check, 'budget_dns_call', side_effect=socket.gaierror(socket.EAI_AGAIN, 'temporary')):
            self.assertIsNone(broken_links_check._resolves('example.test'))

    def test_directory_fuzz_merges_with_crawler(self):
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, 'example.test', 'example.test', sid)
        eid = db.add_endpoint(self.project.db_path, hid, '/admin', sid, source='katana', method='GET', url='https://example.test/admin')
        db.add_finding(self.project.db_path,sid,hid,eid,'INFO','endpoint','example.test/admin','{"sources":["katana"]}')
        job = {'id':1,'target':'https://example.test/FUZZ','lists1':'["dirs/dirs.txt"]','lists2':'[]','mode':'single'}
        hits = [{'url':'https://example.test/admin','status':200,'length':42}]*2
        with runtime.run_context(self.project, sid), patch('app.playbook_engine.match_all', return_value=[]):
            runner._record_hits(self.project,job,hits,'ffuf')
        self.assertEqual(db.count_table(self.project.db_path,'endpoints'),1)
        self.assertEqual(db.count_table(self.project.db_path,'findings'),1)
        row = db.query_findings(self.project.db_path)[0]
        self.assertIn('ffuf', json.loads(row['raw_json'])['sources'])

    def test_standalone_fuzz_gets_own_scan(self):
        previous = db.create_scan(self.project.db_path)
        job = {'id':1,'target':'https://example.test/FUZZ','status':'running'}
        observed=[]
        def execute(*args):
            observed.append(runtime.current.get()['scan_id'])
            return {'status':'done','hits':0}
        with patch.object(db,'get_fuzz_job',return_value=job), patch.object(runner,'_run_job',side_effect=execute):
            runner.run_job(self.project,1)
        self.assertNotEqual(previous, observed[0])
        self.assertEqual(db.get_scan(self.project.db_path,observed[0])['status'],'done')

    def test_rejected_fuzz_execution_marks_failure(self):
        job={'id':1,'target':'https://foreign.test/FUZZ','status':'running'}
        with patch.object(db,'get_fuzz_job',return_value=job), patch.object(db,'finish_fuzz_job') as finish, patch.object(runner,'_run_job') as execute:
            result=runner.run_job(self.project,1)
        self.assertEqual(result['status'],'failed')
        finish.assert_called_once()
        execute.assert_not_called()

    def test_repeat_suggestion_preserves_approval(self):
        sid=db.create_scan(self.project.db_path)
        hid=db.upsert_host(self.project.db_path,'example.test','example.test',sid)
        fid=db.add_finding(self.project.db_path,sid,hid,None,'INFO','test','value','{}')
        first=db.add_match(self.project.db_path,fid,'fixture','approved')
        second=db.add_match(self.project.db_path,fid,'fixture','suggested')
        self.assertEqual(first,second)
        self.assertEqual(db.list_matches(self.project.db_path)[0]['status'],'approved')

    def test_resume_restores_original_plan(self):
        from app import playbook_engine
        from app.watchlist import store
        attempts=[]
        def collect(*args):
            attempts.append(runtime.current.get()['scope'])
            if len(attempts)==1:
                raise RuntimeError('interrupted')
            return []
        with patch.dict(scan.COLLECTORS, {'fixture':collect}, clear=True), patch.dict(scan.COLLECTOR_DEPS, {'fixture':set()}, clear=True), patch.object(playbook_engine,'match_and_record',return_value=[]), patch.object(store,'upsert_project_tech',return_value=0):
            sid=scan.run_scan(self.project,['fixture'],include_subdomains=False)
            self.assertEqual(db.get_scan(self.project.db_path,sid)['status'],'partial')
            scan.run_scan(self.project,scan_id=sid)
            self.assertEqual(db.get_scan(self.project.db_path,sid)['status'],'done')
            scan.run_scan(self.project,scan_id=sid)
            self.assertEqual(len(attempts),2)
            scope.write_scope(self.root,['*'])
            with self.assertRaisesRegex(ValueError,'scope changed'):
                scan.run_scan(self.project,scan_id=sid)

    def test_project_lock_is_reentrant_and_serializes_threads(self):
        lock=runtime.project_lock(self.root)
        entered=threading.Event()
        def worker():
            with lock:
                entered.set()
        with lock:
            with lock:
                thread=threading.Thread(target=worker)
                thread.start()
                self.assertFalse(entered.wait(.1))
        thread.join(2)
        self.assertTrue(entered.is_set())

    def test_evidence_roundtrip_and_tamper_detection(self):
        sid=db.create_scan(self.project.db_path)
        bundle=evidence.export_bundle(self.project,sid,self.root/'evidence.zip')
        self.assertEqual(evidence.verify_bundle(bundle),[])
        with zipfile.ZipFile(bundle) as source:
            members={n:source.read(n) for n in source.namelist()}
        members['findings.json']=b'["modified"]'
        corrupt=self.root/'corrupt.zip'
        with zipfile.ZipFile(corrupt,'w') as dest:
            for name,data in members.items():
                dest.writestr(name,data)
        self.assertIn('hash mismatch: findings.json',evidence.verify_bundle(corrupt))
        with self.assertRaises(FileExistsError):
            evidence.export_bundle(self.project,sid,bundle)

    def test_empty_selection_is_rejected(self):
        with self.assertRaisesRegex(ValueError,'at least one'):
            scan.run_scan(self.project,[])

    def test_ipv6_url_target(self):
        self.assertEqual(scan.parse_target_input('https://[2001:db8::1]/')['host'],'2001:db8::1')

    def test_auto_fuzz_keeps_scan_running_and_context(self):
        from app import web
        sid=db.create_scan(self.project.db_path)
        observed=[]
        def recon(*args, **kwargs):
            db.finish_scan(self.project.db_path,sid,'done')
        def fuzz(*args):
            observed.append((db.get_scan(self.project.db_path,sid)['status'],runtime.current.get()['scan_id']))
            self.assertFalse(web._scan_snapshot(self.project,sid)['done'])
        with patch.object(web,'get_project_or_404',return_value=self.project),patch.object(web,'run_scan',side_effect=recon),patch.object(web,'_run_scan_fuzz',side_effect=fuzz):
            web._run_scan_bg(self.project.name,sid,['crawler'],fuzz={'mode':'full'})
        self.assertEqual(observed,[('running',sid)])
        self.assertEqual(db.get_scan(self.project.db_path,sid)['status'],'done')
        web._SCAN_STATE.pop((self.project.name,sid),None)

    def test_missing_binary_is_partial_not_clean(self):
        from app import playbook_engine
        from app.watchlist import store
        from app.collectors._shell import ShellResult
        def collect(*args):
            ShellResult(127,'','missing',missing_binary='fixture-tool')
            return []
        with patch.dict(scan.COLLECTORS,{'fixture':collect},clear=True),patch.dict(scan.COLLECTOR_DEPS,{'fixture':set()},clear=True),patch.object(playbook_engine,'match_and_record',return_value=[]),patch.object(store,'upsert_project_tech',return_value=0):
            sid=scan.run_scan(self.project,['fixture'])
        self.assertEqual(db.get_scan(self.project.db_path,sid)['status'],'partial')
        self.assertNotIn('fixture',db.checkpoint_done(self.project.db_path,sid))

    def test_all_template_syntax(self):
        from jinja2 import Environment,FileSystemLoader
        from pathlib import Path
        env=Environment(loader=FileSystemLoader(Path(__file__).resolve().parents[1]/'templates'))
        for name in env.list_templates():
            env.get_template(name)

    def test_fuzz_ui_only_receives_filtered_unique_hits(self):
        job={'id':1,'status':'running','target':'https://example.test/FUZZ','lists1':'["dirs/dirs.txt"]',
             'mode':'single','keyword1':'FUZZ','rate':5,'recursion_depth':0,'content_check':'lfi'}
        directory=runner._job_dir(self.project,1)
        (directory/'merged_1.txt').write_text('admin\n',encoding='utf-8')
        hit={'url':'https://example.test/admin','status':200,'length':42}
        bad={'url':'https://example.test/not-lfi','status':200,'length':42}
        events=[]
        with runtime.run_context(self.project),patch.object(db,'get_fuzz_job',return_value=job),patch.object(db,'finish_fuzz_job'),patch.object(runner,'ffuf_available',return_value=False),patch.object(runner,'_python_fuzz',return_value=[hit,hit,bad]) as engine,patch.object(runner,'_lfi_filter',return_value=[hit,hit]),patch.object(runner,'_record_hits',return_value=0):
            result=runner._run_job(self.project,1,on_event=events.append)
        self.assertEqual(result['hits'],1)
        self.assertIsNone(engine.call_args.args[-1])
        self.assertEqual([e['url'] for e in events if e['type']=='hit'],[hit['url']])

    def test_lfi_filter_carries_job_headers_into_refetch(self):
        seen=[]
        def fake_urlopen(req,timeout=15):
            headers={k.lower():v for k,v in req.header_items()}
            seen.append(headers)
            body=(b'root:x:0:0:root:/root:/bin/bash\n' if 'cookie' in headers
                  else b'<html>Please login</html>')
            class _Resp:
                def __enter__(self): return self
                def __exit__(self,*_): return False
                def read(self,n=-1): return body
            return _Resp()
        directory=runner._job_dir(self.project,1)
        hit={'url':'https://example.test/vuln?page=../../etc/passwd','status':200,'length':7306}
        with patch.object(runner,'target_urlopen',side_effect=fake_urlopen):
            without=runner._lfi_filter([hit],directory,50)
            with_cookie=runner._lfi_filter(
                [hit],directory,50,headers={'Cookie':'PHPSESSID=x; security=low'})
        self.assertEqual(without,[])
        self.assertEqual(len(with_cookie),1)
        self.assertIn('root:',with_cookie[0]['evidence'])
        self.assertIn('udjat fuzzer',seen[0]['user-agent'].lower())
        self.assertEqual(seen[1]['cookie'],'PHPSESSID=x; security=low')

    def test_fuzz_failure_reason_is_surfaced(self):
        job={'id':1,'status':'running','target':'https://example.test/FUZZ',
             'lists1':'["dirs/dirs.txt"]','mode':'single','keyword1':'FUZZ',
             'rate':5,'recursion_depth':0,'content_check':None}
        directory=runner._job_dir(self.project,1)
        (directory/'merged_1.txt').write_text('admin\n',encoding='utf-8')
        events=[]
        with runtime.run_context(self.project),patch.object(db,'get_fuzz_job',return_value=job),patch.object(db,'finish_fuzz_job'),patch.object(runner,'ffuf_available',return_value=True),patch.object(runner,'_ffuf_fuzz',side_effect=ValueError('ffuf exited 1: boom stderr')),patch.object(runner,'_record_hits',return_value=0):
            result=runner._run_job(self.project,1,on_event=events.append)
        self.assertEqual(result['status'],'failed')
        self.assertIn('boom',result['error'])
        done=[e for e in events if e['type']=='done'][-1]
        self.assertIn('boom',done.get('error',''))
