"""Offline regressions. No remote target traffic and no writes to engagement databases."""
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

os.environ["UDJAT_DISABLE_SCHEDULER"] = "1"
# `create_app()` calls `reconcile_interrupted_scans()`, which marks every scan
# left in `running` as failed across ALL of PROJECTS_DIR — including a scan
# that is genuinely running in another process. Without this, running the
# suite while a live scan is in flight corrupts that scan's row. Measured:
# `tests.test_crawl_modes` at 17:17:40 marked another session's
# `PracticeA14-high#1` failed. REQUEST-001 in labs/duo-round5/STATE.md.
os.environ.setdefault("UDJAT_DISABLE_RECONCILE", "1")

from app import db, scope, scan, checks, diff, runtime
from app.models import Finding, Project
from app.collectors import crawler, cloud_storage_recon, cdn_bypass
from app.watchlist import sync

class ProjectCase(unittest.TestCase):
    def setUp(self):
        workspace = Path(__file__).resolve().parents[1] / '.test-work'
        workspace.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=workspace)
        self.root = Path(self.temp.name)
        self.project = Project('fixture', 'example.test', self.root, self.root/'project.db', self.root/'.scope')
        self.budget_patch = patch('app.budget.store_path', return_value=self.root/'budget.sqlite3')
        self.budget_patch.start()
        self.addCleanup(self.budget_patch.stop)
        db.init_project_db(self.project.db_path)
        scope.write_scope(self.root, ['example.test'])
    def tearDown(self):
        assert self.root.resolve().parent == (Path(__file__).resolve().parents[1] / '.test-work').resolve()
        # A test that starts a background writer (the scan heartbeat) can still
        # be inside one write when cleanup walks the tree. On a local disk the
        # window is invisible; on the VMware shared folder rmdir is slower and
        # the full suite failed with "Directory not empty" while the same test
        # passed 5/5 in isolation. Retry briefly instead of turning a green
        # test red; a real leftover still raises after the last attempt.
        for attempt in range(3):
            try:
                self.temp.cleanup()
                return
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(0.1)

class ScopeTests(ProjectCase):
    def test_cidr(self):
        self.assertTrue(scope.is_in_scope('10.0.0.42', ['10.0.0.0/24']))
        self.assertFalse(scope.is_in_scope('10.0.1.42', ['10.0.0.0/24']))
    def test_ipv6(self):
        self.assertFalse(scope.is_in_scope('2001:db8:2::1', ['2001:db8:1::1']))
        self.assertTrue(scope.is_in_scope('https://[2001:db8::1]:443/a', ['2001:db8::/32']))
    def test_wildcard_exact(self):
        self.assertTrue(scope.is_in_scope('api.example.test', ['*.example.test']))
        self.assertFalse(scope.is_in_scope('example.test', ['*.example.test']))
        self.assertFalse(scope.is_in_scope('api.example.test', ['=example.test']))
        self.assertFalse(scope.is_in_scope('example.test.evil.test', ['example.test']))
    def test_frozen_scope(self):
        with runtime.run_context(self.project):
            scope.write_scope(self.root, ['*'])
            with self.assertRaises(PermissionError):
                scope.check_or_raise('foreign.test', self.root)
    def test_missing_context_refuses_network(self):
        with self.assertRaises(PermissionError):
            scope.urlopen('http://example.test/')
    def test_project_path(self):
        with patch.object(scan, 'PROJECTS_DIR', self.root):
            for name in ('../escape', 'D:/escape', 'a/b', '..'):
                with self.assertRaises(ValueError):
                    scan.ensure_project('example.test', name)
    def test_single_host_plan(self):
        flat=sum(scan.plan_tiers(['live_hosts','crawler'], include_subdomains=False), [])
        self.assertNotIn('subdomain_enum',flat)
        self.assertNotIn('dns_enum',flat)
    def test_estimate_dependencies(self):
        self.assertIn('subdomain_enum', scan.estimate_scan(None,['live_hosts'])['per_collector'])

class FindingTests(ProjectCase):
    def test_endpoint_merges_sources(self):
        sid=db.create_scan(self.project.db_path)
        hid=db.upsert_host(self.project.db_path,'example.test','example.test',sid)
        a=db.add_endpoint(self.project.db_path,hid,'/%61dmin#x',sid,'hakrawler','GET')
        b=db.add_endpoint(self.project.db_path,hid,'/admin',sid,'katana','GET')
        self.assertEqual(a,b)
        rows=db.list_endpoints(self.project.db_path)
        self.assertEqual(len(rows),1)
        self.assertIn('hakrawler',rows[0]['source'])
        self.assertIn('katana',rows[0]['source'])
    def test_concurrent_endpoint_insert(self):
        sid=db.create_scan(self.project.db_path)
        hid=db.upsert_host(self.project.db_path,'example.test','example.test',sid)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            ids=list(pool.map(lambda n:db.add_endpoint(self.project.db_path,hid,'/same',sid,str(n)),range(12)))
        self.assertEqual(len(set(ids)),1)
    def test_same_endpoint_one_finding_per_scan(self):
        sid=db.create_scan(self.project.db_path)
        scan._persist(self.project,sid,[Finding(hostname='example.test',category='INFO',kind='endpoint',value='example.test/admin',endpoint_path='/admin',raw_json='{"sources":["hakrawler"]}'),Finding(hostname='example.test',category='INFO',kind='wayback_url',value='example.test/admin',endpoint_path='/admin',raw_json='{"sources":["wayback"]}')])
        rows=db.get_scan_findings(self.project.db_path,sid)
        self.assertEqual(len(rows),1)
        self.assertIn('wayback',json.loads(rows[0]['raw_json'])['sources'])
    def test_merge_preserves_distinct_paths(self):
        merged=crawler.merge_results([('a',[('EXAMPLE.test','/%61dmin'),('example.test','/Admin')]),('b',[('example.test','/admin'),('example.test','/admin/'),('example.test','/admin?q=1')])])
        self.assertEqual(len(merged),4)
        self.assertEqual(merged[('example.test','/admin')],{'a','b'})
    def test_diff_ports(self):
        f=lambda p:dict(hostname='example.test',kind='open_port',value=f'example.test:{p}/tcp',endpoint_path=None)
        result=diff.diff_findings([f(80),f(443)],[f(80)])
        self.assertEqual(len(result['gone']),1)
    def test_diff_reorder(self):
        rows=[dict(hostname='x',kind='tech',value=v) for v in ('nginx/1.2','Apache/2.4')]
        self.assertEqual(diff.diff_findings(rows,list(reversed(rows))),{'new':[],'changed':[],'gone':[]})
    def test_scan_context_not_max_id(self):
        a=db.create_scan(self.project.db_path)
        b=db.create_scan(self.project.db_path)
        with runtime.run_context(self.project,a):
            self.assertEqual(db.current_scan_id(self.project.db_path),a)
        self.assertEqual(db.current_scan_id(self.project.db_path),b)

class AccuracyTests(ProjectCase):
    def test_tls13_not_weak(self):
        with patch.object(checks,'_tls_info',return_value={'tls_version':'TLSv1.3','cipher':'TLS_AES_256_GCM_SHA384'}):
            result=checks.check_heartbleed_weak_ssl({'hostname':'example.test'},{},self.project)
        self.assertNotEqual(result.verdict,'confirmed')
    def test_jwt_public_endpoint(self):
        with patch.object(checks,'_base_url',return_value='https://example.test'),patch.object(checks,'_http',return_value=(200,{},'public')):
            result=checks.check_jwt_alg_none({'hostname':'example.test'},{'token':'eyJhbGciOiJIUzI1NiJ9.e30.c2ln'},self.project)
        self.assertEqual(result.verdict,'inconclusive')
    def test_generic_page_not_bucket(self):
        self.assertEqual(cloud_storage_recon.classify(200,'<html>'+'hello '*100+'</html>'),'absent')
    def test_version_range(self):
        cve={'configurations':[{'nodes':[{'cpeMatch':[{'criteria':'cpe:2.3:a:vendor:widget:*:*:*:*:*:*:*:*','versionStartIncluding':'1.0','versionEndExcluding':'2.0','vulnerable':True}]}]}]}
        self.assertTrue(sync._cve_matches(cve,'widget','1.5'))
        self.assertFalse(sync._cve_matches(cve,'widget','2.0'))
        self.assertFalse(sync._cve_matches(cve,'wid','1.5'))
    def test_nvd_failure_not_empty_success(self):
        with patch.object(sync,'_nvd_get',return_value=None):
            with self.assertRaises(RuntimeError):
                sync._sync_nvd_row({'id':1,'software_name':'widget','version':'1'},None)
    def test_nvd_pagination(self):
        with patch.object(sync,'_nvd_get',side_effect=[{'totalResults':2,'vulnerabilities':[{'cve':{}}]},{'totalResults':2,'vulnerabilities':[{'cve':{}}]}]) as get,patch.object(sync.time,'sleep'):
            sync._sync_nvd_row({'id':1,'software_name':'widget'},None)
            self.assertEqual(get.call_count,2)
            self.assertEqual(get.call_args.args[0]['startIndex'],1)

class ConcurrencyTests(ProjectCase):
    def test_collectors_actually_overlap(self):
        barrier=threading.Barrier(2)
        intervals={}
        def collector(name):
            def run(project,workdir):
                start=time.monotonic()
                barrier.wait(timeout=3)
                self.assertIsNotNone(runtime.current.get())
                time.sleep(.05)
                intervals[name]=(start,time.monotonic())
                return []
            return run
        with patch.dict(scan.COLLECTORS,{'fixture_a':collector('a'),'fixture_b':collector('b')},clear=True),patch.dict(scan.COLLECTOR_DEPS,{'fixture_a':set(),'fixture_b':set()},clear=True),patch.dict(scan.OPT_IN_DEPS,{},clear=True),patch('app.playbook_engine.match_and_record',return_value=[]),patch('app.watchlist.store.upsert_project_tech',return_value=0):
            sid=scan.run_scan(self.project,['fixture_a','fixture_b'],max_workers=2)
        self.assertEqual(db.get_scan(self.project.db_path,sid)['status'],'done')
        self.assertLess(max(v[0] for v in intervals.values()),min(v[1] for v in intervals.values()))
        print('PARALLEL_EVIDENCE',intervals)
    def test_two_directory_engines_overlap_and_dedupe(self):
        barrier=threading.Barrier(2)
        def external(engine,*args):
            barrier.wait(timeout=3)
            return [('example.test','/admin')]
        with runtime.run_context(self.project),patch.object(crawler,'_external',side_effect=external):
            events=[]
            findings=crawler.run(self.project,self.root,on_item=events.append)
        self.assertEqual(len(findings),1)
        # on_item carries two kinds of record now: one per discovered path, and
        # one per engine (what it contributed). Counting every event would
        # conflate them.
        self.assertEqual(len([e for e in events if e.get('type')=='path']),1)
        self.assertEqual({e['engine'] for e in events if e.get('type')=='engine'},
                         {'hakrawler','katana'})
        self.assertEqual(json.loads(findings[0].raw_json)['sources'],['hakrawler','katana'])
    def test_failed_collector_is_partial(self):
        def fail(*args): raise ValueError('fixture failure')
        with patch.dict(scan.COLLECTORS,{'fixture':fail},clear=True),patch.dict(scan.COLLECTOR_DEPS,{'fixture':set()},clear=True),patch.dict(scan.OPT_IN_DEPS,{},clear=True),patch('app.playbook_engine.match_and_record',return_value=[]),patch('app.watchlist.store.upsert_project_tech',return_value=0):
            sid=scan.run_scan(self.project,['fixture'])
        self.assertEqual(db.get_scan(self.project.db_path,sid)['status'],'partial')

class WebTests(ProjectCase):
    def setUp(self):
        super().setUp()
        from app import web
        from fastapi.testclient import TestClient
        self.web=web
        self.client=TestClient(web.app, base_url="http://localhost", client=("127.0.0.1", 50000))
    def test_cross_origin_post_blocked(self):
        self.assertEqual(self.client.post('/projects',headers={'Origin':'https://evil.test'}).status_code,403)
    def test_dns_rebinding_host_blocked(self):
        self.assertEqual(self.client.get('/projects',headers={'Host':'evil.test'}).status_code,403)
    def test_remote_token(self):
        with patch.dict(os.environ,{'UDJAT_ACCESS_TOKEN':'fixture-secret'}):
            self.assertEqual(self.client.get('/projects').status_code,401)
            auth=base64.b64encode(b'operator:fixture-secret').decode()
            with patch.object(self.web,'project_summaries',return_value=[]):
                self.assertEqual(self.client.get('/projects',headers={'Authorization':'Basic '+auth}).status_code,200)
    def test_preview_exact_scope(self):
        with patch.object(self.web,'get_project_or_404',return_value=self.project),patch.object(self.web,'PROJECTS_DIR',self.root):
            response=self.client.post('/projects/new/preview',data={'target':'example.test','scope_mode':'custom','scope_text':'=example.test','collectors':'live_hosts'})
        self.assertEqual(response.status_code,200)
        self.assertIn('=example.test',response.text)
    def test_fuzzer_states_separate(self):
        self.web._FUZZ_STATE[('a',1)]={'events':[{'value':'A'}],'done':False,'error':None}
        self.web._FUZZ_STATE[('b',1)]={'events':[{'value':'B'}],'done':False,'error':None}
        with patch.object(self.web,'get_project_or_404',return_value=self.project),patch.object(db,'get_fuzz_job',return_value={'status':'running'}):
            response=self.client.get('/api/projects/a/fuzzer/jobs/1/status')
        self.assertEqual(response.json()['events'][0]['value'],'A')
    def test_system_page_renders(self):
        with patch('app.restart.active_jobs',return_value=[]):
            response=self.client.get('/system')
        self.assertEqual(response.status_code,200)
        self.assertIn('Restart service',response.text)
    def test_system_restart_needs_confirmation(self):
        with patch('app.restart.active_jobs',return_value=[]),patch('app.restart.request_restart') as req:
            response=self.client.post('/system/restart',data={})
        self.assertEqual(response.status_code,400)
        self.assertIn('confirmation',response.text)
        req.assert_not_called()
    def test_system_restart_refuses_running_jobs_unless_forced(self):
        with patch('app.restart.active_jobs',return_value=['proj-a: scan 3']),patch('app.restart.request_restart') as req:
            denied=self.client.post('/system/restart',data={'confirm':'on'})
            forced=self.client.post('/system/restart',data={'confirm':'on','force':'on'})
        self.assertEqual(denied.status_code,409)
        self.assertIn('proj-a: scan 3',denied.text)
        self.assertEqual(forced.status_code,200)
        self.assertIn('Restart in progress',forced.text)
        req.assert_called_once()
    def test_system_restart_schedules_then_pages(self):
        with patch('app.restart.active_jobs',return_value=[]),patch('app.restart.request_restart') as req:
            response=self.client.post('/system/restart',data={'confirm':'on'})
        self.assertEqual(response.status_code,200)
        self.assertIn('Restart in progress',response.text)
        req.assert_called_once()
    def test_system_restart_surfaces_inflight_clash(self):
        with patch('app.restart.active_jobs',return_value=[]),patch('app.restart.request_restart',side_effect=RuntimeError('restart already in progress')):
            response=self.client.post('/system/restart',data={'confirm':'on'})
        self.assertEqual(response.status_code,409)
        self.assertIn('already in progress',response.text)

class LiveTemplateTests(unittest.TestCase):
    """A-1: the live dashboard must never splice raw target text into HTML.

    The regression fixture is the tab-cell path: an <img onerror> value from a
    target page must go through the escaping helper (esc) before innerHTML —
    the raw-text esc2 helper that made that a DOM XSS sink stays deleted.
    """

    def _source(self):
        return (Path(__file__).resolve().parents[1] / "templates" / "live.html").read_text(
            encoding="utf-8")

    def test_raw_text_helper_stays_deleted(self):
        text = self._source()
        self.assertNotIn("esc2", text)
        self.assertIn("function esc(s)", text)

    def test_tab_cells_escape_every_value(self):
        text = self._source()
        cell_lines = [line for line in text.splitlines()
                      if "String(c).slice(0, 180)" in line]
        self.assertTrue(cell_lines, "tab cell builder missing")
        for line in cell_lines:
            self.assertIn("esc(", line)
        self.assertIn("t.innerHTML = html;", text)

if __name__=='__main__': unittest.main()


class ReadableErrorTests(unittest.TestCase):
    """A collector's failure message must be text a person can act on.

    Measured 2026-11-01 on demo.example.test: crawl_modes reported
    "\x15\x03\x03\x00\x02\x02P" — a raw TLS alert — as its error.
    """

    def test_a_raw_tls_alert_falls_back_to_the_exception_name(self):
        from app.scan import _readable_error
        raw = bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50]).decode('latin-1')
        self.assertEqual(_readable_error(OSError(raw)), 'OSError')

    def test_an_ordinary_message_is_kept(self):
        from app.scan import _readable_error
        self.assertEqual(_readable_error(ValueError('plain message')),
                         'plain message')

    def test_control_characters_become_spaces(self):
        from app.scan import _readable_error
        self.assertEqual(_readable_error(OSError('read\tfailed on host')),
                         'read failed on host')


class WalConcurrencyTests(ProjectCase):
    """G-40: a reader must not wait for a writer on the project database."""

    def test_the_project_database_is_in_wal_mode(self):
        from app import db
        conn = db.get_conn(self.project.db_path)
        try:
            mode = conn.execute('PRAGMA journal_mode').fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(mode.lower(), 'wal')

    def test_a_reader_succeeds_while_a_writer_holds_the_database(self):
        # BEGIN EXCLUSIVE blocks readers outright in the rollback journal —
        # that is the shape of the failure measured on demo.example.test.
        from app import db
        writer = db.get_conn(self.project.db_path)
        writer.execute('BEGIN EXCLUSIVE')
        try:
            reader = db.get_conn(self.project.db_path)
            try:
                count = reader.execute('SELECT COUNT(*) FROM scans').fetchone()[0]
            finally:
                reader.close()
        finally:
            writer.rollback()
            writer.close()
        self.assertEqual(count, 0)
