"""Schema-v3 migration, rollback, service isolation and event accounting."""
from contextlib import closing
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app import db, services, playbook_engine as pe
from test_regressions import ProjectCase


class ServiceIdentityTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan=db.create_scan(self.project.db_path)
        self.host=db.upsert_host(self.project.db_path,'example.test','example.test',self.scan)

    def test_service_query_method_identity_and_sources(self):
        ids=[]
        for url,method in [('http://example.test/a?x=1&x=2','GET'),
                           ('https://example.test/a?x=1&x=2','GET'),
                           ('https://example.test:8443/a?x=1&x=2','GET'),
                           ('https://example.test/a?x=2&x=1','GET'),
                           ('https://example.test/a?x=1&x=2','POST'),
                           ('https://example.test/a?x=1&x=2',None)]:
            ids.append(db.add_endpoint(self.project.db_path,self.host,url,self.scan,'first',method))
        self.assertEqual(len(set(ids)),6)
        repeat=db.add_endpoint(self.project.db_path,self.host,'https://example.test/a?x=1&x=2',
                               self.scan,'second','GET')
        self.assertEqual(repeat,ids[1])
        with closing(db.get_conn(self.project.db_path)) as con:
            row=con.execute('SELECT * FROM endpoints WHERE id=?',(repeat,)).fetchone()
            self.assertEqual(row['path'],'/a');self.assertEqual(row['query'],'x=1&x=2')
            self.assertEqual(row['source'],'first,second')

    def test_crawler_preserves_services_and_merges_identical_sources(self):
        from app.collectors import crawler
        from app import runtime, scan
        with runtime.run_context(self.project):
            a = crawler._pair('https://example.test/a?x=1&x=2', self.project)
            b = crawler._pair('https://example.test:443/a?x=1&x=2', self.project)
            c = crawler._pair('http://example.test/a?x=1&x=2', self.project)
            merged = crawler.merge_results([('katana',[a,c]),('hakrawler',[b])])
            self.assertEqual(len(merged),2)
            self.assertEqual(merged[a],{'katana','hakrawler'})
            with patch.object(crawler,'_external',side_effect=lambda engine,*args: [a,c] if engine=='katana' else [b]):
                events=[]
                findings=crawler.run(self.project,self.root,on_item=events.append)
        scan._persist(self.project,self.scan,findings)
        rows=db.list_endpoints(self.project.db_path)
        self.assertEqual(len(rows),2)
        self.assertEqual(len({r['service_id'] for r in rows}),2)
        # Path events only: engine summaries ride the same channel.
        self.assertEqual(len([e for e in events if e.get('type')=='path']),2)

    def test_relationship_attribution_and_diff_service_isolation(self):
        from app.diff import diff_findings
        a=services.ensure_service(self.project.db_path,self.host,'http://example.test/')
        b=services.ensure_service(self.project.db_path,self.host,'https://example.test/')
        for sid in (a,b):
            self.assertIsNotNone(db.add_relationship(self.project.db_path,self.host,self.host,
                'links_to','fixture',self.scan,source_service_id=sid,target_service_id=b))
        self.assertIsNone(db.add_relationship(self.project.db_path,self.host,self.host,
                'links_to','fixture',self.scan,source_service_id=a,target_service_id=b))
        row={'hostname':'example.test','kind':'endpoint','endpoint_path':'/a','value':'a'}
        result=diff_findings([dict(row,service_id=a)],[dict(row,service_id=b)])
        self.assertEqual(len(result['new']),1)
        self.assertEqual(len(result['gone']),1)

    def test_unique_event_preserves_overall_and_service_prior(self):
        sid=services.ensure_service(self.project.db_path,self.host,'https://example.test/')
        key=pe.tech_key('endpoint',['nginx'])
        for _ in range(2):
            services.record_execution(self.project.db_path,'same-event','probe',sid,key,'confirmed')
        overall=db.get_playbook_stats(self.project.db_path,'probe')['overall']
        self.assertEqual((overall['executed'],overall['confirmed']),(1,1))
        stats=db.get_all_playbook_stats(self.project.db_path)
        prior,note=pe._prior_for(stats,'probe','endpoint',['nginx'],sid)
        self.assertEqual(prior,1.0)  # A-23: one unique execution is below the gate.
        self.assertIn('execution gate',note)
        self.assertIn('service',note)
        self.assertEqual(pe.effective_tier('draft',overall),'tested')
        services.record_execution(self.project.db_path,'new-event','probe',sid,key,'confirmed')
        prior,note=pe._prior_for(db.get_all_playbook_stats(self.project.db_path),'probe','endpoint',['nginx'],sid)
        self.assertEqual(prior,3/4)  # Two distinct events enable the service prior.
        self.assertNotIn('execution gate',note)
        services.record_execution(self.project.db_path,'third-event','probe',sid,key,'confirmed')
        self.assertEqual(pe.effective_tier('draft',db.get_playbook_stats(self.project.db_path,'probe')['overall']),'trusted')

    def test_known_service_never_uses_other_service_tech(self):
        a=services.ensure_service(self.project.db_path,self.host,'http://example.test/')
        b=services.ensure_service(self.project.db_path,self.host,'https://example.test/')
        db.add_tech(self.project.db_path,self.host,'MySQL','8','fixture',a)
        db.add_tech(self.project.db_path,self.host,'MSSQL','16','fixture',b)
        tech=pe.service_tech_map(self.project.db_path,[{'hostname':'example.test','service_id':a},
                                                    {'hostname':'example.test','service_id':b}])
        self.assertEqual(tech[f'service:{a}'],['MySQL'])
        self.assertEqual(tech[f'service:{b}'],['MSSQL'])
        self.assertNotEqual(services.snapshot(self.project.db_path,a),services.snapshot(self.project.db_path,b))

    def test_legacy_snapshot_never_suppresses_known_service(self):
        sid=services.ensure_service(self.project.db_path,self.host,'https://example.test/')
        fid=db.add_finding(self.project.db_path,self.scan,self.host,None,'INFO','endpoint','/a',None,sid)
        mid=db.add_match(self.project.db_path,fid,'probe','executed','verdict=confirmed')
        db.set_match_tech_snapshot(self.project.db_path,mid,pe.tech_snapshot_for(self.project.db_path,'example.test'))
        self.assertFalse(pe._deduped(self.project,'example.test','probe',sid))
        db.set_match_tech_snapshot(self.project.db_path,mid,services.snapshot(self.project.db_path,sid),sid)
        self.assertTrue(pe._deduped(self.project,'example.test','probe',sid))


class LegacyMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)/'legacy.db'
        with closing(sqlite3.connect(self.path)) as con:
            con.executescript(db.SCHEMA)
            con.execute("INSERT INTO scans(id,started_at,status) VALUES(1,'fixture','done')")
            con.execute("INSERT INTO hosts(id,hostname,parent_domain) VALUES(1,'example.test','example.test')")
            con.execute("INSERT INTO endpoints(id,host_id,path,method,source) VALUES(1,1,'/a?x=1',NULL,'legacy')")
            con.execute("INSERT INTO playbook_stats(playbook_id,tech_key,executed,confirmed) VALUES('probe','overall',7,3)")
            con.commit()
    def tearDown(self):
        self.temp.cleanup()

    def finding(self, fid,url):
        with closing(sqlite3.connect(self.path)) as con,con:
            con.execute('''INSERT INTO findings(id,scan_id,host_id,endpoint_id,category,kind,value,raw_json,created_at)
                           VALUES(?,1,1,1,'INFO','endpoint',?,?,'fixture')''',(fid,url,json.dumps({'url':url})))

    def test_backup_idempotence_and_unresolved_history(self):
        backup=services.migrate(self.path)
        self.assertTrue(backup.exists())
        self.assertIsNone(services.migrate(self.path))
        with closing(sqlite3.connect(self.path)) as con:
            self.assertEqual(con.execute('PRAGMA user_version').fetchone()[0],3)
            self.assertEqual(con.execute('SELECT service_id,resolution,method,path,query FROM endpoints').fetchone(),
                             (None,'legacy-unresolved',None,'/a','x=1'))
            self.assertEqual(con.execute('SELECT executed,confirmed FROM playbook_stats').fetchone(),(7,3))
            self.assertEqual(con.execute('PRAGMA foreign_key_check').fetchall(),[])
        restored=Path(self.temp.name)/'restored.db';shutil.copyfile(backup,restored)
        with closing(sqlite3.connect(restored)) as con:
            self.assertEqual(con.execute('PRAGMA user_version').fetchone()[0],0)
            self.assertEqual(con.execute('SELECT path FROM endpoints').fetchone()[0],'/a?x=1')

    def test_conflicting_services_split_without_duplicating_stats(self):
        self.finding(1,'http://example.test/a?x=1')
        self.finding(2,'https://example.test:8443/a?x=1')
        services.migrate(self.path)
        with closing(sqlite3.connect(self.path)) as con:
            self.assertEqual(con.execute('SELECT COUNT(*) FROM services').fetchone()[0],2)
            self.assertEqual(con.execute('SELECT COUNT(DISTINCT endpoint_id) FROM findings').fetchone()[0],2)
            self.assertEqual(con.execute('SELECT resolution FROM endpoints WHERE id=1').fetchone()[0],'legacy-split')
            self.assertEqual(con.execute('SELECT executed,confirmed FROM playbook_stats').fetchone(),(7,3))
            self.assertEqual(con.execute('SELECT COUNT(*) FROM execution_events').fetchone()[0],0)

    def test_migration_failure_rolls_back_schema_and_data(self):
        original=services._migrate
        def fail(con):
            original(con)
            raise RuntimeError('fixture injected failure before commit')
        with patch.object(services,'_migrate',side_effect=fail):
            with self.assertRaises(RuntimeError):
                services.migrate(self.path)
        with closing(sqlite3.connect(self.path)) as con:
            self.assertEqual(con.execute('PRAGMA user_version').fetchone()[0],0)
            self.assertEqual(con.execute('SELECT path FROM endpoints').fetchone()[0],'/a?x=1')
            self.assertIsNone(con.execute("SELECT name FROM sqlite_master WHERE name='services'").fetchone())
        self.assertTrue(list(Path(self.temp.name).glob('*.bak')))



class DeclaredUrlTests(ProjectCase):
    """A non-default port must survive the rewrite to the declared origin.

    Measured 2026-11-03 on Juice Shop (:3000): _declared_url built a
    SplitResult with one argument instead of five and raised
    "_SplitResultBase.__new__() missing 4 required positional arguments", which
    killed crawl_modes on every scan of that target.
    """

    def _project_with_base(self, base, root):
        import sqlite3
        conn = sqlite3.connect(self.project.db_path)
        try:
            conn.execute("INSERT OR REPLACE INTO project_meta(key,value) VALUES('base_url',?)", (base,))
            conn.execute("INSERT OR REPLACE INTO project_meta(key,value) VALUES('root_target',?)", (root,))
            conn.commit()
        finally:
            conn.close()

    def test_a_port_survives_the_rewrite(self):
        from app import services
        self._project_with_base('http://example.test:3000/', 'example.test')
        out = services._declared_url(self.project.db_path,
                                     'http://example.test/a?b=1')
        self.assertEqual(out, 'http://example.test:3000/a?b=1')

    def test_a_url_for_another_host_is_left_alone(self):
        from app import services
        self._project_with_base('http://example.test:3000/', 'example.test')
        out = services._declared_url(self.project.db_path,
                                     'http://other.test/a')
        self.assertEqual(out, 'http://other.test/a')
