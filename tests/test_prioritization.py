"""Pinned SSVC, feed freshness and graph hypotheses never imply execution."""
from contextlib import closing
from datetime import datetime,timedelta,timezone
import json
from unittest.mock import patch
from app import db,prioritization,scope,services
from app.watchlist import store,sync
from test_regressions import ProjectCase


class PriorityTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.watch=self.root/'watch.db'
        self.watch_patch=patch.object(store,'WATCHLIST_DB',self.watch)
        self.watch_patch.start()
        self.addCleanup(self.watch_patch.stop)
        store.init_db(self.watch)

    def choices(self,**changes):
        result={'applicability':'applicable','exploitation':'active','automatable':'yes','technical_impact':'total',
            'mission_prevalence':'essential','public_wellbeing':'irreversible','exposure':'public','criticality':'high'}
        result.update(changes)
        return result

    def alert(self,project='fixture'):
        tech=store.upsert_tech(project,'example.test','canary','1.0',db_path=self.watch)
        identifier=store.add_alert(tech,'osv','CVE-2025-12345','Canary advisory','high',db_path=self.watch)
        store.mark_kev(tech,'CVE-2025-12345',db_path=self.watch)
        store.set_epss('CVE-2025-12345',.99,.99,db_path=self.watch)
        return identifier

    def test_pinned_ssvc_table_known_rows_unknown_and_context(self):
        self.assertEqual(prioritization.decision(self.choices())['outcome'],'Act')
        self.assertEqual(prioritization.decision(self.choices(exploitation='none',automatable='no',technical_impact='partial',mission_prevalence='minimal',public_wellbeing='minimal'))['outcome'],'Track')
        self.assertEqual(prioritization.decision(self.choices(criticality='unknown'))['outcome'],'unknown')
        self.assertEqual(prioritization.decision({})['outcome'],'unknown')
        self.assertFalse(prioritization.decision(self.choices())['execution_authorized'])
        with self.assertRaises(ValueError):
            prioritization.decision(self.choices(exposure='invented'))

    def test_kev_epss_do_not_confirm_inapplicable_cve(self):
        identifier=self.alert()
        prioritization.save_review(self.project,identifier,self.choices(applicability='not_applicable'),'tester',self.watch)
        result=prioritization.priorities(self.project,self.watch)[0]
        self.assertEqual(result['ssvc']['outcome'],'not_applicable')
        self.assertEqual(result['confirmation'],'not established by enrichment')
        self.assertTrue(result['sources']['epss']['missing'])

    def test_stale_missing_dates_failure_and_source_versions(self):
        self.alert()
        today=datetime.now(timezone.utc).date().isoformat()
        store.record_feed('epss','CVE-2025-12345','success',dataset_date=today,version='api-1 model-unknown',db_path=self.watch)
        fresh=prioritization.priorities(self.project,self.watch)[0]
        self.assertTrue(fresh['epss_usable'])
        old=(datetime.now(timezone.utc)-timedelta(days=10)).date().isoformat()
        store.record_feed('epss','CVE-2025-12345','success',dataset_date=old,version='api-1',db_path=self.watch)
        self.assertFalse(prioritization.priorities(self.project,self.watch)[0]['epss_usable'])
        before=store.feed_observations('CVE-2025-12345',self.watch)['epss']['retrieved_at']
        store.record_feed('epss','CVE-2025-12345','error',db_path=self.watch)
        observation=store.feed_observations('CVE-2025-12345',self.watch)['epss']
        self.assertEqual(observation['retrieved_at'],before)
        self.assertEqual(observation['version'],'api-1')
        self.assertEqual(observation['status'],'error')
        store.refresh_kev_membership(set(),db_path=self.watch)
        self.assertEqual(store.list_alerts(db_path=self.watch)[0]['is_kev'],0)

    def test_feed_sync_metadata_records_public_identifiers_only(self):
        from io import BytesIO
        date=datetime.now(timezone.utc).date().isoformat()
        data={'version':'1.0','data':[{'cve':'CVE-2025-12345','epss':'.2','percentile':'.7','date':date}]}
        with patch.object(sync.urllib.request,'urlopen',return_value=BytesIO(json.dumps(data).encode())),patch.object(sync.time,'sleep'):
            values=sync.fetch_epss({'CVE-2025-12345','not-a-cve'})
        self.assertEqual(values['CVE-2025-12345'],(.2,.7))
        observation=store.feed_observations('CVE-2025-12345',self.watch)['epss']
        self.assertEqual(observation['dataset_date'],date)
        self.assertIn('unknown',observation['version'])
        with patch.object(sync.urllib.request,'urlopen',return_value=BytesIO(json.dumps({'catalogVersion':'2025.01','dateReleased':date,'vulnerabilities':[{'cveID':'CVE-2025-12345'}]}).encode())):
            self.assertEqual(sync.fetch_kev(),{'CVE-2025-12345'})
        self.assertEqual(store.feed_observations('CVE-2025-12345',self.watch)['kev']['version'],'2025.01')

    def test_graph_cycle_unknown_confidence_outscope_and_hard_caps(self):
        scope.write_scope(self.root,['example.test'])
        scan=db.create_scan(self.project.db_path)
        nodes=[]
        for host in ['example.test','a.example.test','b.example.test','c.example.test','d.example.test','foreign.invalid']:
            hid=db.upsert_host(self.project.db_path,host,self.project.root_target,scan)
            sid=services.ensure_service(self.project.db_path,hid,'https://'+host+'/')
            nodes.append((hid,sid))
        def edge(left,right,evidence):
            a,b=nodes[left],nodes[right]
            db.add_relationship(self.project.db_path,a[0],b[0],'calls_api',evidence,scan,a[1],b[1])
        for i in range(4):
            edge(i,i+1,json.dumps({'confidence':.8,'source':'canary'}))
        edge(4,0,'unknown evidence')
        edge(0,5,'out of scope')
        result=prioritization.graph_hypotheses(self.project)
        self.assertTrue(result['paths'])
        self.assertTrue(all(len(path['edges'])<=4 for path in result['paths']))
        self.assertTrue(all(len(path['services'])==len(set(path['services'])) for path in result['paths']))
        self.assertTrue(all(nodes[5][1] not in path['services'] for path in result['paths']))
        self.assertTrue(any(path['confidence'] is None for path in result['paths']))
        self.assertEqual(len(prioritization.graph_hypotheses(self.project,max_paths=2)['paths']),2)
        self.assertFalse(result['execution_authorized'])
        with self.assertRaises(ValueError):
            prioritization.graph_hypotheses(self.project,max_depth=5)

    def test_review_project_isolation_and_web_no_network(self):
        from app import web
        from fastapi.testclient import TestClient
        foreign=self.alert(project='other')
        with self.assertRaises(ValueError):
            prioritization.save_review(self.project,foreign,self.choices(),'tester',self.watch)
        local=self.alert()
        with patch.object(web,'get_project_or_404',return_value=self.project),patch.object(sync.urllib.request,'urlopen') as network:
            client=TestClient(web.app,base_url='http://localhost',client=('127.0.0.1',50000))
            page=client.get('/projects/fixture/priorities')
            self.assertEqual(page.status_code,200)
            self.assertIn('unknown',page.text)
            response=client.post('/projects/fixture/priorities',data=dict(self.choices(),alert_id=str(local),actor='fixture-reviewer'))
            self.assertEqual(response.status_code,200)
            self.assertIn('Act',response.text)
            network.assert_not_called()

    def test_review_is_append_only_and_changed_fingerprint_requires_fresh_context(self):
        identifier=self.alert()
        prioritization.save_review(self.project,identifier,self.choices(),'first',self.watch)
        prioritization.save_review(self.project,identifier,self.choices(exposure='internal'),'second',self.watch)
        with closing(prioritization.connect(self.project)) as con:
            self.assertEqual(con.execute('SELECT COUNT(*) FROM priority_review_events').fetchone()[0],2)
        self.assertEqual(prioritization.priorities(self.project,self.watch)[0]['ssvc']['outcome'],'Act')
        store.upsert_tech('fixture','example.test','canary','2.0',db_path=self.watch)
        self.assertEqual(prioritization.priorities(self.project,self.watch)[0]['ssvc']['outcome'],'unknown')
