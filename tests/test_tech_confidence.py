"""Phase 17 decision 7 — confidence-scored tech observations and probe-family
restriction: documented scores, engine independence, pin threshold, conflict
fallback, per-service isolation, and the sqlmap --dbms wiring.

Honesty notes: the confidence values rank evidence only; prior/tier stats are
never an input, and applies_to (Phase 16) stays fail-closed.
"""

import unittest
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import patch

from app import checks, db, runtime, services, tech_confidence
from app.collectors import _shell
from app.collectors._shell import ShellResult
from test_regressions import ProjectCase


class TechConfidenceCase(ProjectCase):
    def _service(self, url='http://shop.example.test:8080',
                 hostname='shop.example.test'):
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, hostname, 'example.test', sid)
        svc = services.ensure_service(self.project.db_path, hid, url)
        return hid, svc

    def _tech(self, hid, svc, name, source, version=None):
        db.add_tech(self.project.db_path, hid, name, version, source, svc)

    def _finding(self, hostname='shop.example.test', service_id=None):
        finding = {"hostname": hostname, "endpoint_path": "/s",
                   "category": "INPVAL", "kind": "endpoint",
                   "value": f"{hostname}/s", "raw_json": "{}"}
        if service_id is not None:
            finding["service_id"] = service_id
        return finding


class TechScoringTests(TechConfidenceCase):
    def test_scores_weak_qualitative_and_two_engines(self):
        hid, svc = self._service()
        self._tech(hid, svc, 'MySQL', 'banner-grab')
        obs = tech_confidence.observations(self.project.db_path, svc)
        self.assertEqual([o['confidence'] for o in obs], [tech_confidence.WEAK])
        self.assertIn('banner-grab reported MySQL', obs[0]['evidence'])
        claims = tech_confidence.family_confidence(obs, 'rdbms')
        self.assertEqual(claims['mysql']['confidence'], tech_confidence.WEAK)
        claims = tech_confidence.family_confidence(obs, 'rdbms')
        self.assertEqual(claims['mysql']['engines'], ['banner-grab'])
        self._tech(hid, svc, 'MySQL', 'body-sign', '8.0')
        claims = tech_confidence.family_confidence(
            tech_confidence.observations(self.project.db_path, svc), 'rdbms')
        self.assertEqual(claims['mysql']['confidence'], tech_confidence.TWO_ENGINES)
        self.assertEqual(claims['mysql']['engines'], ['banner-grab', 'body-sign'])

    def test_single_qualitative_indicator_is_point_seven(self):
        hid, svc = self._service()
        self._tech(hid, svc, 'PostgreSQL', 'httpx-td', '14.2')
        claims = tech_confidence.family_confidence(
            tech_confidence.observations(self.project.db_path, svc), 'rdbms')
        self.assertEqual(claims['postgresql']['confidence'], tech_confidence.QUALITATIVE)

    def test_same_engine_repeats_are_not_independence(self):
        hid, svc = self._service()
        self._tech(hid, svc, 'MySQL', 'httpx-td')
        self._tech(hid, svc, 'MariaDB', 'httpx-td')
        claims = tech_confidence.family_confidence(
            tech_confidence.observations(self.project.db_path, svc), 'rdbms')
        self.assertEqual(claims['mysql']['confidence'], tech_confidence.QUALITATIVE)
        self.assertEqual(claims['mysql']['engines'], ['httpx-td'])

    def test_unknown_source_counts_as_weak(self):
        hid, svc = self._service()
        self._tech(hid, svc, 'MySQL', None)
        obs = tech_confidence.observations(self.project.db_path, svc)
        self.assertEqual(obs[0]['source'], 'unknown')
        self.assertEqual(obs[0]['confidence'], tech_confidence.WEAK)


class ProbeFamilyTests(TechConfidenceCase):
    def test_two_services_one_host_get_only_their_family_pins(self):
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, 'multi.example.test',
                             'example.test', sid)
        mysql_svc = services.ensure_service(
            self.project.db_path, hid, 'http://multi.example.test:8080')
        mssql_svc = services.ensure_service(
            self.project.db_path, hid, 'https://multi.example.test:8443')
        for source in ('httpx-td', 'body-sign'):
            self._tech(hid, mysql_svc, 'MySQL', source, '8.0')
            self._tech(hid, mssql_svc, 'Microsoft SQL Server', source, '2019')
        finding = self._finding('multi.example.test')
        mysql_pin = tech_confidence.probe_family(
            'sqlmap-injection-probe', self.project.db_path, finding,
            'http://multi.example.test:8080/s?id=1')
        mssql_pin = tech_confidence.probe_family(
            'sqlmap-injection-probe', self.project.db_path, finding,
            'https://multi.example.test:8443/s?id=1')
        self.assertEqual(mysql_pin['mode'], 'pinned')
        self.assertEqual(mysql_pin['args'], ['--dbms=MySQL'])
        self.assertEqual(mssql_pin['mode'], 'pinned')
        self.assertEqual(mssql_pin['args'], ['--dbms=MSSQL'])
        self.assertNotIn('MSSQL', mysql_pin['args'])
        self.assertNotIn('MySQL', mssql_pin['args'])
        self.assertIn('pinned mysql', mysql_pin['note'])

    def test_known_postgresql_blocks_mssql_probes(self):
        hid, svc = self._service()
        for source in ('httpx-td', 'body-sign'):
            self._tech(hid, svc, 'PostgreSQL', source, '14.2')
        pin = tech_confidence.probe_family(
            'sqlmap-injection-probe', self.project.db_path,
            self._finding(service_id=svc), 'http://shop.example.test:8080/s?id=1')
        self.assertEqual(pin['mode'], 'pinned')
        self.assertEqual(pin['args'], ['--dbms=PostgreSQL'])
        self.assertNotIn('MSSQL', pin['args'])
        self.assertNotIn('MySQL', pin['args'])

    def test_single_qualitative_is_below_threshold(self):
        hid, svc = self._service()
        self._tech(hid, svc, 'PostgreSQL', 'httpx-td')
        pin = tech_confidence.probe_family(
            'sqlmap-injection-probe', self.project.db_path,
            self._finding(service_id=svc), 'http://shop.example.test:8080/s?id=1')
        self.assertEqual(pin['mode'], 'generic')
        self.assertEqual(pin['args'], [])
        self.assertIn('weak', pin['note'])

    def test_unknown_service_stays_generic(self):
        pin = tech_confidence.probe_family(
            'sqlmap-injection-probe', self.project.db_path,
            self._finding('ghost.example.test'), 'http://ghost.example.test/s')
        self.assertEqual(pin['mode'], 'generic')
        self.assertEqual(pin['args'], [])
        self.assertIn('unresolved', pin['note'])

    def test_conflict_falls_back_to_generic(self):
        hid, svc = self._service()
        for source in ('httpx-td', 'body-sign'):
            self._tech(hid, svc, 'MySQL', source)
            self._tech(hid, svc, 'Microsoft SQL Server', source)
        pin = tech_confidence.probe_family(
            'sqlmap-injection-probe', self.project.db_path,
            self._finding(service_id=svc), 'http://shop.example.test:8080/s?id=1')
        self.assertEqual(pin['mode'], 'conflict')
        self.assertEqual(pin['args'], [])
        self.assertIn('conflict', pin['note'].lower())
        self.assertIn('generic', pin['note'])

    def test_weak_stray_does_not_block_pin(self):
        hid, svc = self._service()
        for source in ('httpx-td', 'body-sign'):
            self._tech(hid, svc, 'PostgreSQL', source)
        self._tech(hid, svc, 'MySQL', 'banner-grab')
        profile = tech_confidence.service_profile(self.project.db_path, svc)['rdbms']
        self.assertEqual(profile['state'], 'pinned')
        self.assertEqual(profile['family'], 'postgresql')
        self.assertIn('mysql', profile['claims'])
        self.assertEqual(profile['claims']['mysql']['confidence'], tech_confidence.WEAK)

    def test_unregistered_playbook_is_generic_noop(self):
        pin = tech_confidence.probe_family(
            'ssti-probe', self.project.db_path,
            self._finding('shop.example.test'), 'http://shop.example.test/s')
        self.assertEqual(pin['mode'], 'generic')
        self.assertEqual(pin['args'], [])
        self.assertIn('no technology restriction', pin['note'])

    def test_resolution_and_profile_are_read_only(self):
        hid, svc = self._service()
        with closing(services.connect(self.project.db_path)) as con:
            hosts_before = con.execute('SELECT COUNT(*) FROM hosts').fetchone()[0]
            services_before = con.execute('SELECT COUNT(*) FROM services').fetchone()[0]
        tech_confidence.probe_family(
            'sqlmap-injection-probe', self.project.db_path,
            self._finding('never-seen.example.test'), 'http://never-seen.example.test/s')
        tech_confidence.service_profile(self.project.db_path, svc)
        with closing(services.connect(self.project.db_path)) as con:
            self.assertEqual(con.execute('SELECT COUNT(*) FROM hosts').fetchone()[0],
                             hosts_before)
            self.assertEqual(con.execute('SELECT COUNT(*) FROM services').fetchone()[0],
                             services_before)

    def test_prior_tier_never_becomes_confidence(self):
        hid, svc = self._service()
        for source in ('httpx-td', 'body-sign'):
            self._tech(hid, svc, 'PostgreSQL', source)
        before = tech_confidence.service_profile(self.project.db_path, svc)
        services.record_execution(self.project.db_path, 'evt-1',
                                  'sqlmap-injection-probe', svc, 'k', 'confirmed')
        services.record_execution(self.project.db_path, 'evt-2',
                                  'sqlmap-injection-probe', svc, 'k', 'confirmed')
        with closing(services.connect(self.project.db_path)) as con:
            row = con.execute(
                "SELECT executed, confirmed FROM playbook_stats "
                "WHERE playbook_id='sqlmap-injection-probe' AND tech_key='overall'"
            ).fetchone()
        self.assertEqual((row[0], row[1]), (2, 2))
        self.assertEqual(tech_confidence.service_profile(self.project.db_path, svc),
                         before)

    def test_applies_to_stays_fail_closed_while_generic_allowed(self):
        from app.playbook_engine import AppliesTo, _applies
        specialized = SimpleNamespace(applies_to=AppliesTo(tech=['wordpress']))
        self.assertFalse(_applies(specialized, 'endpoint', ['postgresql', 'nginx']))
        self.assertFalse(_applies(specialized, 'endpoint', None))
        matching = SimpleNamespace(applies_to=AppliesTo(tech=['wordpress']))
        self.assertTrue(_applies(matching, 'endpoint', ['wordpress']))
        hid, svc = self._service()
        for source in ('httpx-td', 'body-sign'):
            self._tech(hid, svc, 'PostgreSQL', source)
        pin = tech_confidence.probe_family(
            'sqlmap-injection-probe', self.project.db_path,
            self._finding(service_id=svc), 'http://shop.example.test:8080/s?id=1')
        self.assertEqual(pin['mode'], 'pinned')


class SqlmapProbeWiringTests(TechConfidenceCase):
    def _run_check(self, finding, url):
        seen = []

        def fake_run(cmd, timeout=None, **kwargs):
            seen.append(list(cmd))
            return ShellResult(
                0, "Parameter 'id' is 'Generic UNION query (NULL) injection' "
                   "injectable", '', None)

        inputs = {"url": url, "param": "id", "cookie": "session=fixture"}
        with patch.object(_shell, 'run', side_effect=fake_run):
            with runtime.run_context(self.project):
                result = checks.check_sqlmap_injection(finding, inputs, self.project)
        return result, seen

    def test_confident_mysql_pins_dbms_and_records_family(self):
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, 'shop.example.test',
                             'example.test', sid)
        svc = services.ensure_service(self.project.db_path, hid,
                                      'http://shop.example.test:8080')
        for source in ('httpx-td', 'body-sign'):
            self._tech(hid, svc, 'MySQL', source, '8.0')
        result, seen = self._run_check(
            self._finding(service_id=svc), 'http://shop.example.test:8080/s?id=1')
        self.assertEqual(result.verdict, 'confirmed')
        self.assertIn('--dbms=MySQL', seen[0])
        self.assertIn('probe family: rdbms pinned mysql', result.evidence)

    def test_unknown_service_keeps_bounded_generic(self):
        result, seen = self._run_check(
            self._finding('ghost.example.test'), 'http://ghost.example.test/s?id=1')
        self.assertEqual(result.verdict, 'confirmed')
        self.assertFalse(any(a.startswith('--dbms=') for a in seen[0]))
        self.assertIn('probe family: generic', result.evidence)

    def test_conflict_keeps_generic_and_notes_it(self):
        hid, svc = self._service()
        for source in ('httpx-td', 'body-sign'):
            self._tech(hid, svc, 'MySQL', source)
            self._tech(hid, svc, 'Microsoft SQL Server', source)
        result, seen = self._run_check(
            self._finding(service_id=svc), 'http://shop.example.test:8080/s?id=1')
        self.assertEqual(result.verdict, 'confirmed')
        self.assertFalse(any(a.startswith('--dbms=') for a in seen[0]))
        self.assertIn('conflicting rdbms claims', result.evidence)


if __name__ == '__main__':
    unittest.main()
