"""Real cross-process admission and deterministic cooldown state-machine tests."""
import concurrent.futures
import json
import multiprocessing
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from app.budget import Budget, detect_signal, identity


def acquire_worker(path, gate, release):
    budget = Budget(path)
    gate.wait(10)
    token, wait = budget.try_acquire('same.test', 'worker')
    release.wait(3)
    return token, wait


class FakeClock:
    def __init__(self):
        self.now = 1000.
    def __call__(self):
        return self.now
    def sleep(self, seconds):
        self.now += seconds


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)/'budget.db'
        self.clock = FakeClock()
        self.budget = Budget(self.path, self.clock, self.clock.sleep)

    def tearDown(self):
        self.temp.cleanup()

    def request(self, status, body=b'', headers=None, source='a'):
        token = self.budget.acquire('example.test', source)
        self.budget.finish(token, status, headers, body)
        return token

    def test_burst_inflight_and_rate(self):
        a, _ = self.budget.try_acquire('example.test','a')
        b, _ = self.budget.try_acquire('example.test','b')
        self.assertTrue(a and b)
        self.clock.sleep(1)
        token, wait = self.budget.try_acquire('example.test','c')
        self.assertIsNone(token)
        self.assertGreater(wait,0)
        self.budget.finish(a,200)
        c, _ = self.budget.try_acquire('example.test','c')
        self.assertTrue(c)
        self.budget.finish(b,200); self.budget.finish(c,200)

    def test_plain_403_and_csrf_never_open_circuit(self):
        for _ in range(7):
            self.request(403,b'CSRF failed')
        state = self.budget.snapshot()[0]
        self.assertEqual(state['rate'],2)
        self.assertEqual(state['circuit_until'],0)
        self.assertIsNone(detect_signal(403,b'Forbidden'))

    def test_repeated_signal_circuit_halfopen_and_recovery(self):
        first = self.request(429)
        self.budget.finish(first,429)  # duplicate observation is ignored
        self.assertEqual(self.budget.snapshot()[0]['rate'],2)
        for _ in range(3):
            self.request(429)
        state = self.budget.snapshot()[0]
        self.assertGreater(state['circuit_until'],self.clock())
        self.clock.now = state['retry_at']
        token,_ = self.budget.try_acquire('example.test','a')
        second,_ = self.budget.try_acquire('example.test','b')
        self.assertTrue(token)
        self.assertIsNone(second)
        self.budget.finish(token,200)
        self.clock.sleep(31)
        token,_ = self.budget.try_acquire('example.test','a')
        self.assertTrue(token)
        self.assertGreater(self.budget.snapshot()[0]['rate'],state['rate'])
        self.budget.finish(token,200)

    def test_retry_after_survives_new_instance_and_exceeds_backoff_cap(self):
        self.request(429,headers={'Retry-After':'500'})
        second = Budget(self.path,self.clock,self.clock.sleep)
        token, wait = second.try_acquire('example.test','b')
        self.assertIsNone(token)
        self.assertEqual(wait,500)
        with self.assertRaises(TimeoutError):
            second.acquire('example.test','b',max_wait=10)

    def test_sources_are_isolated_and_audit_has_no_secrets(self):
        host,a = identity('https://example.test/path?token=canary-secret', {'Cookie':'sid=canary-cookie'})
        _,b = identity('https://example.test/path?token=canary-secret', {'Cookie':'sid=another'})
        self.assertNotEqual(a,b)
        self.request(429,source=a); self.request(429,source=b)
        self.assertEqual(self.budget.snapshot()[0]['rate'],2)
        raw=self.path.read_bytes()
        self.assertNotIn(b'canary-secret',raw)
        self.assertNotIn(b'canary-cookie',raw)

    def test_provider_signatures_and_negative_controls(self):
        for status, body, expected in [
            (403,b'Cloudflare: Sorry, you have been blocked','cloudflare_block'),
            (403,b'Access denied errors.edgesuite.net','akamai_denial'),
            (403,b'Incapsula incident ID','imperva_block'),
            (403,b'captcha','captcha'), (200,b'Cloudflare documentation',None),
            (403,b'CSRF captcha session expired',None)]:
            self.assertEqual(detect_signal(status,body),expected)

    def test_two_processes_share_actual_admission(self):
        # Four independent processes simultaneously compete for a burst of two.
        with multiprocessing.Manager() as manager:
            gate=manager.Event()
            release=manager.Event()
            with concurrent.futures.ProcessPoolExecutor(4) as pool:
                jobs=[pool.submit(acquire_worker,str(self.path),gate,release) for _ in range(4)]
                gate.set()
                results=[job.result(timeout=30) for job in jobs]
        self.assertEqual(sum(bool(token) for token,_ in results),2)
        for token,_ in results:
            if token:
                self.budget.finish(token,200)

    def test_external_active_tool_blocked_before_spawn(self):
        from app.collectors import _shell
        with patch.object(_shell.subprocess,'run') as spawn:
            result=_shell.run(['ffuf','-u','https://example.test/FUZZ'])
        self.assertEqual(result.returncode,126)
        self.assertIn('BUDGET BLOCKED',result.stderr)
        spawn.assert_not_called()
        self.assertFalse(_shell.budget_blocked(['ffuf','-V']))

    def test_transition_requires_same_source_and_configuration_preserves_cooldown(self):
        self.request(200, source='same')
        self.request(403, source='same')
        self.assertEqual(self.budget.snapshot()[0]['rate'],2)
        self.request(403, source='same')
        state=self.budget.snapshot()[0]
        self.assertEqual(state['rate'],1)
        self.budget.configure('example.test', 5, 3, 3)
        self.assertEqual(self.budget.snapshot()[0]['retry_at'],state['retry_at'])
        for rate in (float('nan'),float('inf'),0,-1):
            with self.assertRaises(ValueError):
                self.budget.configure('example.test',rate)

    def test_dns_queries_and_tcp_retry_are_separately_charged(self):
        import dns.nameserver
        import dns.resolver
        from app.budget_io import dns_call
        resolver=dns.resolver.Resolver(configure=False)
        resolver.nameservers=['127.0.0.1']
        seen=[]
        def resolve(*args,**kwargs):
            server=resolver_copy[0]
            server.query('request',1,None,0,False)
            server.query('request',1,None,0,True)
            return []
        resolver_copy=[]
        def fake_resolve(instance,*args,**kwargs):
            resolver_copy.append(instance.nameservers[0])
            return resolve()
        with patch('app.budget.store_path',return_value=self.path), \
             patch.object(dns.nameserver.Do53Nameserver,'query',side_effect=lambda *a,**kw:seen.append(a[4])), \
             patch.object(dns.resolver.Resolver,'resolve',fake_resolve):
            dns_call(resolver.resolve,'example.test','A',resolver=resolver)
        self.assertEqual(seen,[False,True])
        self.assertEqual(self.budget.snapshot()[0]['host'],'dns:127.0.0.1')
        self.assertEqual(self.budget.snapshot()[0]['active'],0)

    def test_dns_negative_answer_is_not_a_transport_failure(self):
        import dns.nameserver
        import dns.resolver
        from app.budget_io import dns_call
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ['127.0.0.1']

        def negative(instance, *args, **kwargs):
            # The DNS transport returned a response (NXDOMAIN), then the
            # resolver raised a normal negative-answer exception.
            instance.nameservers[0].query('request', 1, None, 0, False)
            raise dns.resolver.NXDOMAIN()

        with patch('app.budget.store_path', return_value=self.path), \
             patch.object(dns.nameserver.Do53Nameserver, 'query',
                          return_value=object()), \
             patch.object(dns.resolver.Resolver, 'resolve', negative):
            with self.assertRaises(dns.resolver.NXDOMAIN):
                dns_call(resolver.resolve, 'missing.test', 'A',
                         resolver=resolver)
        with self.budget.transaction() as con:
            raw = con.execute('SELECT state FROM budgets WHERE host=?',
                              ('dns:127.0.0.1',)).fetchone()[0]
        state = json.loads(raw)
        self.assertEqual(state['rate'], 2.0)
        self.assertEqual(state['transport'][-1][1], False)
        self.assertEqual(state['sources']['dns-query']['status'], 200)

        # A half-open circuit must close after a negative answer, not reopen.
        state['half_open'] = True
        state['circuit_until'] = 0
        with self.budget.transaction() as con:
            con.execute('UPDATE budgets SET state=? WHERE host=?',
                        (json.dumps(state), 'dns:127.0.0.1'))
        with patch('app.budget.store_path', return_value=self.path), \
             patch.object(dns.nameserver.Do53Nameserver, 'query',
                          return_value=object()), \
             patch.object(dns.resolver.Resolver, 'resolve', negative):
            with self.assertRaises(dns.resolver.NXDOMAIN):
                dns_call(resolver.resolve, 'missing.test', 'A',
                         resolver=resolver)
        with self.budget.transaction() as con:
            raw = con.execute('SELECT state FROM budgets WHERE host=?',
                              ('dns:127.0.0.1',)).fetchone()[0]
        state = json.loads(raw)
        self.assertFalse(state['half_open'])
        self.assertEqual(state['circuit_until'], 0)

    def test_real_parallel_http_shares_bucket_and_releases(self):
        from contextvars import copy_context
        from app import scope, runtime
        from app.models import Project
        from lab_app import otp_server
        project=Project('budget-fixture','127.0.0.1',Path(self.temp.name),
                        Path(self.temp.name)/'project.db',Path(self.temp.name)/'.scope')
        scope.write_scope(project.project_dir,['=127.0.0.1'])
        with otp_server() as (url,requests), patch('app.budget.store_path',return_value=self.path):
            def get():
                with scope.urlopen(url,timeout=3) as response:
                    self.assertEqual(response.status,200)
                    self.assertIn(b'csrf_token',response.read())
                return time.monotonic()
            started=time.monotonic()
            with runtime.run_context(project), concurrent.futures.ThreadPoolExecutor(4) as pool:
                jobs=[pool.submit(copy_context().run,get) for _ in range(4)]
                times=[job.result(timeout=10) for job in jobs]
            self.assertGreaterEqual(max(times)-started,.85)
            self.assertEqual(Budget(self.path).snapshot()[0]['active'],0)


if __name__=='__main__':
    unittest.main()


class LockContentionRetryTest(unittest.TestCase):
    """A locked budget store is contention, not a collector failure.

    Measured 2026-11-01 on demo.example.test: tech_fingerprint died with
    'database is locked' after 89s because the plain HTTP path had no retry —
    the gateway had one, so the same contention looked like a code fault in a
    different collector.
    """

    def test_a_transient_lock_is_retried_not_raised(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            b = Budget(Path(tmp) / 'budget.sqlite3')
            calls = {'n': 0}
            real = b.try_acquire

            def flaky(host, source, context=None):
                calls['n'] += 1
                if calls['n'] <= 2:
                    raise sqlite3.OperationalError('database is locked')
                return real(host, source, context)

            with patch.object(b, 'try_acquire', side_effect=flaky), \
                    patch.object(b, 'sleep', lambda s: None):
                token = b.acquire('contention.test', 'test', max_wait=5)
        self.assertTrue(token)
        self.assertEqual(calls['n'], 3)

    def test_the_retry_gives_up_within_the_wait_budget(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            b = Budget(Path(tmp) / 'budget.sqlite3')
            with patch.object(b, 'try_acquire',
                              side_effect=sqlite3.OperationalError('locked')), \
                    patch.object(b, 'sleep', lambda s: None):
                with self.assertRaises(sqlite3.OperationalError):
                    b.acquire('contention.test', 'test', max_wait=0)
