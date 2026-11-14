"""Deny-first URL/path policy and offline import acceptance."""
import json
from unittest.mock import patch
from app import scope, runtime, scope_import
from test_regressions import ProjectCase


class URLScopeTests(ProjectCase):
    def test_path_scheme_port_and_denies(self):
        cases=[
            ('https://example.test/app',['example.test/app'],True),
            ('http://example.test/app?x=1',['example.test/app'],True),
            ('https://example.test/app/',['example.test/app'],False),
            ('https://example.test/app2',['example.test/app'],False),
            ('https://example.test/api/a',['example.test/api/*'],True),
            ('https://example.test/apiary',['example.test/api/*'],False),
            ('https://example.test:8443/api/a',['example.test/api/*'],False),
            ('https://example.test:8443/api/a',['https://example.test:8443/api/*'],True),
            ('http://example.test:8443/api/a',['https://example.test:8443/api/*'],False),
            ('https://staging.example.test/app',['*.example.test','!staging.example.test'],False),
            ('https://staging.example.test/app',['!staging.example.test','*'],False),
            ('https://example.test/App',['example.test/app'],False),
            ('https://[2001:db8::1]:8443/a',['https://[2001:db8::1]:8443/a'],True),
            ('https://[2001:db8::2]:8443/a',['https://[2001:db8::1]:8443/a'],False),
            ('https://sub.example.test/app',['https://example.test/app'],False),
        ]
        for target,lines,expected in cases:
            with self.subTest(target=target,lines=lines):
                self.assertEqual(scope.is_in_scope(target,lines),expected)

    def test_ambiguous_paths_and_invalid_policy_fail_closed(self):
        for suffix in ('../secret','%2e%2e/secret','%252e%252e/secret','a%2fb','a%5cb','bad%xx','a\\b'):
            self.assertFalse(scope.is_in_scope('https://example.test/api/'+suffix,['example.test/api/*']))
        self.assertFalse(scope.is_in_scope('https://example.test/api/a',['*','https://bad.test:xyz']))
        self.assertFalse(scope.is_in_scope('https://@example.test/api/a',['*']))
        self.assertTrue(scope.is_in_scope('https://example.test/%61pp',['example.test/app']))

    def test_atomic_write_keeps_existing_policy_on_bad_line(self):
        before=(self.root/'.scope').read_bytes()
        with self.assertRaisesRegex(ValueError,'line 2'):
            scope.write_scope(self.root,['*','https://example.test:bad'])
        self.assertEqual((self.root/'.scope').read_bytes(),before)
        self.assertFalse(list(self.root.glob('.scope-*')))

    def test_snapshot_and_bad_runtime_policy(self):
        scope.write_scope(self.root,['https://example.test/api/*','!https://example.test/api/private'])
        with runtime.run_context(self.project):
            scope.write_scope(self.root,['*'])
            with self.assertRaises(PermissionError):
                scope.check_or_raise('https://example.test/api/private',self.root)
            scope.check_or_raise('https://example.test/api/a',self.root)
        with self.assertRaises(ValueError):
            with runtime.run_context(self.project,scope_lines=['*','bad host']):
                self.fail('malformed policy reached run')

    def test_legacy_bare_hosts_and_cidr_preserve_behavior(self):
        self.assertTrue(scope.is_in_scope('http://sub.example.test:9000/a',['example.test']))
        self.assertFalse(scope.is_in_scope('http://sub.example.test/a',['=example.test']))
        self.assertTrue(scope.is_in_scope('http://10.0.0.1:9000/a',['10.0.0.0/24']))
        self.assertTrue(scope.is_in_scope('2001:db8::1',['2001:db8::1']))

    def test_environment_proxy_is_not_used_for_target_traffic(self):
        """HTTP_PROXY in the operator's shell must not receive target traffic.

        Measured on 2026-10-26: the IDE sets HTTP_PROXY=http://127.0.0.1:52179,
        and because `build_opener()` installs the default ProxyHandler when none
        is supplied, every scoped request went through it — 83 of 208 loopback
        responses came back 502 from that proxy and one scan stalled for
        10 462 s. The fix is an explicit empty ProxyHandler; this test pins it.
        """
        import os
        import urllib.request
        captured = {}

        class Stop(Exception):
            pass

        class Opener:
            def open(self, *args, **kwargs):
                raise Stop

        def spy(*handlers):
            captured['handlers'] = handlers
            return Opener()

        with patch.dict(os.environ, {'HTTP_PROXY': 'http://127.0.0.1:52179',
                                     'http_proxy': 'http://127.0.0.1:52179',
                                     'HTTPS_PROXY': 'http://127.0.0.1:52179',
                                     'https_proxy': 'http://127.0.0.1:52179'}):
            scope.write_scope(self.root, ['http://127.0.0.1:1/probe'])
            with runtime.run_context(self.project):
                with patch.object(urllib.request, 'build_opener', spy):
                    with self.assertRaises(Stop):
                        scope.urlopen('http://127.0.0.1:1/probe', timeout=2)
        proxies = [h for h in captured['handlers']
                   if isinstance(h, urllib.request.ProxyHandler)]
        self.assertTrue(proxies, 'urlopen must install an explicit ProxyHandler')
        self.assertEqual(proxies[0].proxies, {},
                         'the environment proxy must not be used for target traffic')

    def test_redirect_into_denied_path_is_not_sent(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        calls=[]
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append(self.path)
                self.send_response(302)
                self.send_header('Location','/private')
                self.end_headers()
            def log_message(self,*args):
                pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        url=f'http://127.0.0.1:{server.server_port}'
        try:
            scope.write_scope(self.root,[url+'/allowed'])
            with runtime.run_context(self.project):
                with self.assertRaises(PermissionError):
                    scope.urlopen(url+'/allowed',timeout=2)
            self.assertEqual(calls,['/allowed'])
        finally:
            server.shutdown();thread.join(3);server.server_close()


class ScopeImportTests(ProjectCase):
    def export(self,rows):
        return json.dumps({'data':[{'id':str(i),'type':'structured-scope','attributes':row}
                                  for i,row in enumerate(rows,1)]})

    def test_hackerone_eligibility_is_not_bounty_and_exclusions_win(self):
        source=self.export([
            {'asset_type':'WILDCARD','asset_identifier':'*.example.test',
             'eligible_for_submission':True,'eligible_for_bounty':False},
            {'asset_type':'DOMAIN','asset_identifier':'staging.example.test',
             'eligible_for_submission':False,'eligible_for_bounty':True}])
        with patch('socket.getaddrinfo',side_effect=AssertionError('import contacted network')):
            plan=scope_import.preview(source,'hackerone',base_lines=scope.load_scope_lines(self.root))
            self.assertTrue(plan['ready'])
            scope_import.apply(self.root,plan,confirm=True)
        lines=scope.load_scope_lines(self.root)
        self.assertFalse(scope.is_in_scope('https://staging.example.test',lines))
        self.assertTrue(scope.is_in_scope('https://api.example.test',lines))
        self.assertFalse(plan['metadata'][0]['eligible_for_bounty'])

    def test_missing_eligibility_and_instructions_require_review(self):
        source=self.export([{'asset_type':'URL','asset_identifier':'https://example.test/app',
                             'instruction':'Only test the app path'}])
        plan=scope_import.preview(source,'hackerone')
        self.assertFalse(plan['ready'])
        with self.assertRaises(ValueError):
            scope_import.apply(self.root,plan,True)
        reviewed=scope_import.preview(source,'hackerone',resolutions={
            '1':{'in_scope':True,'instructions_reviewed':True}})
        self.assertTrue(reviewed['ready'])

    def test_unknown_type_aborts_whole_import_and_never_writes(self):
        before=(self.root/'.scope').read_bytes()
        source=self.export([
            {'asset_type':'DOMAIN','asset_identifier':'example.test','eligible_for_submission':True},
            {'asset_type':'OTHER','asset_identifier':'anything','eligible_for_submission':True}])
        with self.assertRaises(ValueError):
            scope_import.preview(source,'hackerone')
        self.assertEqual((self.root/'.scope').read_bytes(),before)

    def test_csv_explicit_mapping_and_malformed_rows(self):
        source='Asset,Kind,Allowed,Bounty\nexample.test,DOMAIN,true,false\n'
        mapping={'asset':'Asset','type':'Kind','in_scope':'Allowed','bounty':'Bounty'}
        plan=scope_import.preview(source,'bugcrowd_csv',mapping=mapping)
        self.assertEqual(plan['rules'],['=example.test'])
        self.assertTrue(plan['ready'])
        for text,columns in [(source,{}),(source,{'asset':'missing','type':'Kind','in_scope':'Allowed'}),
                             (source+'bad,DOMAIN\n',mapping)]:
            with self.assertRaises(ValueError):
                scope_import.preview(text,'bugcrowd_csv',mapping=columns)

    def test_confirmation_and_stale_preview_refused(self):
        plan=scope_import.preview('https://example.test/app',base_lines=scope.load_scope_lines(self.root))
        with self.assertRaises(ValueError):
            scope_import.apply(self.root,plan)
        scope.write_scope(self.root,['=example.test'])
        with self.assertRaisesRegex(ValueError,'changed after preview'):
            scope_import.apply(self.root,plan,True)



class ScopeUITests(ProjectCase):
    def test_preview_then_confirmation_and_stale_digest(self):
        from app import web
        from fastapi.testclient import TestClient
        client=TestClient(web.app,base_url='http://localhost',client=('127.0.0.1',50000))
        values={'source':'https://example.test/api/*\n!https://example.test/api/private',
                'format':'rules','mapping':'{}','resolutions':'{}','action':'preview'}
        with patch.object(web,'get_project_or_404',return_value=self.project):
            response=client.get('/projects/fixture/scope/import')
            self.assertEqual(response.status_code,200)
            response=client.post('/projects/fixture/scope/import',data=values)
            self.assertEqual(response.status_code,200)
            self.assertIn('Replace policy',response.text)
            plan=scope_import.preview(values['source'],base_lines=scope.load_scope_lines(self.root))
            response=client.post('/projects/fixture/scope/import',
                data={**values,'action':'apply','digest':plan['digest']},follow_redirects=False)
            self.assertEqual(response.status_code,400)
            response=client.post('/projects/fixture/scope/import',
                data={**values,'action':'apply','digest':plan['digest'],'confirm':'on'},follow_redirects=False)
            self.assertEqual(response.status_code,303)
            self.assertEqual(scope.load_scope_lines(self.root),plan['rules'])
            response=client.post('/projects/fixture/scope/import',
                data={**values,'action':'apply','digest':plan['digest'],'confirm':'on'},follow_redirects=False)
            self.assertEqual(response.status_code,400)
