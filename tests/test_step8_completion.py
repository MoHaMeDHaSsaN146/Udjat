"""STEP8 negative controls: policy claims, authenticated replay and remote-mode edges."""
import asyncio
import base64
from collections import deque
import os
from unittest.mock import patch
from app import checks,security
from test_regressions import ProjectCase


class VerdictControlsTests(ProjectCase):
    def test_fixed_allowed_origin_with_credentials_is_not_null_origin_acceptance(self):
        def request(method,url,**kwargs):
            return 200,{'access-control-allow-origin':'https://trusted.invalid',
                        'access-control-allow-credentials':'true'},'public'
        with patch.object(checks,'_http',side_effect=request):
            result=checks.check_cors_live_probe({'hostname':'example.test'}, {'url':'https://example.test/'}, self.project)
        self.assertEqual(result.verdict,'not_found')

    def test_failed_cors_probes_cannot_be_negative_evidence(self):
        def request(method,url,**kwargs):
            if (kwargs.get('headers') or {}).get('Origin'):
                raise OSError('fixture transport unavailable')
            return 200,{},'baseline'
        with patch.object(checks,'_http',side_effect=request):
            result=checks.check_cors_live_probe({'hostname':'example.test'}, {'url':'https://example.test/'}, self.project)
        self.assertEqual(result.verdict,'inconclusive')

    def test_cors_signal_excerpt_comes_from_the_confirming_exchange(self):
        def request(method,url,**kwargs):
            origin=(kwargs.get('headers') or {}).get('Origin')
            name='CANARY RESPONSE' if origin==checks.CORS_CANARY_ORIGIN and method=='GET' else 'OTHER RESPONSE'
            kwargs['capture'].append(checks.HTTPExchange(f'{method} {url}',name))
            headers={'access-control-allow-origin':origin,'access-control-allow-credentials':'true'} if name=='CANARY RESPONSE' else {}
            return 200,headers,'public'
        with patch.object(checks,'_http',side_effect=request):
            result=checks.check_cors_live_probe({'hostname':'example.test'}, {'url':'https://example.test/'}, self.project)
        self.assertEqual(result.verdict,'confirmed')
        self.assertEqual(result.response_excerpt,'CANARY RESPONSE')
        self.assertIn('not verified',result.summary)

    def replay(self,mode,**extra):
        marker='PRIVATE-ACCOUNT-CANARY'
        inputs={'url':'https://example.test/protected','confirm':'on','old_cookie':'sid=OLD_SECRET',
                'new_cookie':'sid=NEW_SECRET','protected_marker':marker}
        inputs.update(extra)
        def request(method,url,**kwargs):
            cookie=(kwargs.get('headers') or {}).get('Cookie','')
            if mode=='public':
                return 200,{},marker
            if not cookie:
                return 401,{},'denied'
            if mode=='new-login' or ('OLD' in cookie and mode=='old-login'):
                return 200,{},'sign in form'
            return 200,{},marker
        with patch.object(checks,'_http',side_effect=request) as sent:
            result=checks.check_session_invalidation({'hostname':'example.test'},inputs,self.project)
        return result,sent.call_count

    def test_public_resource_and_login_200_cannot_confirm_session_access(self):
        for mode,count in [('public',1),('new-login',2),('old-login',3)]:
            result,actual=self.replay(mode)
            self.assertEqual(result.verdict,'inconclusive')
            self.assertEqual(actual,count)

    def test_identical_cookies_and_missing_canary_refused_before_network(self):
        for changed in [{'new_cookie':'sid=OLD_SECRET'},{'protected_marker':''}]:
            result,count=self.replay('private',**changed)
            self.assertEqual(result.verdict,'error')
            self.assertEqual(count,0)

    def test_cookie_components_and_replay_markers_are_redacted(self):
        values=checks._input_secrets({'old_cookie':'sid=OLD_SECRET; other=OTHER_SECRET',
            'new_cookie':'sid=NEW_SECRET','protected_marker':'PRIVATE-CANARY'})
        text=checks._redact('OLD_SECRET OTHER_SECRET NEW_SECRET PRIVATE-CANARY',values)
        self.assertNotIn('SECRET',text)
        self.assertNotIn('PRIVATE-CANARY',text)

    def test_refused_login_cannot_confirm_fixation_from_set_cookie(self):
        with patch.object(checks,'fetch_form_state',return_value=({'sid':'fixture-pre'},{})),patch.object(checks,'_http',return_value=(403,{'set-cookie':'sid=fixture-pre'},'CSRF denied')):
            result=checks.check_session_fixation({'hostname':'example.test'},
                {'url':'https://example.test/login','username':'fixture','password':'fixture-password'},self.project)
        self.assertEqual(result.verdict,'inconclusive')

    def test_cookie_name_case_does_not_break_url_fixation_probe(self):
        with patch.object(checks,'fetch_form_state',return_value=({'SID':'fixture-pre'},{})),patch.object(checks,'_http',side_effect=[
            (302,{'set-cookie':'SID=fixture-post'},''),(302,{'set-cookie':'SID=fixture-pre'},'')]):
            result=checks.check_session_fixation({'hostname':'example.test'},
                {'url':'https://example.test/login','username':'fixture','password':'fixture-password','cookie_name':'sid'},self.project)
        self.assertEqual(result.verdict,'confirmed')


class RemoteGuardTests(ProjectCase):
    def call(self,guard,headers,kind='http',scheme='https',method='GET'):
        sent=[]
        async def send(message):
            sent.append(message)
        async def receive():
            return {'type':'http.request'}
        scope={'type':kind,'client':('203.0.113.2',1234),'scheme':scheme,'method':method,
            'headers':[(k.encode(),v.encode('latin-1')) for k,v in headers.items()]}
        asyncio.run(guard(scope,receive,send))
        return sent

    def app(self):
        async def response(scope,receive,send):
            if scope['type']=='websocket':
                await send({'type':'websocket.accept'})
            else:
                await send({'type':'http.response.start','status':200,'headers':[]})
                await send({'type':'http.response.body','body':b'ok'})
        return security.AccessGuard(response)

    def test_https_cookie_is_secure_derived_and_unicode_basic_supported(self):
        token='fixture-\u0645\u062d\u0645\u062f'
        header='Basic '+base64.b64encode(('operator:'+token).encode()).decode()
        with patch.dict(os.environ,{'UDJAT_ACCESS_TOKEN':token}):
            sent=self.call(self.app(),{'host':'box.local','authorization':header})
        self.assertEqual(sent[0]['status'],200)
        cookie=dict(sent[0]['headers'])[b'set-cookie']
        self.assertNotIn(token.encode(),cookie)
        self.assertIn(b'; Secure',cookie)
        self.assertIn(b'HttpOnly',cookie)

    def test_ws_strict_origin_and_cross_scheme_and_rotation(self):
        guard=self.app()
        cookie=security.WS_COOKIE_NAME+'='+security._ws_cookie_value('fixture-secret')
        with patch.dict(os.environ,{'UDJAT_ACCESS_TOKEN':'fixture-secret','UDJAT_REQUIRE_ORIGIN':'1'}):
            self.assertEqual(self.call(guard,{'host':'box.local','cookie':cookie},'websocket','wss')[0]['type'],'websocket.close')
            self.assertEqual(self.call(guard,{'host':'box.local','cookie':cookie,'origin':'http://box.local'},'websocket','wss')[0]['type'],'websocket.close')
            self.assertEqual(self.call(guard,{'host':'box.local','cookie':cookie,'origin':'https://box.local'},'websocket','wss')[0]['type'],'websocket.accept')
        with patch.dict(os.environ,{'UDJAT_ACCESS_TOKEN':'rotated-secret'}):
            self.assertEqual(self.call(guard,{'host':'box.local','cookie':cookie,'origin':'https://box.local'},'websocket','wss')[0]['type'],'websocket.close')

    def test_non_ascii_ws_cookie_is_rejected_without_crashing(self):
        with patch.dict(os.environ,{'UDJAT_ACCESS_TOKEN':'fixture-secret'}):
            sent=self.call(self.app(),{'host':'box.local','cookie':security.WS_COOKIE_NAME+'=é'},'websocket','wss')
        self.assertEqual(sent[0]['type'],'websocket.close')

    def test_empty_expired_counter_entries_do_not_crash_eviction(self):
        guard=self.app()
        guard._failures={'expired':deque()}
        for index in range(1024):
            guard._record_failure(str(index),1000.0)
        self.assertLessEqual(len(guard._failures),1024)
        guard._failures['expired-again']=deque([0])
        self.assertFalse(guard._peer_blocked('expired-again',1000))
        self.assertNotIn('expired-again',guard._failures)
