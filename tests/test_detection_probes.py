"""Regression controls for the live-lab detection gaps; no external network."""
import base64
import hashlib
import json
import re
import time
import urllib.parse
from unittest.mock import patch

from app import checks, detection_probes as probes
from test_regressions import ProjectCase


class DetectionProbeTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.finding = {'hostname':'example.test','kind':'endpoint','category':'INFO',
                        'value':'test','endpoint_path':'/module','raw_json':'{}'}
        self.inputs = {'url':'http://example.test/module','cookie':'sid=private', 'confirm':'on'}

    def run_probe(self, func, fake, **extra):
        calls=[]
        def transport(method,url,**kw):
            calls.append((method,url,kw))
            if kw.get('capture') is not None:
                kw['capture'].append(checks.HTTPExchange(method+' '+url,'HTTP response'))
            return fake(method,url,kw,len(calls))
        with patch.object(checks,'_http',side_effect=transport):
            output=func(self.finding,self.inputs | extra,self.project)
        return output,calls

    def test_lfi_canary_repeated_and_absent_controls(self):
        marker='Known harmless lab phrase'
        def http(method,url,kw,index):
            value=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get('page',[''])[0]
            return 200,{},marker if value=='../../public/canary.txt' else 'normal'
        output,calls=self.run_probe(probes.check_lfi_canary,http,param='page',canary_path='../../public/canary.txt',canary_marker=marker)
        self.assertEqual(output.verdict,'confirmed'); self.assertEqual(len(calls),4)
        self.assertTrue(all(c[2]['headers']['Cookie']=='sid=private' for c in calls))
        self.assertNotIn('private',output.evidence)

    def test_lfi_cannot_confirm_reflected_baseline_marker(self):
        output,calls=self.run_probe(probes.check_lfi_canary,lambda *args:(200,{},'Known harmless lab phrase'),
            param='page',canary_path='../../public/canary.txt',canary_marker='Known harmless lab phrase')
        self.assertEqual(output.verdict,'inconclusive'); self.assertEqual(len(calls),1)

    def test_login_redirect_never_becomes_lfi_negative(self):
        output,calls=self.run_probe(probes.check_lfi_canary,lambda *args:(302,{'location':'/login.php'},''),
            param='page',canary_path='../canary.txt',canary_marker='Known harmless lab phrase')
        self.assertEqual(output.verdict,'inconclusive'); self.assertEqual(len(calls),1)

    def test_stored_markup_requires_independent_get(self):
        stored=[]
        def http(method,url,kw,index):
            if index==1:return 200,{},'<form method="post"><input name="name"><textarea name="message"></textarea><input name="save" type="submit"></form>'
            if method=='POST':
                data=urllib.parse.parse_qs(kw['body'].decode());stored.append(data['message'][0])
                self.assertEqual(data['save'],['Save']); return 200,{},'accepted'
            return 200,{},stored[0]
        output,calls=self.run_probe(probes.check_stored_markup,http,param='message',fields=json.dumps({'name':'test','save':'Save'}))
        self.assertEqual(output.verdict,'confirmed');self.assertEqual([x[0] for x in calls],['GET','POST','GET'])
        self.assertNotIn('<script',stored[0]);self.assertIn('browser script execution untested',output.summary)

    def test_stored_reflection_on_post_is_not_persistence(self):
        def http(method,url,kw,index):
            if index==1:return 200,{},'<form method="post"><textarea name="message"></textarea></form>'
            return (200,{},kw['body'].decode()) if method=='POST' else (200,{},'clean')
        output,_=self.run_probe(probes.check_stored_markup,http,param='message')
        self.assertEqual(output.verdict,'inconclusive')

    def test_cross_service_form_never_gets_credentials(self):
        output,calls=self.run_probe(probes.check_stored_markup,lambda *args:(200,{},'<form method="post" action="http://other.test/save"><textarea name="message"></textarea></form>'),param='message')
        self.assertEqual(output.verdict,'inconclusive'); self.assertEqual(len(calls),1)

    def test_weak_ids_held_out_prediction(self):
        def http(method,url,kw,index):return (200,{'set-cookie':f'generated={index}; Path=/'},'')
        output,calls=self.run_probe(probes.check_weak_session,http,cookie_name='generated')
        self.assertEqual(output.verdict,'confirmed');self.assertEqual(len(calls),7)
        self.assertNotIn('generated=',output.evidence)

    def test_weak_ids_small_nonconstant_sequence_not_declared_secure(self):
        def http(method,url,kw,index):return (200,{'set-cookie':f'generated={index**2}; Path=/'},'')
        output,_=self.run_probe(probes.check_weak_session,http,cookie_name='generated')
        self.assertEqual(output.verdict,'inconclusive')

    def test_weak_ids_server_clock_is_confirmed(self):
        # PracticeA at `medium` sets the identifier to time(): every sample is the
        # current second, so the series is not a counter but IS derivable.
        now=int(time.time())
        def http(method,url,kw,index):
            return (200,{'set-cookie':f'generated={now+index}; Path=/'},'')
        with patch.object(probes.time,'time',return_value=now+3):
            output,calls=self.run_probe(probes.check_weak_session,http,cookie_name='generated')
        self.assertEqual(output.verdict,'confirmed')
        self.assertIn('clock',output.summary)
        self.assertEqual(len(calls),7)

    def test_weak_ids_hash_of_a_counter_is_confirmed(self):
        # PracticeA at `high` sets the identifier to md5(n) for consecutive n.
        def http(method,url,kw,index):
            value=hashlib.md5(str(index).encode()).hexdigest()
            return (200,{'set-cookie':f'generated={value}; Path=/'},'')
        output,calls=self.run_probe(probes.check_weak_session,http,cookie_name='generated')
        self.assertEqual(output.verdict,'confirmed')
        self.assertIn('md5(counter)',output.summary)
        self.assertEqual(len(calls),7)

    def test_weak_ids_random_hex_is_never_confirmed(self):
        # MANDATORY acceptance case: PracticeA at `impossible` issues a random
        # 40-hex identifier. A detector that confirms here is worse than no
        # detector, because it would report a strong target as broken.
        values=[hashlib.sha1(f'salt-{i}'.encode()).hexdigest() for i in range(1,7)]
        def http(method,url,kw,index):
            # index 1 is the baseline GET; the six samples are 2..7.
            return (200,{'set-cookie':f'generated={values[index-2]}; Path=/'},'')
        output,_=self.run_probe(probes.check_weak_session,http,cookie_name='generated')
        self.assertEqual(output.verdict,'inconclusive')

    def test_brute_three_wrong_attempts_two_second_floors(self):
        passwords=[]
        def http(method,url,kw,index):
            if index==1:return 200,{},'<form method="get"><input name="username"><input type="password" name="password"><input type="submit" name="Login" value="Login"></form>'
            data=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            passwords.append(data['password'][0]); self.assertEqual(data['username'],['admin'])
            return 200,{},'Rejected login'
        with patch.object(probes.time,'sleep') as sleep:
            output,calls=self.run_probe(probes.check_login_throttle,http,username='admin',user_field='username',pass_field='password',failure_marker='Rejected login')
        self.assertEqual(output.verdict,'inconclusive');self.assertEqual(len(passwords),3)
        self.assertTrue(all(x.startswith('udjat-deliberately-wrong-') for x in passwords))
        self.assertEqual([x.args for x in sleep.call_args_list],[(2,),(2,)])

    def test_throttle_stops_after_first_signal(self):
        def http(method,url,kw,index):
            return (200,{},'<form method="post"><input type="password" name="password"></form>') if index==1 else (429,{'retry-after':'10'},'')
        output,calls=self.run_probe(probes.check_login_throttle,http,username='admin',user_field='username',pass_field='password',failure_marker='Rejected login')
        self.assertEqual(len(calls),2);self.assertEqual(output.verdict,'inconclusive')

    def test_rate_limit_headers_are_evidence_not_extra_attempts(self):
        def http(method,url,kw,index):
            if index==1:
                return 200,{},'<form method="post"><input name="username"><input type="password" name="password"></form>'
            return 200,{'x-ratelimit-limit':'5',
                        'x-ratelimit-remaining':str(4-index)},'Rejected login'
        with patch.object(probes.time,'sleep'):
            output,calls=self.run_probe(probes.check_login_throttle,http,
                username='admin',user_field='username',pass_field='password',
                failure_marker='Rejected login')
        self.assertEqual(output.verdict,'inconclusive')
        self.assertEqual(len(calls),4)  # baseline + exactly three attempts
        self.assertIn('x-ratelimit-remaining', output.evidence)
        self.assertIn('rate_limit_remaining', output.evidence)
        self.assertNotIn('confirmed', output.verdict)

    def test_role_page_needs_anonymous_and_privileged_controls(self):
        def http(method,url,kw,index):return (302,{},'') if index==1 else (200,{},'Protected administration marker')
        output,calls=self.run_probe(probes.check_role_page,http,cookie_a='sid=admin',cookie_b='sid=own-user',role_a='admin',role_b='user',protected_marker='Protected administration marker')
        self.assertEqual(output.verdict,'confirmed');self.assertEqual(len(calls),3)
        self.assertIn('Page-level',output.summary)

    def test_role_page_public_marker_is_not_bypass_proof(self):
        output,calls=self.run_probe(probes.check_role_page,lambda *args:(200,{},'Protected administration marker'),cookie_a='sid=admin',cookie_b='sid=own-user',role_a='admin',role_b='user',protected_marker='Protected administration marker')
        self.assertEqual(output.verdict,'inconclusive');self.assertEqual(len(calls),1)

    def test_base64_requires_two_fresh_plaintext_outputs(self):
        def http(method,url,kw,index):
            if index==1:return 200,{},'normal'
            data=urllib.parse.parse_qs(kw['body'].decode());self.assertEqual(data['direction'],['encode'])
            return 200,{},'<pre>'+base64.b64encode(data['message'][0].encode()).decode()+'</pre>'
        output,calls=self.run_probe(probes.check_encoding_oracle,http,param='message',fields='{"direction":"encode"}')
        self.assertEqual(output.verdict,'confirmed');self.assertEqual(len(calls),3)

    def test_command_split_marker_rejects_verbatim_echo(self):
        def http(method,url,kw,index):return 200,{},kw.get('body',b'').decode()
        with patch.object(checks,'_http',side_effect=lambda method,url,**kw:http(method,url,kw,0)):
            output=probes.command_marker(self.finding,self.inputs | {'param':'ip','data':'ip=127.0.0.1&Submit=Submit'},self.project,'sid=private','blocked')
        self.assertEqual(output.verdict,'inconclusive')

    def test_command_two_split_markers_confirm_without_shell_session(self):
        calls=[]
        def http(method,url,**kw):
            data=urllib.parse.parse_qs(kw.get('body',b'').decode());value=data['ip'][0];calls.append(value)
            if '; printf' not in value:return 200,{},'baseline'
            a,b=value.split()[-2:]; return 200,{},a+b
        with patch.object(checks,'_http',side_effect=http):
            output=probes.command_marker(self.finding,self.inputs | {'param':'ip','data':'ip=127.0.0.1&Submit=Submit'},self.project,'sid=private','blocked')
        self.assertEqual(output.verdict,'confirmed');self.assertEqual(len(calls),3)
        self.assertFalse(any('sleep' in v or '/etc/' in v for v in calls))

    def test_all_new_probes_require_runner_confirmation_before_traffic(self):
        names=['lfi-canary-probe','stored-markup-probe','weak-session-id-probe','login-throttle-probe','role-page-access-probe','encoding-oracle-probe']
        for name in names:
            self.assertTrue(checks.is_automated(name));self.assertTrue(checks.needs_second_confirmation(name))
            self.assertIsNotNone(checks._validate_inputs(name,{'url':'http://example.test/module'}))

    def test_sqli_original_baseline_and_small_repeatable_difference(self):
        seen=[]
        def http(method,url,**kw):
            v=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['id'][0];seen.append(v)
            if kw.get('capture') is not None:kw['capture'].append(checks.HTTPExchange('GET '+url,''))
            pre='static page '*400
            if v.endswith("'1'='2"):return 200,{},pre
            if v.endswith("'"):return 500,{},''
            return 200,{},pre+'<pre>ID: '+v+'<br>First name: Alice<br>Surname: Test</pre>'
        with patch.object(checks,'_http',side_effect=http):
            output=checks._sqli_in_house_probe(self.finding,self.project,'http://example.test/s?id=1','id','sid=private','cookies=[sid]','blocked')
        self.assertEqual(output.verdict,'confirmed');self.assertEqual(seen[0],'1')
        # The context sweep adds one probe per quoting shape before the
        # boolean pair, so the count is no longer 6; what must hold is the
        # benign value going first and the whole probe staying inside budget.
        self.assertLessEqual(len(seen),checks.SQLI_IN_HOUSE_BUDGET)

    def test_sqli_context_sweep_finds_a_parenthesised_close(self):
        # PracticeC closes as `'))`: a bare `'` probe returns a page with no
        # SQL error, so the old single-shape probe reported "not injectable"
        # on a value a hand test proved injectable.
        sent=[]
        def http(method,url,**kw):
            v=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['q'][0]
            sent.append(v)
            if v.endswith("'))"):
                return 500,{},'SQLITE_ERROR: unrecognized token near the query'
            return 200,{},'<pre>'+v+'</pre>'
        with patch.object(checks,'_http',side_effect=http):
            output=checks._sqli_in_house_probe(self.finding,self.project,
                'http://example.test/rest/products/search?q=apple','q','','','blocked')
        self.assertEqual(output.verdict,'confirmed')
        self.assertIn("quote then two parens", output.summary)
        self.assertIn("prefix=", output.summary)
        self.assertIn("-- -", output.summary)

    def test_sqli_json_body_and_auth_headers_are_sent(self):
        calls=[]
        def http(method,url,**kw):
            calls.append((method,url,kw))
            data=json.loads(kw['body'].decode())
            if "'" in data['email']:
                return 500,{},'SQLITE_ERROR: unrecognized token near the query'
            return 200,{},'<pre>ok</pre>'
        with patch.object(checks,'_http',side_effect=http):
            output=checks._sqli_in_house_probe(
                self.finding,self.project,'http://example.test/rest/user/login',
                'email','','','blocked',data='{"email":"alice@example.test"}',
                content_type='application/json',
                headers='{"Authorization":"Bearer test","Cookie":"sid=private"}')
        self.assertEqual(output.verdict,'confirmed')
        method,_,kw=calls[0]
        self.assertEqual(method,'POST')
        self.assertEqual(kw['headers']['Authorization'],'Bearer test')
        self.assertEqual(kw['headers']['Cookie'],'sid=private')
        self.assertEqual(json.loads(kw['body'].decode())['email'],'alice@example.test')

    def test_sqli_input_echo_only_cannot_confirm(self):
        def http(method,url,**kw):
            v=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['id'][0]
            return 200,{},'<pre>ID: '+v+'<br>no result</pre>'
        with patch.object(checks,'_http',side_effect=http):
            output=checks._sqli_in_house_probe(self.finding,self.project,'http://example.test/s?id=1','id','','','blocked')
        self.assertEqual(output.verdict,'not_found')

    def test_cookie_carried_and_login_not_found_guard_in_existing_checks(self):
        for func,extra in [(checks.check_lfi_traversal_probe,{'param':'page'}),(checks.check_upload_probe,{'field':'file'}),(checks.check_transport_hygiene,{})]:
            output,calls=self.run_probe(func,lambda *args:(302,{'location':'/login.php'},''),**extra)
            self.assertEqual(output.verdict,'inconclusive');self.assertEqual(len(calls),1)
            self.assertEqual(calls[0][2]['headers']['Cookie'],'sid=private')

    def test_upload_submit_fields_and_relative_path_fetch(self):
        marker=[]
        def http(method,url,kw,index):
            if method=='POST':
                body=kw['body'].decode();self.assertIn('name="Upload"',body)
                filename=re.search('filename="([^"]+)"',body).group(1)
                tag=filename.split('-')[1].split('.')[0];marker.append('udjat-upload-'+tag)
                return 200,{},'../../uploads/'+filename+' successfully uploaded'
            self.assertTrue(url.startswith('http://example.test/uploads/'))
            return 200,{'content-type':'text/html'},marker[0]
        output,calls=self.run_probe(checks.check_upload_probe,http,fields='{"Upload":"Upload","MAX_FILE_SIZE":"100000"}')
        self.assertEqual(output.verdict,'confirmed');self.assertEqual(len(calls),2)

    def test_time_based_payload_is_confirmed_by_measured_delay(self):
        # The corpus carries SLEEP/WAITFOR/pg_sleep shapes; a delay measured
        # against the baseline's own elapsed time is evidence, and a slow
        # target that is uniformly slow is not.
        import time as _t
        def http(method,url,**kw):
            v=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['q'][0]
            if 'SLEEP(5)' in v.upper() or 'PG_SLEEP' in v.upper():
                _t.sleep(0.35)
                return 200,{},'<pre>ok</pre>'
            return 200,{},'<pre>ok</pre>'
        old = checks.SQLI_TIME_DELAY
        checks.SQLI_TIME_DELAY = 0.3
        try:
            with patch.object(checks,'_http',side_effect=http):
                output=checks._sqli_in_house_probe(self.finding,self.project,
                    'http://example.test/s?q=apple','q','','','blocked')
        finally:
            checks.SQLI_TIME_DELAY = old
        self.assertEqual(output.verdict,'confirmed')
        self.assertIn('time-based', output.summary)

    def test_json_sink_needs_parsed_value_and_dom_sink(self):
        def http(method,url,kw,index):
            if index==1:
                return 200,{'content-type':'text/html'},'<div id="result"></div>'
            title=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['title'][0]
            body=("var JSONResponseString = '{\"movies\":[{\"response\":\""+title+
                  "\"}]}'; var x=JSON.parse(JSONResponseString); "
                  "document.getElementById('result').innerHTML=x.movies[0].response;")
            return 200,{'content-type':'text/html'},body
        output,calls=self.run_probe(checks.check_reflected_json_marker,http,param='title')
        self.assertEqual(output.verdict,'confirmed');self.assertEqual(len(calls),2)
        self.assertIn('json_documents=1',output.evidence)
        self.assertIn('dom_sink=True',output.evidence)

    def test_json_reflection_without_dom_sink_is_inconclusive(self):
        def http(method,url,kw,index):
            if index==1:return 200,{'content-type':'application/json'},'{}'
            title=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['title'][0]
            return 200,{'content-type':'application/json'},json.dumps({'response':title})
        output,_=self.run_probe(checks.check_reflected_json_marker,http,param='title')
        self.assertEqual(output.verdict,'inconclusive')
        self.assertIn('no client DOM sink',output.summary)

    def test_json_encoded_value_is_not_confirmed(self):
        def http(method,url,kw,index):
            if index==1:return 200,{'content-type':'text/html'},'clean'
            value=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['title'][0]
            escaped=value.replace('<','&lt;').replace('>','&gt;')
            body=json.dumps({'response':escaped})
            return 200,{'content-type':'text/html'},"var JSONResponseString='"+body+"';innerHTML=x"
        output,_=self.run_probe(checks.check_reflected_json_marker,http,param='title')
        self.assertEqual(output.verdict,'not_found')
        self.assertIn('encoded_only=True',output.evidence)

    def test_direct_file_access_is_anonymous_and_content_shaped(self):
        def http(method,url,kw,index):
            if index==1:return 200,{'content-type':'text/html'},'Only authorized users have access to this folder.'
            self.assertNotIn('Cookie',kw.get('headers') or {})
            return 200,{'content-type':'application/pdf'},'%PDF-canary'
        output,calls=self.run_probe(checks.check_direct_file_access,http,
            file_url='http://example.test/documents/guide.pdf')
        self.assertEqual(output.verdict,'confirmed');self.assertEqual(len(calls),2)
        self.assertIn('anonymous=yes',output.evidence)

    def test_direct_file_login_redirect_is_not_a_bypass(self):
        def http(method,url,kw,index):
            if index==1:return 200,{},'Only authorized users have access'
            return 302,{'location':'/login.php'},''
        output,_=self.run_probe(checks.check_direct_file_access,http,
            file_url='http://example.test/documents/guide.pdf')
        self.assertEqual(output.verdict,'not_found')

    def test_direct_file_page_uses_the_cookie_and_the_file_stays_anonymous(self):
        def http(method,url,kw,index):
            if index==1:return 200,{'content-type':'text/html'},'Only authorized users have access to this folder.'
            return 200,{'content-type':'application/pdf'},'%PDF-canary'
        output,calls=self.run_probe(checks.check_direct_file_access,http,
            file_url='http://example.test/documents/guide.pdf')
        self.assertEqual(output.verdict,'confirmed')
        self.assertEqual('sid=private',(calls[0][2].get('headers') or {}).get('Cookie'))
        self.assertNotIn('Cookie',calls[1][2].get('headers') or {})
        self.assertIn('page_cookie=operator',output.evidence)

    def test_direct_file_page_falls_back_to_the_bound_session(self):
        def http(method,url,kw,index):
            if index==1:return 200,{'content-type':'text/html'},'Only authorized users have access'
            return 200,{'content-type':'application/pdf'},'%PDF'
        with patch.object(checks,'_bound_session_cookie',return_value='bound=77'):
            output,calls=self.run_probe(checks.check_direct_file_access,http,
                url='http://example.test/module', cookie='',
                file_url='http://example.test/documents/guide.pdf')
        self.assertEqual('bound=77',(calls[0][2].get('headers') or {}).get('Cookie'))

    def test_direct_file_detection_does_not_depend_on_path_or_file_name(self):
        def http(method,url,kw,index):
            if index==1:
                return 200,{'content-type':'text/html'},'Members only beyond this point'
            self.assertTrue(url.endswith('/portal/v3/assets/contract-2026.pdf'),url)
            return 200,{'content-type':'application/octet-stream'},'%PDF-real'
        output,calls=self.run_probe(checks.check_direct_file_access,http,
            url='https://example.test/portal/v3/assets',
            restriction_marker='members only',
            file_url='https://example.test/portal/v3/assets/contract-2026.pdf')
        self.assertEqual(output.verdict,'confirmed',output.summary)

    def test_user_agent_gate_differential_is_confirmed(self):
        def http(method,url,kw,index):
            ua=(kw.get('headers') or {}).get('User-Agent','')
            body=('This is a smartphone or a tablet' if 'iPhone' in ua
                  else 'This is not a smartphone')
            return 200,{},body
        output,calls=self.run_probe(checks.check_user_agent_access,http)
        self.assertEqual(output.verdict,'confirmed');self.assertEqual(len(calls),2)
        self.assertIn('allowed_marker=True',output.evidence)

    def test_user_agent_requests_carry_the_operator_cookie(self):
        def http(method,url,kw,index):
            ua=(kw.get('headers') or {}).get('User-Agent','')
            return 200,{},('mobile view' if 'iPhone' in ua else 'desktop only')
        output,calls=self.run_probe(checks.check_user_agent_access,http,
            allowed_marker='mobile view', denied_marker='desktop only')
        self.assertEqual('confirmed',output.verdict)
        for call in calls:
            self.assertEqual('sid=private',
                             (call[2].get('headers') or {}).get('Cookie'),call[1])
        self.assertIn('cookie=operator',output.evidence)

    def test_user_agent_detection_does_not_depend_on_names(self):
        def http(method,url,kw,index):
            ua=(kw.get('headers') or {}).get('User-Agent','')
            return 200,{},('tablet layout' if 'iPad' in ua else 'unsupported device')
        output,calls=self.run_probe(checks.check_user_agent_access,http,
            url='https://example.test/api/v8/render',
            allowed_ua='Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)',
            allowed_marker='tablet layout', denied_marker='unsupported device')
        self.assertEqual('confirmed',output.verdict,output.summary)

    def test_cookie_markup_without_consumer_is_inconclusive(self):
        def http(method,url,kw,index):
            if index==1:return 200,{},'clean'
            value=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['genre'][0]
            return 200,{'set-cookie':'movie_genre='+urllib.parse.quote(value)+'; Path=/'},'set'
        output,calls=self.run_probe(checks.check_cookie_markup_sink,http,
            param='genre',cookie_name='movie_genre')
        self.assertEqual(output.verdict,'inconclusive');self.assertEqual(len(calls),2)
        self.assertIn('no consumer page',output.summary)
