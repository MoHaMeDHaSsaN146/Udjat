"""Independent policy checks on operator-owned disposable canary fixtures."""
import base64
import hashlib
import hmac
import json
import secrets
import time
import urllib.request
import urllib.error
from urllib.parse import urlsplit
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from app import runtime, scope

BRANCHES = ('cors','csp','jwt','cache')


def http_request(method,url,headers,body):
    """Preserve all enforced CSP policies and use the normal budget transport."""
    from app.budget_http import handlers
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args):
            return None
    req=urllib.request.Request(url,data=body,headers=headers,method=method)
    try:
        response=urllib.request.build_opener(NoRedirect(),*handlers()).open(req,timeout=5)
    except urllib.error.HTTPError as exc:
        response=exc
    with response:
        received={k.lower():v for k,v in response.headers.items()}
        for name in ('content-security-policy','content-security-policy-report-only'):
            values=response.headers.get_all(name)
            if values:
                received[name]=','.join(values)
        return response.code,received,response.read(200000).decode('utf-8','replace')


def plan(project, inputs):
    url = inputs.get('url','')
    parts = urlsplit(url)
    if parts.query or parts.fragment or not parts.path.endswith('/udjat-policy/{namespace}'):
        raise ValueError('use an isolated /udjat-policy/{namespace} fixture URL')
    if inputs.get('disposable')!='on' or inputs.get('fixture_contract')!='udjat-policy-v1':
        raise PermissionError('disposable fixture acknowledgement required')
    selected = inputs.get('branches',list(BRANCHES))
    if not isinstance(selected,list) or not selected or len(selected)!=len(set(selected)) or any(x not in BRANCHES for x in selected):
        raise ValueError('choose distinct cors/csp/jwt/cache branches')
    target = url.replace('{namespace}','preview-canary')
    scope.check_or_raise(target,project.project_dir)
    digest = hashlib.sha256(json.dumps({'inputs':{k:v for k,v in inputs.items() if k not in ('confirm','preview_digest')},
        'scope':scope.load_scope_lines(project.project_dir)},sort_keys=True).encode()).hexdigest()
    count = 2+sum({'cors':5,'csp':1,'jwt':5,'cache':10}[x] for x in selected)+(1 if inputs.get('oast_session') and 'jwt' in selected else 0)
    return {'kind':'policy','digest':digest,'service_url':target,'count':count,
        'summary':'Independent canary CORS, CSP, JWT and cache checks; setup and DELETE cleanup included. No real user identities or public cache resources.',
        'requests':[{'method':'fixture checks','url':url,'phase':branch} for branch in selected]}


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def public_jwk(key):
    numbers=key.public_key().public_numbers()
    def integer(value):
        return b64(value.to_bytes((value.bit_length()+7)//8,'big'))
    return {'kty':'RSA','n':integer(numbers.n),'e':integer(numbers.e)}


def token(header, claims, key):
    message='.'.join(b64(json.dumps(value,separators=(',',':')).encode()) for value in (header,claims)).encode()
    signature=(key.sign(message,padding.PKCS1v15(),hashes.SHA256()) if header['alg']=='RS256'
        else hmac.new(key,message,hashlib.sha256).digest())
    return message.decode()+'.'+b64(signature)


def csp_observation(headers):
    """Intersect enforced policies; report-only never counts as enforcement."""
    raw=headers.get('content-security-policy','')
    policies=[]
    for policy in raw.split(',') if raw else []:
        directives={}
        for fragment in policy.split(';'):
            words=fragment.strip().split()
            if words:
                directives.setdefault(words[0].lower(),words[1:])
        policies.append(directives)
    # Conservative script-src-elem/source fallback; nonce/hash + strict-dynamic
    # is not treated as effective unsafe-inline solely because that token exists.
    restrictive=False
    for policy in policies:
        values=policy.get('script-src-elem',policy.get('script-src',policy.get('default-src')))
        if values is not None:
            has_nonce=any(v.startswith(("'nonce-","'sha256-","'sha384-","'sha512-")) for v in values)
            if "'unsafe-inline'" not in values or has_nonce:
                restrictive=True
    return {'verdict':'not_found' if restrictive else 'confirmed',
        'issue':None if restrictive else 'No enforced policy restricting inline script elements observed',
        'enforced_policies':len(policies),'report_only_present':bool(headers.get('content-security-policy-report-only')),
        'limit':'Header policy observation only; no script execution or full browser CSP emulation.'}


def execute(project,inputs):
    prepared=plan(project,inputs)
    if inputs.get('confirm')!='on' or inputs.get('preview_digest')!=prepared['digest']:
        raise PermissionError('review and separately confirm this exact plan')
    ctx=runtime.current.get()
    if ctx is None:
        raise PermissionError('audited run required')
    ctx.update(request_cap=30,request_count=0)
    namespace='udjat-'+secrets.token_hex(12)
    root=inputs['url'].replace('{namespace}',namespace)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    public=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    kid_secret=secrets.token_bytes(32)
    cookie='udjat_canary='+secrets.token_hex(16)
    marker=secrets.token_hex(16)
    selected=inputs.get('branches',list(BRANCHES))
    rows={}
    cleanup=False

    def request(method,path,headers=None,body=None):
        status,received,text=http_request(method,root+path,headers or {},body)
        if status==429 or status>=500 or status==0:
            raise OSError('service disturbance')
        received={k.lower():v for k,v in received.items()}
        try:
            data=json.loads(text)
        except (ValueError,TypeError):
            data={}
        return status,received,data if isinstance(data,dict) else {}

    try:
        status,_,data=request('POST','',{'Content-Type':'application/json'},json.dumps({'contract':'udjat-policy-v1',
            'namespace':namespace,'public_key':public.decode(),'kid_secret':b64(kid_secret),'cookie':cookie,'marker':marker}).encode())
        if status!=201 or data.get('namespace')!=namespace or data.get('contract')!='udjat-policy-v1':
            raise ValueError('fixture provisioning contract missing')
        if 'cors' in selected:
            origin='https://'+secrets.token_hex(8)+'.invalid'
            baseline,_,base=request('GET','/cors',{'Cookie':cookie})
            anonymous,_,anon=request('GET','/cors',{'Origin':origin})
            status,headers,data=request('GET','/cors',{'Cookie':cookie,'Origin':origin})
            pre,preheaders,_=request('OPTIONS','/cors',{'Origin':origin,'Access-Control-Request-Method':'GET','Access-Control-Request-Headers':'x-udjat-canary'})
            null_status,null_headers,null_data=request('GET','/cors',{'Cookie':cookie,'Origin':'null'})
            baseline_ok=baseline==200 and base.get('marker')==marker and anon.get('marker')!=marker
            readable=status==200 and data.get('marker')==marker and headers.get('access-control-allow-origin')==origin and headers.get('access-control-allow-credentials','').lower()=='true'
            null_readable=null_status==200 and null_data.get('marker')==marker and null_headers.get('access-control-allow-origin')=='null' and null_headers.get('access-control-allow-credentials','').lower()=='true'
            rows['cors']={'verdict':('confirmed' if readable or null_readable else 'not_found') if baseline_ok else 'inconclusive',
                'authenticated_baseline':baseline_ok,'credentialed_browser_readable':readable,'null_origin_readable':null_readable,
                'preflight_allowed':pre in (200,204) and preheaders.get('access-control-allow-origin')==origin,
                'limit':'Models CORS response authorization; browser cookie SameSite/third-party delivery is not tested.'}
        if 'csp' in selected:
            status,headers,_=request('GET','/csp')
            rows['csp']=csp_observation(headers) if status==200 else {'verdict':'inconclusive'}
        if 'jwt' in selected:
            claims={'sub':namespace,'aud':'udjat-policy-fixture','exp':int(time.time())+120}
            good=token({'alg':'RS256','typ':'JWT'},claims,key)
            foreign=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            probes={'baseline':good,'negative':token({'alg':'RS256'},claims,foreign),
                'jwk_injection':token({'alg':'RS256','jwk':public_jwk(foreign)},claims,foreign),
                'rs_hs_confusion':token({'alg':'HS256'},claims,public),
                'kid_traversal':token({'alg':'HS256','kid':'../canary-key'},claims,kid_secret)}
            accepted={}
            for name,value in probes.items():
                status,_,data=request('GET','/jwt',{'Authorization':'Bearer '+value})
                accepted[name]=status==200 and data.get('namespace')==namespace and data.get('accepted') is True
            valid=accepted['baseline'] and not accepted['negative']
            rows['jwt']={'verdict':('confirmed' if any(accepted[x] for x in ('jwk_injection','rs_hs_confusion','kid_traversal')) else 'not_found') if valid else 'inconclusive',
                'baseline_valid':valid,'accepted':accepted,'callback':'disabled: no OAST session opt-in'}
            if inputs.get('oast_session'):
                from app import oast,services,db
                host,_,_=services.identity(root)
                host_id=db.upsert_host(project.db_path,host,project.root_target,ctx['scan_id'])
                service_id=services.ensure_service(project.db_path,host_id,root)
                probe=oast.new_probe(project,inputs['oast_session'],ctx['scan_id'],service_id,'policy-jwt','jku-canary',root+'/jwt')
                value=token({'alg':'RS256','jku':'https://'+probe['callback']+'/canary-jwks'},claims,key)
                request('GET','/jwt',{'Authorization':'Bearer '+value})
                rows['jwt']['callback']='submitted; review correlated OAST events separately; not signature-confusion proof'
        if 'cache' in selected:
            cache_results={}
            for name,initial in [('poison',{'X-Udjat-Marker':marker}),('deception.css',{'Cookie':cookie})]:
                path='/cache/'+name
                _,first,one=request('GET',path,initial)
                _,second,two=request('GET',path)
                _,control,three=request('GET',path+'-control')
                _,again,four=request('GET',path)
                _,clean,five=request('GET',path+'-control')
                oracle=(first.get('x-cache')=='MISS' and second.get('x-cache')=='HIT' and again.get('x-cache')=='HIT'
                    and control.get('x-cache')=='MISS' and clean.get('x-cache')=='HIT')
                leak=(one.get('marker')==marker and two.get('marker')==marker and four.get('marker')==marker
                    and three.get('marker')!=marker and five.get('marker')!=marker)
                cache_results[name]={'verdict':('confirmed' if leak else 'not_found') if oracle else 'inconclusive',
                    'cache_oracle_valid':oracle,'repeated_canary_cross_context':leak}
            rows['cache']={'verdict':'confirmed' if any(r['verdict']=='confirmed' for r in cache_results.values()) else
                'not_found' if all(r['verdict']=='not_found' for r in cache_results.values()) else 'inconclusive',
                'cases':cache_results,'limit':'Fresh isolated namespaces only; Age is not used as proof.'}
    except (OSError,ValueError,PermissionError,RuntimeError):
        rows['interrupted']={'verdict':'inconclusive','reason':'Fixture, scope, budget or transport refused; incomplete coverage.'}
    finally:
        try:
            status,_,data=request('DELETE','')
            cleanup=status==200 and data.get('deleted') is True
        except (OSError,ValueError,PermissionError,RuntimeError):
            cleanup=False
    complete=cleanup and all(x in rows for x in selected) and 'interrupted' not in rows
    verdict=('confirmed' if any(r.get('verdict')=='confirmed' for r in rows.values()) else
        'not_found' if all(r.get('verdict')=='not_found' for r in rows.values()) else 'inconclusive') if complete else 'inconclusive'
    return {'verdict':verdict,'summary':'Disposable policy checks completed.' if complete else 'Policy coverage or cleanup incomplete.',
        'evidence':{'branches':rows,'cleanup_ok':cleanup,'requests':ctx['request_count']}}
