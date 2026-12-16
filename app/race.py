"""Opt-in single-use canary race harness; shared-budget reservations only."""
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
import hashlib
import json
import re
import secrets
import threading

from app import budget, scope, services, runtime

RACE_MAX_CONCURRENCY = 10
RACE_MAX_REQUESTS = 30
DENIED = re.compile(r'login|logout|otp|mfa|2fa|spray|password|credential|token|session|auth',re.I)


def plan(project, inputs):
    template = inputs.get('url','')
    if not isinstance(template,str) or template.count('{namespace}')!=1 or len(template)>2048:
        raise ValueError('provide a disposable URL containing exactly one {namespace} path placeholder')
    from urllib.parse import urlsplit, unquote
    parts=urlsplit(template)
    if '{namespace}' not in parts.path or parts.query or parts.fragment:
        raise ValueError('namespace must be in the path; query/fragment not supported')
    decoded=template
    for _ in range(4):
        decoded=unquote(decoded)
    if DENIED.search(decoded) or DENIED.search(str(inputs.get('source_check',''))):
        raise ValueError('login, OTP, credential and session operations are forbidden in race testing')
    if inputs.get('classification')!='single-use-canary' or inputs.get('disposable')!='on':
        raise ValueError('ambiguous operation: explicitly classify a disposable single-use canary resource')
    try:
        count=int(inputs.get('concurrency','5'))
    except (ValueError,TypeError):
        raise ValueError('concurrency must be an integer') from None
    if not 2<=count<=RACE_MAX_CONCURRENCY:
        raise ValueError('concurrency must be 2–10 (default 5)')
    total=2*count+8  # sequential pair + two groups + three reads and cleanups
    if total>RACE_MAX_REQUESTS:
        raise ValueError('plan exceeds the 30-request job cap')
    url=template.replace('{namespace}','preview-canary')
    scope.check_or_raise(url,project.project_dir)
    host,port,scheme=services.identity(url)
    capacity=budget.Budget().group_capacity(host,count)
    cookie=inputs.get('cookie','')
    if not isinstance(cookie,str) or len(cookie)>8192 or '\r' in cookie or '\n' in cookie:
        raise ValueError('invalid session cookie')
    digest=hashlib.sha256(json.dumps({'inputs':{k:inputs.get(k,'') for k in
        ('url','classification','disposable','concurrency','cookie','source_check')},
        'scope':scope.load_scope_lines(project.project_dir),'budget':capacity},sort_keys=True).encode()).hexdigest()
    return {'kind':'race','digest':digest,'count':total,'concurrency':count,'service_url':url,
        'summary':'Sequential control then two concurrent groups on three fresh disposable namespaces; state verification and DELETE cleanup for each.',
        'requests':[{'method':'POST ×2, GET, DELETE','url':template,'phase':'sequential baseline'},
                    {'method':f'POST ×{count}, GET, DELETE','url':template,'phase':'concurrent group 1'},
                    {'method':f'POST ×{count}, GET, DELETE','url':template,'phase':'concurrent group 2'}]}


def execute(project, inputs):
    from app.checks import _http, UA
    from app.budget_http import reserved_request
    prepared=plan(project,inputs)
    if inputs.get('confirm')!='on' or inputs.get('preview_digest')!=prepared['digest']:
        raise PermissionError('review this exact plan and give a separate confirmation')
    ctx=runtime.current.get()
    if ctx is None:
        raise PermissionError('race job requires an audited run context')
    ctx['request_cap']=RACE_MAX_REQUESTS
    ctx['request_count']=0
    headers={'User-Agent':UA,'Content-Type':'application/json'}
    if inputs.get('cookie'):
        headers['Cookie']=inputs['cookie']
    observations=[]
    cleanup_ok=True
    manager=budget.Budget()

    def request(method,url,namespace):
        payload=json.dumps({'canary':namespace}).encode() if method=='POST' else None
        status,_,body=_http(method,url,headers=headers,body=payload,timeout=5,follow_redirects=False)
        if status>=500 or status==429:
            raise OSError('service disturbance; race stopped')
        try:
            data=json.loads(body)
        except ValueError:
            data={}
        return status,data if isinstance(data,dict) else {}

    def worker(token,barrier,url,namespace):
        context_token=reserved_request.set((token,barrier))
        try:
            return request('POST',url,namespace)
        finally:
            reserved_request.reset(context_token)

    try:
        for phase in range(3):
            namespace='udjat-'+secrets.token_hex(12)
            url=inputs['url'].replace('{namespace}',namespace)
            responses=[]
            tokens=[]
            try:
                if phase==0:
                    responses=[request('POST',url,namespace) for _ in range(2)]
                else:
                    host,source=budget.identity(url,headers)
                    tokens=manager.reserve_group(host,[source]*prepared['concurrency'],
                        {'project':project.name,'scan_id':ctx['scan_id'],'kind':'race'})
                    barrier=threading.Barrier(len(tokens))
                    with ThreadPoolExecutor(max_workers=len(tokens)) as pool:
                        futures=[pool.submit(copy_context().run,worker,token,barrier,url,namespace) for token in tokens]
                        responses=[future.result() for future in futures]
                state_status,state=request('GET',url,namespace)
                valid=state_status==200 and state.get('canary')==namespace and type(state.get('count')) is int
                accepted=0
                for status,data in responses:
                    valid=valid and status in (200,201,409) and data.get('canary')==namespace and type(data.get('accepted')) is bool
                    accepted+=int(data.get('accepted') is True)
                observations.append({'phase':phase,'accepted':accepted,'count':state.get('count') if type(state.get('count')) is int else None,
                                     'valid':bool(valid),'violated':bool(valid and accepted>1 and state['count']>1)})
            finally:
                manager.cancel_reservations(tokens)
                try:
                    cleanup_status,_=request('DELETE',url,namespace)
                    cleanup_ok=cleanup_ok and cleanup_status in (200,204)
                except (OSError,ValueError,PermissionError):
                    cleanup_ok=False
            if phase==0 and (not observations[0]['valid'] or observations[0]['accepted']!=1 or observations[0]['count']!=1):
                break
    except (OSError,ValueError,PermissionError,threading.BrokenBarrierError):
        return {'verdict':'inconclusive','summary':'Race stopped: budget, service or control unavailable',
                'evidence':{'requests':ctx['request_count'],'phases':observations,'cleanup_ok':cleanup_ok}}
    valid=cleanup_ok and len(observations)==3 and all(row['valid'] for row in observations)
    if not valid:
        verdict='inconclusive'
    elif all(row['violated'] for row in observations[1:]):
        verdict='confirmed'
    elif all(row['accepted']==1 and row['count']==1 for row in observations[1:]):
        verdict='not_found'
    else:
        verdict='inconclusive'
    return {'verdict':verdict,'summary':'Disposable single-use invariant comparison; timing alone is not used as proof',
            'evidence':{'requests':ctx['request_count'],'phases':observations,'cleanup_ok':cleanup_ok}}
