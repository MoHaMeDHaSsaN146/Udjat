"""Isolated framing-differential detection; timing alone never confirms."""
import hashlib
import ipaddress
import json
import secrets
from h2.exceptions import H2Error
from urllib.parse import urlsplit
from app import raw_http, runtime, scope, services

CLASSIFICATIONS = ('CL.TE','TE.CL','CL.0','0.CL','H2-downgrade')


def plan(project, inputs):
    url = inputs.get('url','')
    scope.check_or_raise(url,project.project_dir)
    host,_,_ = services.identity(url)
    parts = urlsplit(url)
    if parts.query or parts.fragment or not parts.path.startswith('/udjat-desync/'):
        raise ValueError('use the isolated /udjat-desync/ fixture endpoint without query or fragment')
    classification = inputs.get('classification','')
    if classification not in CLASSIFICATIONS:
        raise ValueError('unknown framing classification')
    if inputs.get('isolated') != 'on' or inputs.get('fixture_contract') != 'udjat-framing-v1':
        raise PermissionError('isolated instrumented fixture acknowledgement required')
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback and (inputs.get('dedicated_service')!='on' or inputs.get('impact_approved')!='on'):
        raise PermissionError('non-loopback service requires explicit dedicated/no-user-traffic and impact approval')
    digest = hashlib.sha256(json.dumps({'inputs':{k:v for k,v in inputs.items() if k not in ('confirm','preview_digest')},
        'scope':scope.load_scope_lines(project.project_dir)},sort_keys=True).encode()).hexdigest()
    return {'kind':'desync','digest':digest,'service_url':url,'count':6,
        'summary':'Two baseline/control/probe groups; one short connection per request. Confirmation proves instrumented parser disagreement, not exploitability.',
        'requests':[{'method':'POST x6','url':url,'phase':classification}]}



def execute(project, inputs):
    prepared = plan(project,inputs)
    if inputs.get('confirm')!='on' or inputs.get('preview_digest')!=prepared['digest']:
        raise PermissionError('review exact plan and separately confirm')
    ctx = runtime.current.get()
    if ctx is None:
        raise PermissionError('audited context required')
    ctx.update(request_cap=12,request_count=0)
    rows = []
    classification = inputs['classification']
    try:
        for repeat in range(2):
            for phase in ('baseline','negative','probe'):
                canary = secrets.token_hex(16)
                body = b'CANARY'
                headers = {'Content-Length':str(len(body)), 'X-Udjat-Canary':canary}
                if phase=='probe' and classification in ('CL.TE','TE.CL'):
                    body = b'0\r\n\r\nCANARY'
                    headers.update({'Content-Length':str(len(body)), 'Transfer-Encoding':'chunked'})
                # No embedded request, user identity, queue replay or reusable connection.
                url = inputs['url'].rstrip('/')+'/'+phase
                status, _, payload, elapsed = raw_http.exchange(url,headers,body,http2=classification=='H2-downgrade')
                if status==429 or status>=500:
                    raise OSError('service disturbance')
                record = json.loads(payload)
                valid = (status==200 and isinstance(record,dict) and record.get('contract')=='udjat-framing-v1'
                    and record.get('canary')==canary and record.get('classification')==classification
                    and type(record.get('front_consumed')) is int and type(record.get('back_consumed')) is int
                    and 0<=record['front_consumed']<=len(body) and 0<=record['back_consumed']<=len(body))
                if not valid:
                    raise ValueError('missing validated parser evidence')
                rows.append({'repeat':repeat,'phase':phase,'front_consumed':record['front_consumed'],
                    'back_consumed':record['back_consumed'],'elapsed_ms':round(elapsed*1000,2)})
        controls = all(r['front_consumed']==r['back_consumed'] for r in rows if r['phase']!='probe')
        probes = [r for r in rows if r['phase']=='probe']
        mismatch = [r['front_consumed']!=r['back_consumed'] for r in probes]
        verdict = 'confirmed' if controls and all(mismatch) else ('not_found' if controls and not any(mismatch) else 'inconclusive')
        summary = {'confirmed':'Repeated instrumented parser disagreement; exploitability is not established.',
            'not_found':'No parser disagreement in this fixture and probe set.',
            'inconclusive':'Controls or repeated parser evidence disagree.'}[verdict]
    except (OSError,ValueError,PermissionError,TypeError,H2Error):
        verdict, summary = 'inconclusive','Stopped: disturbance, transport refusal or missing parser evidence; timing is not confirmation.'
    return {'verdict':verdict,'summary':summary,'evidence':{'classification':classification,'requests':ctx['request_count'],
        'observations':rows,'coverage':'instrumented parser differential only; no exploitability or production proxy compatibility claim'}}
