"""Bounded, operator-described authorization matrix with canary evidence."""
import hashlib
import json
from urllib.parse import urlsplit

from app import scope
from app.services import identity

AUTHZ_MAX_COMBINATIONS = 20
AUTHZ_MAX_REQUESTS = 60


def mutate_known_id(url, mutation):
    """One explicitly selected query parameter; never enumerate unknown IDs."""
    import base64
    import uuid
    from urllib.parse import parse_qsl, urlencode, urlunsplit
    if not isinstance(mutation, dict) or set(mutation) != {'parameter','encoding','value','known_values'}:
        raise ValueError('mutation needs parameter, encoding, value and operator-known values')
    parameter, encoding, value, known = (mutation[k] for k in ('parameter','encoding','value','known_values'))
    if not isinstance(parameter,str) or not parameter or len(parameter)>100:
        raise ValueError('invalid mutation parameter')
    if not isinstance(known,list) or not 1<=len(known)<=20 or any(not isinstance(x,str) or len(x)>200 for x in known):
        raise ValueError('mutation must declare 1–20 bounded operator-known identifiers')
    if not isinstance(value,str) or value not in known:
        raise ValueError('mutation identifier is not operator-known')
    parts=urlsplit(url)
    pairs=parse_qsl(parts.query,keep_blank_values=True,max_num_fields=100)
    positions=[i for i,(key,_) in enumerate(pairs) if key==parameter]
    if len(positions)!=1:
        raise ValueError('mutation requires one unambiguous parameter occurrence')
    index=positions[0]
    original=pairs[index][1]
    try:
        if encoding=='decimal':
            if not original.isascii() or not original.isdecimal() or not value.isascii() or not value.isdecimal():
                raise ValueError('decimal identifiers required')
            if abs(int(value)-int(original))!=1:
                raise ValueError('numeric mutation is restricted to plus or minus one')
            replacement=value
        elif encoding=='base64':
            decoded=base64.b64decode(original,validate=True).decode('utf-8')
            if decoded not in known:
                raise ValueError('base64 source identifier is not operator-known')
            replacement=base64.b64encode(value.encode()).decode()
        elif encoding=='hex':
            decoded=bytes.fromhex(original).decode('utf-8')
            if decoded not in known:
                raise ValueError('hex source identifier is not operator-known')
            replacement=value.encode().hex()
        elif encoding=='uuid':
            uuid.UUID(original)
            uuid.UUID(value)
            if original not in known:
                raise ValueError('UUID source identifier is not operator-known')
            replacement=value
        else:
            raise ValueError('supported encodings: decimal, base64, hex, uuid')
    except (UnicodeError,ValueError) as exc:
        raise ValueError('invalid or unapproved identifier mutation') from None
    pairs[index]=(parameter,replacement)
    return urlunsplit((parts.scheme,parts.netloc,parts.path,urlencode(pairs),'') )


def plan(project, inputs):
    """Validate the complete matrix before any network activity."""
    raw = inputs.get('matrix', '')
    if len(raw.encode()) > 65536:
        raise ValueError('matrix exceeds 64 KiB')
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        raise ValueError('matrix must be valid JSON') from None
    if not isinstance(data, dict) or set(data) != {'sessions', 'objects'}:
        raise ValueError('matrix needs sessions and objects only')
    sessions = data['sessions']
    if not isinstance(sessions, dict) or set(sessions) != {'A', 'B'}:
        raise ValueError('provide metadata for sessions A and B')
    for session in sessions.values():
        if not isinstance(session, dict) or set(session) != {'role', 'tenant', 'user_id'}:
            raise ValueError('each session needs role, tenant and user_id')
        if any(not isinstance(v, str) or not v or len(v) > 200 for v in session.values()):
            raise ValueError('session metadata must be nonempty bounded strings')
    if sessions['A'] == sessions['B']:
        raise ValueError('A and B must describe distinct test identities or roles')
    for key in ('cookie_a', 'cookie_b'):
        value = inputs.get(key, '')
        if not value or len(value) > 8192 or '\r' in value or '\n' in value:
            raise ValueError('provide separate bounded cookies for A and B')
    if inputs['cookie_a'] == inputs['cookie_b']:
        raise ValueError('A and B must use different sessions')
    objects = data['objects']
    if not isinstance(objects, list) or not 3 <= len(objects) <= AUTHZ_MAX_COMBINATIONS:
        raise ValueError('provide 3–20 objects including positive baselines for both sessions and a protected control')
    origin = None
    rows = []
    controls = 0
    seen = set()
    canaries = set()
    for index, obj in enumerate(objects):
        required = {'url', 'owner', 'allowed_sessions', 'canary', 'owner_field', 'tenant_field', 'canary_field', 'negative_control'}
        if not isinstance(obj, dict) or not required <= set(obj) or set(obj) - required - {'mutation', 'method', 'read_only'}:
            raise ValueError('each object needs URL, owner, allowed_sessions, canary, three field names and negative_control')
        url = obj['url']
        if not isinstance(url, str) or len(url) > 4096 or urlsplit(url).fragment:
            raise ValueError('object URL is invalid')
        # A-33 middle ground: an operator-declared method is accepted ONLY
        # when it rides the preview-bound digest (it does — it is part of the
        # matrix JSON) and is applied to every session row including both
        # role baselines. Mutating verbs stay out of the matrix.
        method = str(obj.get('method', 'GET')).upper()
        if method not in ('GET', 'POST'):
            raise ValueError('object method must be GET or POST')
        if 'read_only' in obj and not isinstance(obj['read_only'], bool):
            raise ValueError('read_only must be boolean')
        if method == 'POST' and obj.get('read_only') is not True:
            raise ValueError('POST requires explicit read_only=true for a query endpoint')
        if 'mutation' in obj:
            url = mutate_known_id(url,obj['mutation'])
        service = identity(url)
        if origin is not None and service != origin:
            raise ValueError('one matrix must use one exact service; credentials never cross services')
        origin = service
        scope.check_or_raise(url, project.project_dir)
        if url in seen:
            raise ValueError('duplicate object URL')
        seen.add(url)
        owner = obj['owner']
        allowed = obj['allowed_sessions']
        if not isinstance(owner,str) or owner not in sessions or not isinstance(allowed, list) or owner not in allowed:
            raise ValueError('owner must be A or B and present in allowed_sessions')
        if any(not isinstance(x,str) or x not in ('A','B','anonymous') for x in allowed) or len(allowed) != len(set(allowed)):
            raise ValueError('invalid allowed_sessions')
        if not isinstance(obj['negative_control'], bool):
            raise ValueError('negative_control must be boolean')
        if len(allowed) == 3:
            raise ValueError('object needs at least one denied session to test authorization')
        for key in ('canary', 'owner_field', 'tenant_field', 'canary_field'):
            if not isinstance(obj[key], str) or not obj[key] or len(obj[key]) > 200:
                raise ValueError('canary and JSON field names must be bounded strings')
        if len(obj['canary']) < 12:
            raise ValueError('use an operator-created unique canary of at least 12 characters')
        if obj['canary'] in canaries:
            raise ValueError('each object must have its own distinct canary')
        canaries.add(obj['canary'])
        controls += int(obj['negative_control'])
        for session in ('A', 'B', 'anonymous'):
            rows.append({'object': index, 'url': url, 'session': session,
                         'method': method,
                         'expected': 'allow' if session in allowed else 'deny'})
    if {obj['owner'] for obj in objects} != {'A','B'}:
        raise ValueError('both A and B require a known owned object as positive session baseline')
    if not controls or controls == len(objects):
        raise ValueError('include a protected negative control and a separate test object')
    if len(rows) > AUTHZ_MAX_REQUESTS:
        raise ValueError('matrix exceeds 60 total requests including controls')
    # Bind the displayed plan to both credentials and the current scope policy.
    digest = hashlib.sha256(json.dumps({'matrix': data, 'scope': scope.load_scope_lines(project.project_dir),
        'cookies': [inputs['cookie_a'], inputs['cookie_b']]}, sort_keys=True).encode()).hexdigest()
    return {'digest': digest, 'requests': rows, 'count': len(rows), 'data': data}


def execute(finding, inputs, project):
    from app.checks import CheckResult, _http
    from app.runtime import current
    prepared = plan(project, inputs)
    if inputs.get('confirm') not in ('on', 'true', '1', 'yes'):
        raise ValueError('separate matrix confirmation is required')
    if inputs.get('preview_digest') != prepared['digest']:
        raise ValueError('preview this exact matrix and sessions before confirming')
    ctx = current.get()
    if ctx is None:
        raise PermissionError('matrix requires an audited run context')
    ctx['request_cap'] = AUTHZ_MAX_REQUESTS
    ctx['request_count'] = 0
    data = prepared['data']
    observed = {}
    for row in prepared['requests']:
        cookie = inputs.get('cookie_' + row['session'].lower(), '')
        headers = {'Accept': 'application/json'}
        if cookie:
            headers['Cookie'] = cookie
        method = row.get('method', 'GET')
        status, _, body = _http(method, row['url'], headers=headers,
                                body=b'' if method == 'POST' else None,
                                follow_redirects=False)
        obj = data['objects'][row['object']]
        owner = data['sessions'][obj['owner']]
        try:
            payload = json.loads(body)
        except (ValueError, TypeError):
            payload = None
        matches = (isinstance(payload, dict) and payload.get(obj['canary_field']) == obj['canary']
            and payload.get(obj['owner_field']) == owner['user_id']
            and payload.get(obj['tenant_field']) == owner['tenant'])
        observed[row['object'], row['session']] = {'status': status, 'matches': matches,
            'csrf_denial': status in (400,401,403) and 'csrf' in body.lower()}
    controls_valid = True
    leaks = []
    unknown = False
    baseline_failures = []
    for index, obj in enumerate(data['objects']):
        baseline = observed[index, obj['owner']]
        valid = 200 <= baseline['status'] < 300 and baseline['matches']
        if not valid:
            # A-13: name a failed owned-object baseline so an expired cookie
            # is an operational instruction, not a mystery inconclusive.
            baseline_failures.append(
                {'object': index, 'session': obj['owner'],
                 'status': baseline['status'],
                 'canary_seen': bool(baseline['matches'])})
        for session in ('A', 'B', 'anonymous'):
            result = observed[index, session]
            if result['csrf_denial']:
                unknown = True
            if session in obj['allowed_sessions']:
                valid = valid and 200 <= result['status'] < 300 and result['matches']
            elif obj['negative_control']:
                valid = valid and result['status'] in (401, 403, 404) and not result['matches']
            elif result['matches']:
                leaks.append((index, session))
            elif result['status'] not in (401, 403, 404):
                unknown = True
        if obj['negative_control']:
            controls_valid = controls_valid and valid
        elif not valid:
            unknown = True
    # A-33: row matrix in evidence at zero request cost (status/matches per
    # combination; no canary values ever leak into the evidence string).
    rows_evidence = []
    for row in prepared['requests']:
        seen = observed.get((row['object'], row['session']), {})
        rows_evidence.append({
            'object': row['object'], 'session': row['session'],
            'method': row.get('method', 'GET'), 'expected': row['expected'],
            'status': seen.get('status'), 'matches': bool(seen.get('matches'))})
    evidence = json.dumps({'requests': ctx['request_count'],
        'combinations': len(data['objects']),
        'protected_control_valid': controls_valid, 'canary_leaks': leaks,
        'baseline_failures': baseline_failures,
        'rows': rows_evidence})
    if not controls_valid or unknown:
        summary = 'Authorization baselines or protected controls are inconclusive'
        if baseline_failures:
            owners = sorted({f['session'] for f in baseline_failures})
            codes = sorted({str(f['status']) for f in baseline_failures})
            summary += (f" — owned-object baseline failed for session(s) "
                        f"{', '.join(owners)} (HTTP {', '.join(codes)}): the "
                        "cookie may be expired or rotated; refresh that "
                        "session and re-preview (not a target finding)")
        return CheckResult('inconclusive', summary, evidence)
    if leaks:
        return CheckResult('confirmed', 'Unauthorized session received the known object canary and ownership fields', evidence)
    return CheckResult('not_found', 'Known test objects denied to all unauthorized sessions in this matrix', evidence)
