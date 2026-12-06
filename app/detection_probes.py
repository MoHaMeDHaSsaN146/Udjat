"""Bounded, authenticated web probes; no browser execution or exploit chains.

These checks share the existing scoped/budgeted HTTP transport and audit runner.
Confirmed markup/encoding/page-access signals are deliberately narrower than RCE,
browser XSS execution, cryptanalysis, or an unrestricted authorization matrix.
"""
from __future__ import annotations

import base64
import hashlib
import html
from html.parser import HTMLParser
import json
import re
import time
import urllib.parse as urlparse
import uuid
from dataclasses import replace


def _c():
    from app import checks
    return checks


class FormPage(HTMLParser):
    """Parse forms without executing page scripts or following external assets."""
    def __init__(self, body):
        super().__init__()
        self.forms = []
        self.current = None
        self.feed(body)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self.current = {'action': attrs.get('action', ''),
                            'method': attrs.get('method', 'get').upper(), 'fields': []}
            self.forms.append(self.current)
        if tag in ('input', 'textarea', 'select', 'button') and self.current is not None:
            if tag == 'button':
                # A button without an explicit type is a submit control in
                # HTML. Legacy PHP handlers gate on its name (PracticeB uses
                # `name="form" value="submit"`); dropping it meant the POST
                # body never reached the vulnerable branch.
                attrs.setdefault('type', 'submit')
                attrs.setdefault('value', '')
            self.current['fields'].append(attrs | {'tag': tag})

    def handle_endtag(self, tag):
        if tag == 'form':
            self.current = None


def cookie_headers(inputs):
    args, _, error = _c()._operator_cookie(inputs)
    if error:
        raise ValueError(error)
    return {'Cookie': args[1]} if args else {}


def unavailable(code, headers, body, *, login_is_gate=True):
    """A login/error/redirect response cannot prove a protected module negative.

    ``login_is_gate=False`` is for checks whose subject IS the page they
    requested (a frame-protection or header-policy check): a 200 login page is
    the page under test, not evidence that the real page was hidden. Redirects,
    4xx/5xx and fatal pages still remain unavailable.
    """
    login = (login_is_gate and
             bool(re.search(r'<title>\s*(?:login|sign[ -]?in)\b', body, re.I)))
    # A fatal "undefined function" page (for example a PHP build without
    # simplexml) is a broken component, not evidence that the vulnerability is
    # absent. Treat it as unavailable so callers return inconclusive.
    fatal = bool(re.search(
        r"fatal error.{0,300}(?:undefined function|call to undefined method)",
        body or "", re.I | re.S))
    return (code in (401, 403, 429) or code >= 500
            or 300 <= code < 400 or login or fatal)


def result(finding, verdict, summary, exchanges, evidence=''):
    c = _c()
    tail = exchanges[-1] if exchanges else None
    return replace(c.CheckResult(verdict, summary, evidence, finding['hostname'], c._now()),
                   request_line=tail.request_line if tail else '',
                   response_excerpt=tail.response_excerpt if tail else '')


def get_page(finding, inputs, project, exchanges):
    c = _c()
    url = str(inputs.get('url') or '').strip()
    c.scope.check_or_raise(url, project.project_dir)
    headers = cookie_headers(inputs)
    code, response_headers, body = c._http('GET', url, headers=headers,
        follow_redirects=False, capture=exchanges)
    if unavailable(code, response_headers, body) or not 200 <= code < 300:
        raise ValueError(f'baseline unavailable ({code}); refresh session / inspect login or access gate')
    return url, headers, body, response_headers


_RATE_LIMIT_HEADER_RE = re.compile(
    r"^(?:x-)?rate-?limit-(?:limit|remaining|reset)$", re.I)


def _rate_limit_snapshot(headers):
    """Names and numeric `remaining` from a login response, if advertised.

    A `RateLimit-*` header on the login POST is indirect evidence that the
    server has a limiter; it is not proof that the credential check is
    covered, and its absence is not proof that no limiter exists. Wall-clock
    timing is deliberately not used: network and password-hash jitter produce
    the same variance on healthy and broken servers.
    """
    normal = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    names = sorted(name for name in normal if _RATE_LIMIT_HEADER_RE.match(name))
    remaining = None
    for name in ('ratelimit-remaining', 'x-ratelimit-remaining'):
        value = normal.get(name, '').strip()
        if value.isdigit():
            remaining = int(value)
            break
    return names, remaining


def command_marker(finding, inputs, project, cookie, reason):
    """Three requests: control + two split echo markers, no shell/session/file."""
    c = _c()
    exchanges = []
    url = inputs['url']
    param = inputs['param']
    pairs = urlparse.parse_qsl(inputs.get('data') or '', keep_blank_values=True)
    post = bool(inputs.get('data'))
    original = next((v for k, v in (pairs if post else urlparse.parse_qsl(
        urlparse.urlsplit(url).query, keep_blank_values=True)) if k == param), '')
    if not original:
        return result(finding, 'inconclusive', 'command marker fallback needs an existing benign parameter value', exchanges)
    headers = {'Cookie': cookie} if cookie else {}
    def send(value):
        if post:
            data = [(k, value if k == param else v) for k, v in pairs]
            return c._http('POST', url, headers=headers | {'Content-Type': 'application/x-www-form-urlencoded'},
                body=urlparse.urlencode(data).encode(), follow_redirects=False, capture=exchanges)
        return c._http('GET', c._with_param(url, param, value), headers=headers,
            follow_redirects=False, capture=exchanges)
    code, hdr, body = send(original)
    if unavailable(code, hdr, body):
        return result(finding, 'inconclusive', 'command baseline unavailable; refresh session', exchanges)
    for _ in range(2):
        a, b = 'udjat' + uuid.uuid4().hex[:8], uuid.uuid4().hex[:8]
        marker = a + b
        # Splitting the marker prevents verbatim input reflection from confirming.
        code, hdr, observed = send(original + '; printf %s%s ' + a + ' ' + b)
        visible = re.sub(r'<[^>]*>', '', observed)
        if unavailable(code, hdr, observed) or marker not in visible or marker in body:
            return result(finding, 'inconclusive', 'bounded command markers did not confirm execution; no safety conclusion', exchanges)
    return result(finding, 'confirmed', 'two independently generated split markers were printed by the command processor; detection only',
        exchanges, 'sent=3/3; internal shared-budget transport; no files, shell session, data extraction or delays; external tool unavailable: ' + reason[:150])


def check_lfi_canary(finding, inputs, project):
    exchanges = []
    try:
        url, headers, baseline, _ = get_page(finding, inputs, project, exchanges)
        path, marker = inputs.get('canary_path', ''), inputs.get('canary_marker', '')
        if len(marker) < 12 or len(path) > 500 or not path or '\x00' in path or '://' in path:
            raise ValueError('provide a known harmless local canary path and a >=12-character expected marker; no remote includes')
        if marker in baseline:
            raise ValueError('canary already occurs in the baseline; choose an independent control')
        c = _c()
        control = 'udjat-absent-' + uuid.uuid4().hex + '.txt'
        probes = []
        for value in (control, path, path):
            code, hdr, body = c._http('GET', c._with_param(url, inputs['param'], value),
                headers=headers, follow_redirects=False, capture=exchanges)
            probes.append((code, marker in body, unavailable(code, hdr, body) and not (value == control and code in (404,500))))
        if any(blocked for _, _, blocked in probes):
            raise ValueError('canary/control request reached an access gate or failed')
        confirmed = not probes[0][1] and all(code == 200 and found for code, found, _ in probes[1:])
        return result(finding, 'confirmed' if confirmed else 'inconclusive',
            'known harmless local canary included twice, absent in both baselines' if confirmed else
            'local canary not independently confirmed; no file-inclusion safety conclusion', exchanges,
            'sent=4/4; operator-known harmless canary; no sensitive system files requested')
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, 'inconclusive', str(exc), exchanges)


def check_stored_markup(finding, inputs, project):
    exchanges = []
    try:
        url, headers, baseline, _ = get_page(finding, inputs, project, exchanges)
        # A storage sink often renders on a different page than the form that
        # writes it (for example "change secret" writes users.secret, while the
        # secret is displayed by the profile page).  ``read_url`` is that
        # consuming page; when absent the historical same-page behaviour stays.
        read_url = str(inputs.get('read_url') or '').strip()
        read_baseline = baseline
        if read_url:
            if urlparse.urlsplit(read_url)[:2] != urlparse.urlsplit(url)[:2]:
                raise ValueError('read URL crosses service; credentials withheld')
            _c().scope.check_or_raise(read_url, project.project_dir)
            rcode, rhdrs, read_baseline = _c()._http('GET', read_url, headers=headers,
                follow_redirects=False, capture=exchanges)
            if unavailable(rcode, rhdrs, read_baseline):
                raise ValueError('read URL answered a login/access gate; storage cannot be judged')
        page = FormPage(baseline)
        param = inputs['param']
        form = next((f for f in page.forms if f['method'] == 'POST' and
                     any(x.get('name') == param for x in f['fields'])), None)
        if not form:
            raise ValueError('no matching POST form; stored-markup check refused')
        action = urlparse.urljoin(url, form['action'])
        if urlparse.urlsplit(action)[:2] != urlparse.urlsplit(url)[:2]:
            raise ValueError('form action crosses service; credentials withheld')
        _c().scope.check_or_raise(action, project.project_dir)
        data = json.loads(inputs.get('fields') or '{}')
        if not isinstance(data, dict) or len(data) > 20 or any(not isinstance(v, str) for v in data.values()):
            raise ValueError('fields must be a small JSON string map including the intended submit button')
        for f in form['fields']:
            if f.get('type') == 'hidden' and f.get('name'):
                data.setdefault(f['name'], f.get('value', ''))
        tag = 'udj' + uuid.uuid4().hex[:10]
        payload = '<b>' + tag + '</b>'
        data[param] = payload
        code, hdr, body = _c()._http('POST', action,
            headers=headers | {'Content-Type': 'application/x-www-form-urlencoded'},
            body=urlparse.urlencode(data).encode(), follow_redirects=False, capture=exchanges)
        if unavailable(code, hdr, body) and code != 303:
            raise ValueError('POST did not reach the intended form; inspect access gate')
        fetch_url = read_url or url
        code, hdr, body = _c()._http('GET', fetch_url, headers=headers, follow_redirects=False, capture=exchanges)
        if unavailable(code, hdr, body):
            raise ValueError('independent fetch-back unavailable; refresh session')
        found = code == 200 and payload in body and tag not in read_baseline
        return result(finding, 'confirmed' if found else 'inconclusive',
            'inert HTML persisted and reappeared unescaped on a separate GET; stored markup injection, browser script execution untested' if found else
            'no independent stored-markup confirmation; not proof of XSS safety', exchanges,
            ('sent=4/4' if read_url else 'sent=3/3') +
            '; one inert <b> marker record written; no script content; marker=' + tag)
    except (OSError, ValueError, TimeoutError, StopIteration) as exc:
        return result(finding, 'inconclusive', str(exc), exchanges)


def check_weak_session(finding, inputs, project):
    exchanges = []
    try:
        url, headers, _, _ = get_page(finding, inputs, project, exchanges)
        name = inputs['cookie_name']
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', name):
            raise ValueError('invalid cookie name')
        values = []
        for _ in range(6):
            code, hdr, body = _c()._http('POST', url, headers=headers, body=b'',
                follow_redirects=False, capture=exchanges)
            if unavailable(code, hdr, body):
                raise ValueError('session-generation request unavailable')
            value = _c()._parse_cookies(hdr.get('set-cookie', '')).get(name)
            if value is None or not value.isascii() or len(value) > 128:
                raise ValueError('no usable identifier sample; the identifier is not plain ASCII or is too long to compare')
            values.append(value)
        confirmed, reason, held_out = identifier_verdict(values)
        return result(finding, 'confirmed' if confirmed else 'inconclusive',
            reason, exchanges,
            f'sent=7/7; samples=6; held_out={held_out}; raw identifier values not recorded')
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, 'inconclusive', str(exc), exchanges)


# A session identifier is predictable when a sample can be DERIVED from its
# neighbours, not when it merely looks unusual. Three derivation schemes are
# recognised, each with an exact rule:
#
#   counter    v[i] - v[i-1] is the same non-zero delta for all six samples;
#   clock      every sample is within 15 minutes of the request time and the
#              series never goes backwards (seconds or milliseconds);
#   hash       every sample equals hash_fn(n+i) for six consecutive integers,
#              verified by recomputing the digest, not by pattern-matching.
#
# Anything else stays inconclusive. A random 40-hex identifier (PracticeA at
# `impossible`) must never confirm, so `hash` scans for a real preimage and
# `clock` requires proximity to the actual request time — neither can be
# satisfied by chance at these lengths.
_HASH_BY_HEX_LENGTH = {32: 'md5', 40: 'sha1', 64: 'sha256'}
_CLOCK_TOLERANCE_SECONDS = 900
_HASH_SCAN_LIMIT = 10_000


def identifier_verdict(values, now=None, scan_limit=_HASH_SCAN_LIMIT):
    """(confirmed, reason, held_out) for six consecutive identifier samples."""
    if len(values) < 6:
        return False, 'fewer than six samples; no conclusion', 0
    if now is None:
        now = time.time()

    if all(v.isdecimal() for v in values):
        ints = [int(v) for v in values]
        # The clock is tested BEFORE the counter on purpose: `time()` sampled
        # six times in a row is usually a delta-1 counter too, and reporting
        # it as "a counter" would name the wrong mechanism. Magnitude decides
        # which reading is the honest one.
        scale = 1000.0 if all(i > 10 ** 12 for i in ints) else 1.0
        if (all(abs(i / scale - now) <= _CLOCK_TOLERANCE_SECONDS for i in ints)
                and all(ints[i] >= ints[i - 1] for i in range(1, 6))):
            unit = 'milliseconds' if scale == 1000.0 else 'seconds'
            return (True, 'session identifier is the server clock in '
                    f'{unit}: all six samples fall within 15 minutes of the '
                    'request time and never go backwards', 5)
        delta = ints[1] - ints[0]
        if delta != 0 and all(ints[i] - ints[i - 1] == delta
                              for i in range(2, 6)):
            return (True, 'numeric session identifier is predictable: 3 '
                    'training samples predicted all 3 held-out samples', 3)

    lowered = [v.lower() for v in values]
    length = len(lowered[0])
    algo = _HASH_BY_HEX_LENGTH.get(length)
    if (algo and all(len(v) == length for v in lowered)
            and all(all(c in '0123456789abcdef' for c in v) for v in lowered)):
        first = lowered[0]
        for start in range(scan_limit):
            if hashlib.new(algo, str(start).encode()).hexdigest() != first:
                continue
            if all(hashlib.new(algo, str(start + i).encode()).hexdigest()
                   == lowered[i] for i in range(6)):
                return (True, f'session identifier is {algo}(counter): six '
                        f'consecutive samples reproduce {algo}(n..n+5) for '
                        f'n={start}', 5)
            break
    return (False, 'six samples do not demonstrate a counter, a clock or a '
            'hash of a small counter; no entropy/security conclusion', 0)


def check_login_throttle(finding, inputs, project):
    exchanges = []
    try:
        url, headers, baseline, _ = get_page(finding, inputs, project, exchanges)
        form = next((f for f in FormPage(baseline).forms if any(
            x.get('name') == inputs['pass_field'] for x in f['fields'])), None)
        if not form:
            raise ValueError('no matching login form')
        action = urlparse.urljoin(url, form['action'])
        if urlparse.urlsplit(action)[:2] != urlparse.urlsplit(url)[:2]:
            raise ValueError('cross-service login action refused')
        _c().scope.check_or_raise(action, project.project_dir)
        observations = []
        rate_limit_names = set()
        remaining_values = []
        for i in range(3):
            if i:
                time.sleep(2)
            fields = {x['name']: x.get('value', '') for x in form['fields']
                      if x.get('name') and x.get('type') in ('hidden', 'submit')}
            fields.update({inputs['user_field']: inputs['username'],
                           inputs['pass_field']: 'udjat-deliberately-wrong-' + uuid.uuid4().hex})
            encoded = urlparse.urlencode(fields)
            target = action
            if form['method'] == 'GET':
                target = action.split('#')[0] + ('&' if '?' in action else '?') + encoded
            start = time.monotonic()
            code, hdr, body = _c()._http(form['method'], target, headers=headers | {'Content-Type':'application/x-www-form-urlencoded'},
                body=encoded.encode() if form['method'] == 'POST' else None, follow_redirects=False, capture=exchanges)
            observation = {'status': code, 'seconds': round(time.monotonic()-start, 3)}
            advertised, remaining = _rate_limit_snapshot(hdr)
            if advertised:
                observation['rate_limit_headers'] = advertised
                rate_limit_names.update(advertised)
            if remaining is not None:
                observation['rate_limit_remaining'] = remaining
                remaining_values.append(remaining)
            observations.append(observation)
            if code in (403,429) or hdr.get('retry-after') or re.search(r'locked|too many|try again later', body, re.I):
                return result(finding, 'inconclusive', 'access/throttle signal observed; stopped without further attempts', exchanges, json.dumps(observations))
            if code != 200 or inputs['failure_marker'] not in body:
                raise ValueError('response did not prove rejected login; stopped')
        if rate_limit_names:
            return result(
                finding, 'inconclusive',
                'server-declared rate-limit headers were present on the login '
                'response; this is indirect evidence of a limiter, but three '
                'attempts do not prove the credential check is covered or '
                'exhaust its threshold', exchanges, json.dumps(observations))
        return result(finding, 'inconclusive', 'three deliberately wrong attempts were rejected without a visible lockout; thresholds above 3 remain untested (not an unlimited-brute-force confirmation)', exchanges, json.dumps(observations))
    except (OSError, ValueError, TimeoutError, StopIteration) as exc:
        return result(finding, 'inconclusive', str(exc), exchanges)


def check_role_page(finding, inputs, project):
    exchanges = []
    url, marker = inputs['url'], inputs['protected_marker']
    _c().scope.check_or_raise(url, project.project_dir)
    if len(marker) < 12 or inputs['cookie_a'] == inputs['cookie_b']:
        return result(finding, 'error', 'distinct test sessions and a >=12-character protected page marker required', exchanges)
    if not inputs.get('role_a') or not inputs.get('role_b') or inputs['role_a'] == inputs['role_b']:
        return result(finding, 'error', 'declare distinct privileged and restricted test roles', exchanges)
    for label, cookie in [('anonymous',''),('privileged',inputs['cookie_a']),('restricted',inputs['cookie_b'])]:
        if '\r' in cookie or '\n' in cookie or len(cookie) > 8192:
            return result(finding, 'error', 'invalid cookie', exchanges)
        code, hdr, body = _c()._http('GET', url, headers={'Cookie':cookie} if cookie else {},
            follow_redirects=False, capture=exchanges)
        seen = marker in body and code == 200
        if label == 'anonymous' and seen:
            return result(finding, 'inconclusive', 'protected marker visible anonymously; role comparison baseline invalid', exchanges)
        if label == 'privileged' and not seen:
            return result(finding, 'inconclusive', 'privileged session cannot reach marker; refresh test session', exchanges)
        if label == 'restricted':
            return result(finding, 'confirmed' if seen else 'inconclusive',
                'declared restricted role reached the privileged page marker; anonymous control did not. Page-level authorization bypass only; no object writes tested' if seen else
                'restricted session did not prove page-level access; no object-level authorization conclusion', exchanges, 'sent=3/3; read-only GET controls; declared roles used')


def check_encoding_oracle(finding, inputs, project):
    exchanges = []
    try:
        url, headers, baseline, _ = get_page(finding, inputs, project, exchanges)
        data = json.loads(inputs.get('fields') or '{}')
        if not isinstance(data, dict) or len(data)>20 or any(not isinstance(v,str) for v in data.values()):
            raise ValueError('fields must be a small JSON string map')
        for _ in range(2):
            marker = 'Udjat-' + uuid.uuid4().hex[:16]
            data[inputs['param']] = marker
            code, hdr, body = _c()._http('POST',url,headers=headers | {'Content-Type':'application/x-www-form-urlencoded'},
                body=urlparse.urlencode(data).encode(), follow_redirects=False, capture=exchanges)
            encoded = base64.b64encode(marker.encode()).decode()
            if unavailable(code,hdr,body) or encoded not in body or encoded in baseline:
                raise ValueError('two fresh Base64 oracle outputs were not confirmed; no cryptographic verdict')
        return result(finding,'confirmed','two fresh plaintext markers returned their exact Base64 encodings; reversible encoding, not confidentiality encryption',exchanges,
            'sent=3/3; own generated plaintext only; no password guessing/decryption of private data')
    except (OSError,ValueError,TimeoutError) as exc:
        return result(finding,'inconclusive',str(exc),exchanges)
