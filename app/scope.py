"""Validated deny-first host/URL policy and redirect-safe target HTTP."""
from __future__ import annotations
from dataclasses import dataclass
from functools import lru_cache
import ipaddress
import logging
import os
from pathlib import Path
import re
import tempfile
import urllib.parse
import urllib.request

log = logging.getLogger(__name__)


def target_host(target: str) -> str:
    value = target.strip()
    if '://' in value:
        parts = urllib.parse.urlsplit(value)
        if parts.scheme not in ('http', 'https') or parts.username is not None or parts.password is not None:
            raise ValueError('target must be http(s), without credentials')
        value = parts.hostname or ''
    else:
        try:
            return str(ipaddress.ip_address(value.strip('[]')))
        except ValueError:
            parts = urllib.parse.urlsplit('//' + value)
            if parts.username is not None or parts.password is not None:
                raise ValueError('credentials are not a target host')
            value = parts.hostname or ''
    if not value:
        raise ValueError('empty target host')
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        host = value.rstrip('.').encode('idna').decode('ascii').lower()
        if len(host) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                  for label in host.split('.')):
            raise ValueError('invalid target hostname')
        return host


def normalized_path(path):
    """Reject ambiguous decoding rather than widening a permission.

    DECISION — ``%00`` is refused permanently (operator-approved 2026-12-02).
    A NUL inside a path is the one decode that can turn an allowed scope entry
    into a different resource at the server: PHP's PDO Firebird driver drops
    the closing quote after a NUL (CVE-2025-14179), and several path-join bugs
    truncate at the same byte.  Accepting it would mean every rule match has to
    reason about what a *different* parser does after the NUL — a general
    bypass risk traded for a single, very old bug class.  The trade is refused:
    a target that only answers a NUL-bearing path is out of scope, and the
    operator tests it by hand.  Do not relax this to add a probe; add a dossier
    (``docs/CHECK_DOSSIER_nul-byte-sql-2026-12-02.md`` is the existing one).
    ``tests/test_scope_nul_byte_decision.py`` fails if this changes by accident.
    """
    if re.search(r'%(?![a-fA-F0-9]{2})', path):
        raise ValueError('invalid percent escape in path')
    decoded = path
    for _ in range(4):
        if re.search(r'%(?:2f|5c|00)', decoded, re.I):
            raise ValueError('encoded separator/control in path')
        next_value = urllib.parse.unquote(decoded, errors='strict')
        if next_value == decoded:
            break
        decoded = next_value
    if '%' in decoded or '\\' in decoded or any(ord(c) < 32 or ord(c) == 127 for c in decoded):
        raise ValueError('ambiguous or control character in path')
    if any(segment in ('.', '..') for segment in decoded.split('/')):
        raise ValueError('dot segments are not permitted in scope paths')
    return decoded or '/'


@dataclass(frozen=True)
class Rule:
    deny: bool
    host: str = ''
    network: object = None
    wildcard: bool = False
    children: bool = False
    scheme: str = ''
    port: int | None = None
    path: str | None = None
    prefix: bool = False
    universal: bool = False

    def matches(self, target):
        parts = urllib.parse.urlsplit(target if '://' in target else '//'+target)
        host = target_host(target)
        if parts.scheme and parts.scheme not in ('http', 'https'):
            return False
        if parts.username is not None or parts.password is not None:
            return False
        path = normalized_path(parts.path)
        if self.universal:
            return True
        if self.network is not None:
            try:
                return ipaddress.ip_address(host) in self.network
            except ValueError:
                return False
        same = host == self.host
        child = host.endswith('.'+self.host)
        if not ((same and not self.wildcard) or (child and (self.children or self.wildcard))):
            return False
        if self.scheme and parts.scheme != self.scheme:
            return False
        if self.path is not None or self.scheme or self.port is not None:
            if parts.scheme not in ('http','https'):
                return False
            actual_port = parts.port or (443 if parts.scheme == 'https' else 80)
            expected_port = self.port or (443 if parts.scheme == 'https' else 80)
            if actual_port != expected_port:
                return False
        if self.path is not None:
            return path.startswith(self.path) if self.prefix else path == self.path
        # Legacy bare host/CIDR rules retain their existing all-services meaning.
        return True


@lru_cache(maxsize=2048)
def parse_rule(raw):
    value = raw.strip()
    if not value or any(c.isspace() for c in value):
        raise ValueError('empty rule or embedded whitespace')
    deny = value.startswith('!')
    value = value[1:] if deny else value
    if value == '*':
        return Rule(deny, universal=True)
    exact, wildcard = value.startswith('='), value.startswith('*.')
    value = value[1:] if exact else value[2:] if wildcard else value
    if '/' in value and '://' not in value:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            network = None
        if network is not None:
            if exact or wildcard:
                raise ValueError('CIDR cannot have exact/wildcard prefix')
            return Rule(deny, network=network)
    try:
        literal = ipaddress.ip_address(value.strip('[]'))
    except ValueError:
        literal = None
    if literal is not None:
        if wildcard:
            raise ValueError('IP address cannot have wildcard')
        return Rule(deny,host=str(literal))
    has_scheme = '://' in value
    parts = urllib.parse.urlsplit(value if has_scheme else '//'+value)
    if has_scheme and parts.scheme not in ('http','https'):
        raise ValueError('only HTTP and HTTPS URL rules are supported')
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError('scope rules cannot contain credentials, query or fragment')
    host = target_host(value)
    port = parts.port  # validates malformed/out-of-range ports
    if port == 0:
        raise ValueError('port zero is not supported')
    path = parts.path or None
    prefix = bool(path and path.endswith('/*'))
    if path:
        path = normalized_path(path[:-1] if prefix else path)
    if '*' in (path or '') or '*' in host:
        raise ValueError('only host wildcard and terminal path /* are supported')
    scheme = parts.scheme if has_scheme else ''
    if scheme and port is None:
        port = 443 if scheme == 'https' else 80
    return Rule(deny, host, wildcard=wildcard,
                children=not exact and not has_scheme and path is None and port is None,
                scheme=scheme, port=port, path=path, prefix=prefix)


def validate_lines(lines: list[str]) -> list[str]:
    validated = []
    if len(lines) > 10000:
        raise ValueError('scope exceeds 10000 rules')
    for number, raw in enumerate(lines,1):
        value = raw.strip()
        if not value or value.startswith('#'):
            continue
        try:
            parse_rule(value)
        except (ValueError, UnicodeError) as exc:
            raise ValueError(f'scope line {number}: {exc}') from exc
        if value not in validated:
            validated.append(value)
    return validated


def load_scope_lines(project_dir: Path) -> list[str]:
    path = project_dir / '.scope'
    if not path.exists():
        return []
    if path.stat().st_size > 2*1024*1024:
        raise ValueError('scope file exceeds 2 MiB')
    return validate_lines(path.read_text(encoding='utf-8').splitlines())


def write_scope(project_dir: Path, lines: list[str], metadata=None) -> None:
    validated = validate_lines(lines)
    text = '\n'.join(validated)+'\n'
    if metadata is not None:
        import json
        text = '# import metadata: '+json.dumps(metadata,ensure_ascii=True)+'\n'+text
    fd, name = tempfile.mkstemp(prefix='.scope-', dir=project_dir)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name,project_dir/'.scope')
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _declared_origin(project, host: str) -> str | None:
    """The project's concrete origin when it belongs to this host."""
    if project is None:
        return None
    try:
        from app.origins import origin_for
        return origin_for(project, host)
    except (ImportError, OSError, ValueError):
        return None


def normalize_target(target: str, project, scope_lines: list[str]) -> str:
    """Rewrite a default-port target to the project's declared origin.

    A project declared as http://host:3000 is still probed by collectors that
    build http://host/ (implicit 80/443). That request is outside the exact
    URL rule, so it used to fail scope before the collector could see the
    real service. Resolve only the default-port case; an explicitly different
    port must stay untouched and be refused by scope.
    """
    try:
        parts = urllib.parse.urlsplit(target)
    except ValueError:
        return target
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        return target
    try:
        port = parts.port
    except ValueError:
        return target
    if port not in (None, 80, 443):
        return target
    origin = _declared_origin(project, parts.hostname)
    if not origin:
        return target
    try:
        origin_parts = urllib.parse.urlsplit(origin)
    except ValueError:
        return target
    if (origin_parts.scheme not in ('http', 'https') or not origin_parts.hostname
            or not is_in_scope(origin, scope_lines)):
        return target
    if is_in_scope(target, scope_lines):
        return target
    return urllib.parse.urlunsplit((origin_parts.scheme, origin_parts.netloc,
                                   parts.path or '/', parts.query,
                                   parts.fragment))


def is_in_scope(target: str, scope_lines: list[str]) -> bool:
    try:
        rules = [parse_rule(line) for line in validate_lines(list(scope_lines))]
        matching = [rule for rule in rules if rule.matches(target)]
        return bool(matching) and not any(rule.deny for rule in matching)
    except (ValueError, UnicodeError):
        return False


def check_or_raise(target: str, project_dir: Path) -> None:
    from app.runtime import current
    ctx = current.get()
    project = (ctx['project'] if ctx and ctx['project'].project_dir == project_dir
               else None)
    lines = ctx['scope'] if project is not None else load_scope_lines(project_dir)
    candidate = target
    if project is not None and '://' not in target:
        try:
            origin = _declared_origin(project, target_host(target))
        except (ValueError, UnicodeError):
            origin = None
        if origin:
            candidate = origin
    if project is not None:
        # Third-party CNAME policy (round item [7], 2026-12-09): a host whose
        # CNAME points at a SaaS provider is not the target's asset.  The
        # collector records it; until .scope names it affirmatively, every
        # target request is refused.  A host that was never recorded is not
        # affected, so this changes no other rule.
        from app.third_party import blocks as third_party_blocks

        if third_party_blocks(project.project_dir, candidate, lines):
            raise PermissionError(
                f'target {target!r} has a third-party CNAME and is '
                'unverified; approve a deny rule or confirm ownership first')
    if not is_in_scope(candidate, lines):
        raise PermissionError(f'target {target!r} is NOT in scope; active request refused')


def host_is_candidate(host, lines):
    """Discovery filter only: never use this helper to authorize a request."""
    for line in validate_lines(list(lines)):
        rule = parse_rule(line)
        if rule.deny:
            continue
        if rule.universal or rule.network is not None:
            if rule.matches(host):
                return True
        elif host == rule.host or ((rule.children or rule.wildcard) and host.endswith('.'+rule.host)):
            return True
    return False


def seed_urls(host, project_dir):
    """Return concrete allowed crawl starts, preserving path/port restrictions."""
    from app.runtime import current
    ctx = current.get()
    lines = ctx['scope'] if ctx and ctx['project'].project_dir == project_dir else load_scope_lines(project_dir)
    urls=[]
    for line in validate_lines(list(lines)):
        rule=parse_rule(line)
        # host_is_candidate compares hostnames; passing "host:port" here made
        # every session-bound seed disappear even after the authority fix.
        candidate_host = host
        if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
            candidate_host = host.rsplit(":", 1)[0]
        if rule.deny or not host_is_candidate(candidate_host,[line]):
            continue
        for scheme in ([rule.scheme] if rule.scheme else ['https','http']):
            # "host:port" is an authority, not an IPv6 literal. Wrapping it in
            # brackets made every session-bound seed invalid: the role-diff
            # crawl on 192.168.8.51:3000 answered "no in-scope crawl start"
            # although the scope rule named that exact origin.
            has_port = host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit()
            authority = f"[{host}]" if host.count(":") > 1 else host
            if rule.port is not None and not has_port:
                authority += ":" + str(rule.port)
            paths=[rule.path] if rule.path is not None else ['/','/robots.txt','/sitemap.xml']
            for path in paths:
                url=f'{scheme}://{authority}{path}'
                if is_in_scope(url,lines) and url not in urls:
                    urls.append(url)
    # Operator-supplied seeds: a route that nothing links to (an account
    # screen behind a redirect, a POST-only form page) is unreachable by
    # link-following alone. settings.json seed_paths names those routes.
    import json
    from pathlib import Path as _Path
    from urllib.parse import urlsplit as _urlsplit
    try:
        configured = json.loads(
            (_Path(project_dir) / 'settings.json').read_text(
                encoding='utf-8')).get('seed_paths') or []
    except (OSError, ValueError):
        configured = []
    # A bare seed inherits the scheme and port the project declared. Building
    # `https://host` unconditionally made every operator seed unreachable on an
    # http-only target (measured 2026-11-03: scope http://192.168.8.51:3000,
    # /rest/products/search?q=apple was dropped by is_in_scope before any
    # engine saw it, so the confirmed injectable route never entered the run).
    from app.origins import base_url as _declared_origin
    project = (ctx['project'] if ctx and ctx['project'].project_dir == project_dir
               else None)
    declared = _declared_origin(project) if project is not None else None
    extra = []
    for entry in configured:
        if not isinstance(entry, str) or not entry.strip():
            continue
        entry = entry.strip()
        # Only a PREFIX makes the entry absolute. A bare path whose query
        # embeds a URL (`/redirect?to=https://owasp.org`) contains '://' but is
        # still a path on this host; treating it as absolute left hostname None,
        # the seed was silently dropped, and the open-redirect route never
        # entered the inventory (measured 2026-11-03).
        if entry.lower().startswith(('http://', 'https://')):
            url = entry
        else:
            path = entry if entry.startswith('/') else '/' + entry
            candidates = []
            if declared:
                parts = _urlsplit(declared)
                if parts.hostname == host:
                    candidates.append(f'{parts.scheme}://{parts.netloc}{path}')
            for line in validate_lines(list(lines)):
                rule = parse_rule(line)
                if rule.deny or not host_is_candidate(host, [line]):
                    continue
                authority = '[' + host + ']' if ':' in host else host
                if rule.port is not None:
                    authority += ':' + str(rule.port)
                for scheme in ([rule.scheme] if rule.scheme else ['http', 'https']):
                    candidates.append(f'{scheme}://{authority}{path}')
            url = next((c for c in candidates if is_in_scope(c, lines)), None)
            if url is None:
                continue
        try:
            same_host = _urlsplit(url).hostname == host
        except ValueError:
            same_host = False
        if same_host and is_in_scope(url, lines) and url not in extra:
            extra.append(url)
    # Operator seeds come first: the external engines accept only a handful
    # of roots, and a target that publishes robots.txt/sitemap.xml otherwise
    # fills every slot with defaults and silently drops the route the operator
    # needed (measured 2026-11-02: showTransactions never fetched).
    return extra + [url for url in urls if url not in extra]


def urlopen(url, *args, **kwargs):
    """Validate the destination before the first request and each redirect.

    Optional proxy="http(s)://host:port" (no credentials) routes the request
    through a local inspection proxy (e.g. Burp) for manual review â€” the
    DESTINATION is still scope-checked exactly as without a proxy.

    ``follow_redirects=False`` returns the exact first-hop response and lets
    urllib raise ``HTTPError`` for a 3xx. The dual-mode crawl needs that: a
    redirect to a login page is evidence about that route, not a detour to be
    silently followed (and the caller still gets the status/Location headers).
    """
    from app.runtime import current
    ctx = current.get()
    if ctx is None:
        raise PermissionError('target HTTP requires an explicit run context')
    address = url.full_url if isinstance(url, urllib.request.Request) else url
    target = normalize_target(address, ctx['project'], ctx['scope'])
    if isinstance(url, urllib.request.Request):
        if target != address:
            headers = {k: v for k, v in url.headers.items()
                       if k.lower() != 'host'}
            url = urllib.request.Request(
                target, data=url.data, headers=headers,
                method=url.get_method())
        # Otherwise keep the Request intact.  Replacing it with the URL string
        # silently downgraded POST to GET and dropped body/headers (measured
        # 2026-11-07: every active_web login reached PracticeC as GET and
        # returned 500, while a direct POST returned 200).
    else:
        url = target
    check_or_raise(target, ctx['project'].project_dir)
    # A project may select a named header profile (Intigriti's researcher
    # header is the motivating case).  It is applied here, at the single
    # target-request gate, so every Python HTTP path carries it.  A dangling
    # selection is reported as partial coverage, not refused: the operator may
    # have decided the header is optional.
    from app import headers as header_profiles
    header_problem = header_profiles.project_problem(ctx['project'])
    if header_problem:
        if header_profiles.project_required(ctx['project']):
            raise PermissionError(
                header_problem + ' (required header profile; request refused)')
        log.warning("%s", header_problem)
        try:
            from app.runtime import mark_outcome
            mark_outcome("note", header_problem)
        except (ImportError, ValueError, PermissionError):
            pass
    profile_headers = header_profiles.project_headers(ctx['project'])
    if profile_headers and not isinstance(url, urllib.request.Request):
        url = urllib.request.Request(target, headers=profile_headers)
    # One gate for every target request.  Modules that already asked the
    # operator mark the Request "approved"; a caller-owned fixed query marks
    # it "readonly" (audited, never silently skipped).
    request = url if isinstance(url, urllib.request.Request) else None
    if request is not None and profile_headers:
        present = {str(name).lower() for name in request.headers}
        for name, value in profile_headers.items():
            if name.lower() not in present:
                request.add_header(name, value)
    method = (request.get_method() if request is not None else "GET").upper()
    # RFC 9110 lists TRACE as safe and idempotent: it changes no target state
    # and the response is the request echoed back.  It is the only method
    # outside this set that the gate treats as read-only.
    if method not in ("GET", "HEAD", "OPTIONS", "TRACE"):
        from app import mutation
        marker = str(getattr(request, "_udjat_mutation", "") or "")
        body = request.data if request is not None else None
        if marker == "readonly":
            mutation.readonly(method, target, body,
                              "fixed read-only query through scope.urlopen")
        elif marker != "approved" and not mutation.permit(
                method, target, body,
                "target request through scope.urlopen"):
            raise PermissionError(
                f"mutation refused by the gate: {method} {target} "
                f"(policy {mutation.policy()!r})")

    class ScopedRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            try:
                newurl = normalize_target(newurl, ctx['project'], ctx['scope'])
                check_or_raise(newurl, ctx['project'].project_dir)
            except (PermissionError, ValueError):
                fp.close()
                raise
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    class ObservedRedirect(ScopedRedirect):
        """Report the 3xx instead of following it.

        The hop is deliberately NOT scope-checked: refusing it would hide the
        most informative case (a login/OAuth redirect to a host outside the
        engagement). Nothing is sent to that host — the response itself is the
        evidence, and the Location header is stored redacted.
        """
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    from app.budget_http import handlers as budget_handlers
    redirect_handler = (ScopedRedirect() if kwargs.pop('follow_redirects', True)
                        else ObservedRedirect())
    handlers = [redirect_handler, *budget_handlers(kwargs.get("context"))]
    context = kwargs.pop('context', None)
    if context is not None:
        pass  # SSL context is supplied to the budget HTTPS handler above.
    proxy = kwargs.pop('proxy', None)
    if proxy:
        try:
            parts = urllib.parse.urlsplit(proxy)
        except ValueError as exc:
            raise ValueError(f"bad proxy URL: {exc}")
        if (parts.scheme not in ('http', 'https') or not parts.hostname
                or parts.username or parts.password):
            raise ValueError("proxy must be http(s)://host:port with no credentials")
        handlers.append(urllib.request.ProxyHandler(
            {"http": proxy, "https": proxy}))
    else:
        # An explicit EMPTY ProxyHandler. Without one, build_opener() installs
        # the default ProxyHandler, which reads HTTP_PROXY/HTTPS_PROXY from the
        # environment and sends *target* traffic through it. Measured on this
        # machine (2026-10-26): HTTP_PROXY was set by the IDE, 83 of 208
        # loopback responses came back 502 from that proxy, and one scan of the
        # same 187 routes stalled for 10 462 s while an identical re-run took
        # 477 s. A recon tool must not route engagement traffic through a
        # developer's proxy unless the caller asked for it (`proxy=` above).
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers).open(url, *args, **kwargs)
