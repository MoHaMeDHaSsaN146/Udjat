"""Parallel hakrawler + katana discovery, bounded Python fallback, one merged endpoint stream."""
from __future__ import annotations
import concurrent.futures
from contextvars import copy_context
import json
import logging
import re
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from app import db, scope, runtime, sessions
from app.collectors import _shell
from app.models import Finding, Project
from app.normalize import endpoint_path
from app.sessions import SessionError

log = logging.getLogger(__name__)
HREF_RE = re.compile(r'''(?:href|src|action)\s*=\s*["']([^"'#]+)''', re.I)
MAX_PAGES = 40
MAX_HOSTS = 30
_cleartext_warned: set[tuple[str, str]] = set()

def _pair(url, project):
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ('http', 'https') or not parts.hostname:
            return None
        scope.check_or_raise(url, project.project_dir)
        from app.services import identity
        host, port, scheme = identity(url)
        authority = f'[{host}]' if ':' in host else host
        return host, f'{scheme}://{authority}:{port}' + endpoint_path(url)
    except (ValueError, PermissionError):
        return None

def _external(engine, host, project, workdir):
    """Require installed-tool scope/redirect flags; never silently use unsafe defaults.

    External engines are always anonymous: an operator session's cookies are
    never placed on a tool command line (process arguments are world-readable
    on most systems). When a session is bound, ``run`` additionally performs
    the authenticated Python crawl below, and merges both result sets.
    """
    help_result = _shell.run([engine, '-h'], timeout=15)
    if help_result.missing_binary:
        return None
    help_text = help_result.stdout + help_result.stderr
    if '-dr' not in help_text:
        log.warning('%s lacks a verified disable-redirect flag; using bounded fallback', engine)
        return None
    url = f'https://{host}/'
    if engine == 'hakrawler':
        cmd = [engine, '-d', '2', '-dr', '-t', '2']
        result = _shell.run(cmd, timeout=300, input_text=url + '\n')
    else:
        if '-cs' not in help_text:
            return None
        cmd = [engine, '-u', url, '-d', '2', '-silent', '-dr', '-cs',
               '^https?://' + re.escape(host) + r'(?::\d+)?/', '-rl', '5', '-c', '2']
        result = _shell.run(cmd, timeout=300)
    if result.returncode != 0 or result.timed_out:
        log.warning('%s failed: %s', engine, result.stderr[:200])
        return None
    return [pair for line in result.stdout.splitlines() if (pair := _pair(line.strip(), project))]

def _fetch_text(url, auth=True):
    """Fetch one page. ``auth=False`` NEVER attaches cookies, even when the
    run context names a session: the dual-mode rule needs an anonymous view of
    the same route as evidence, not a second authenticated one."""
    headers = {'User-Agent': 'Udjat crawler'}
    ctx = runtime.current.get()
    session_name = ctx.get('session') if ctx and auth else None
    project = ctx.get('project') if ctx else None
    if session_name and project is not None:
        parts = urllib.parse.urlsplit(url)
        # Same host-binding / https_only rules as authcrawl: jar_for returns
        # None for any host the session is not bound to, so a session for A
        # can never leak into a crawl of B. SessionError (deleted session) is
        # deliberately not swallowed — an anonymous downgrade would be silent.
        cookie = sessions.jar_for(project, session_name, parts.netloc,
                                  scheme=parts.scheme)
        if cookie:
            headers['Cookie'] = cookie
            if parts.scheme == 'http' and (session_name, parts.netloc.lower()) not in _cleartext_warned:
                _cleartext_warned.add((session_name, parts.netloc.lower()))
                log.warning(
                    'crawler[%s]: CLEARTEXT http request to %s carries the session '
                    'cookie — declare the session https_only to forbid this',
                    session_name, parts.netloc)
    req = urllib.request.Request(url, headers=headers)
    with scope.urlopen(req, timeout=12) as response:
        return response.read(500_000).decode('utf-8','replace')

def _python(host, project, auth=True):
    """Breadth-first crawl including sitemap locs; depth 2, pages 40, 5 req/s.

    ``auth=False`` is the anonymous half of the dual-mode rule.
    """
    from app.fuzzer.runner import RateLimiter
    limiter = RateLimiter(5)
    queue = [(url, 0) for url in scope.seed_urls(host, project.project_dir)]
    seen, found = set(), set()
    for url, depth in queue:
        if len(seen) >= MAX_PAGES:
            break
        if url in seen or _pair(url, project) is None:
            continue
        seen.add(url)
        limiter.wait()
        try:
            body = _fetch_text(url, auth=auth)
        except SessionError:
            raise
        except (OSError, ValueError, TimeoutError):
            if url.startswith('https://'):
                queue.append(('http://' + url[8:], depth))
            continue
        links = [m.group(1) for m in HREF_RE.finditer(body)]
        if url.endswith('robots.txt'):
            links += [line.split(':',1)[1].strip() for line in body.splitlines() if line.lower().startswith(('allow:', 'disallow:', 'sitemap:'))]
        if '<loc' in body or ':loc' in body:
            try:
                links += [e.text.strip() for e in ET.fromstring(body).iter() if e.tag.split('}')[-1] == 'loc' and e.text]
            except ET.ParseError:
                pass
        for link in links:
            absolute = urllib.parse.urljoin(url, link)
            pair = _pair(absolute, project)
            if pair is None:
                continue
            found.add(pair)
            if depth < 2 and len(queue) < MAX_PAGES * 4:
                queue.append((urllib.parse.urldefrag(absolute)[0], depth + 1))
    return sorted(found)

def merge_results(results):
    """Map (host,URL) to all discovery sources; retain legacy path-only input, before persistence or UI events."""
    merged = {}
    for source, pairs in results:
        for host, path in pairs:
            key = path if path.startswith(('http://','https://')) else endpoint_path(path)
            merged.setdefault((host.lower(), key), set()).add(source)
    return merged

def run(project: Project, workdir: Path, on_item=None) -> list[Finding]:
    ctx = runtime.current.get()
    session = ctx.get('session') if ctx else None
    lines = ctx["scope"] if ctx else scope.load_scope_lines(project.project_dir)
    hosts = [h for h in (db.list_hostnames(project.db_path) or [project.root_target])
             if scope.is_in_scope(h, lines)][:MAX_HOSTS]
    if session:
        log.info("crawler: session %r bound — authenticated Python pass merges "
                 "with the anonymous external engines", session)
    results = []
    for host in hosts:
        scope.check_or_raise(host, project.project_dir)
        # Two engines overlap. Merge only after both finish, so UI sees unique rows.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            jobs = {pool.submit(copy_context().run, _external, engine, host, project, workdir): engine
                    for engine in ('hakrawler', 'katana')}
            successful = 0
            for future in concurrent.futures.as_completed(jobs):
                engine = jobs[future]
                pairs = future.result()
                if pairs is not None:
                    successful += 1
                    results.append((engine, pairs))
            # Dual-mode rule: both views are always attempted. External
            # engines can only ever be anonymous, so when they succeed they
            # ARE the anonymous half; the Python pass adds the authenticated
            # half. When they fail, the Python crawler supplies the anonymous
            # half explicitly (auth=False) and then the authenticated one —
            # never one instead of the other.
            if successful == 0:
                results.append(('python-crawler', _python(host, project, auth=False)))
            if session:
                results.append(('python-crawler-auth', _python(host, project, auth=True)))
    merged = merge_results(results)
    findings = []
    for (host, discovered), sources in sorted(merged.items()):
        service_url = discovered if discovered.startswith(('http://','https://')) else None
        path = endpoint_path(discovered)
        if on_item:
            on_item({'type':'path','host':host,'path':path,'sources':sorted(sources),'url':service_url})
        findings.append(Finding(hostname=host, category='INFO', kind='endpoint',
                                value=host+path, endpoint_path=path, service_url=service_url,
                                endpoint_source=','.join(sorted(sources)),
                                raw_json=json.dumps({'sources':sorted(sources),'url':service_url})))
    (workdir/'crawled_urls.txt').write_text('\n'.join((p if p.startswith(('http://','https://')) else f'{h}{p}') for h,p in sorted(merged))+'\n',encoding='utf-8')
    log.info('crawler: %d unique endpoints after merging tool results', len(findings))
    return findings
