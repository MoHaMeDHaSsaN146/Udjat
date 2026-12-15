"""Parallel hakrawler + katana discovery, bounded Python crawl, one merged endpoint stream."""
from __future__ import annotations
import concurrent.futures
from contextvars import copy_context
import html
import json
import logging
import re
import sqlite3
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from app import adapters, budget_http, db, origins, scope, runtime, sessions
from app.collectors import _shell
from app.models import Finding, Project
from app.normalize import endpoint_path
from app.sessions import SessionError

log = logging.getLogger(__name__)
HREF_RE = re.compile(r'''(?:href|src|action)\s*=\s*["']([^"'#]+)''', re.I)
# A route named inside a JavaScript handler is still a route. PracticeA's
# high-level SQL Injection renders no <form> and no <input> at all — only
# `onclick="javascript:popUp('session-input.php')"` — so the injectable
# parameter lives one hop away, on a page the crawler never opened. Measured
# 2026-10-27: sqli and sqli_blind were the only two PracticeA modules missing at
# `high`, and this is why. The same shape is ordinary in SPAs
# (`fetch('/api/x')`, `location.href='/next'`).
JS_ROUTE_RE = re.compile(
    r"""(?:popUp|window\.open|location\.(?:href|assign|replace)|fetch|open)"""
    r"""\s*[=(]\s*['"]([^'"\s>]{1,200})['"]""", re.I)
MAX_PAGES = 40
MAX_OPERATOR_SEEDS = 200
MAX_HOSTS = 30
#: Pacing ceilings. A host in a WAF cooldown used to answer every page with the
#: transport's full 125 s permit wait: measured 2026-12-13 on coindcx.com, the
#: Python pass sat inside Budget.acquire for ten minutes and produced zero
#: endpoints, so nothing downstream ever ran. A page now waits at most
#: PAGE_ACQUIRE_WAIT for a permit, and after HOST_BUDGET_TIMEOUTS such waits the
#: rest of that host is left to the next run.
PAGE_ACQUIRE_WAIT = 10.0
HOST_BUDGET_TIMEOUTS = 2

def _env_float(name, default, low, high):
    import os
    try:
        value = float(os.environ.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(low, min(high, value))


#: Wall-clock ceiling for one run: two engines x 300 s x 30 hosts is hours, and
#: a scan that never returns is worse than a partial one that says so. The
#: ceiling follows UDJAT_CRAWL_TOTAL_SECONDS for a large scope (measured
#: 2026-12-13: coindcx scanD and bitoasis scanE both hit 600 s with hosts left
#: unvisited).
CRAWL_TOTAL_SECONDS = _env_float("UDJAT_CRAWL_TOTAL_SECONDS", 600.0, 30.0, 7200.0)
PER_HOST_SECONDS = _env_float("UDJAT_CRAWL_PER_HOST_SECONDS", 120.0, 5.0, 900.0)
#: Engine hosts that timed out are written here (one JSON per host) and the
#: whole retry list for the next run goes to crawler-retry.json in the run
#: directory, with the queue kept in project meta.
RETRY_DIR = "crawler-retry"
PENDING_META_KEY = "crawler_retry_hosts"


def _page_budget(seed_count: int) -> int:
    """Page cap that never silently drops explicitly named operator seeds.

    The old fixed 40-page cap truncated a 59-seed project before the Python
    pass reached its last seeds (measured on PracticeB: 19 routes missing). The
    budget keeps the bounded link-following behaviour, but grows with the
    operator's seed list and has its own hard ceiling.
    """
    return min(MAX_PAGES + max(0, int(seed_count)), MAX_OPERATOR_SEEDS)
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

def _is_real_project(project) -> bool:
    """True when this is a project directory with a scope file on disk."""
    try:
        return project is not None and (Path(project.project_dir) / ".scope").is_file()
    except (OSError, TypeError, AttributeError):
        return False


def _record_retry(workdir, engine, host, elapsed, reason="timeout"):
    """Save one timed-out engine host for the next run (host + elapsed time)."""
    try:
        folder = Path(workdir) / RETRY_DIR
        folder.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(host))[:120]
        (folder / f"{engine}-{safe}.json").write_text(
            json.dumps({"engine": engine, "host": host,
                        "elapsed_s": round(float(elapsed), 1),
                        "reason": reason}),
            encoding="utf-8")
    except (OSError, ValueError, TypeError) as exc:
        log.debug("crawler retry record failed for %s: %s", host, exc)


def _retry_entries(workdir) -> list[dict]:
    folder = Path(workdir) / RETRY_DIR
    out: list[dict] = []
    if not folder.is_dir():
        return out
    for path in sorted(folder.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("host"):
            out.append(data)
    return out


def _load_pending(project) -> list[str]:
    try:
        raw = db.get_meta(project.db_path, PENDING_META_KEY)
    except (OSError, ValueError, sqlite3.Error):
        return []
    try:
        data = json.loads(raw or "[]")
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    return [str(h) for h in data if isinstance(h, str) and h]


def _save_pending(project, hosts: list[str]) -> None:
    try:
        db.set_meta(project.db_path, PENDING_META_KEY,
                    json.dumps(sorted({h for h in hosts if h})))
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.debug("crawler pending-host save failed: %s", exc)


def _redirect_host(roots: list[str], host: str, project) -> str:
    """In-scope host that the first seed lands on after a redirect, else ''.

    Measured 2026-12-13: hakrawler printed "No URLs were found ... it redirects
    to a subdomain" for 18 hosts that 301 to www.<host>, so the engine gave
    nothing and the scan stayed partial for a reason the crawler can resolve.
    """
    if not _is_real_project(project) or not roots:
        return ""
    info: dict = {}
    try:
        _fetch_text(roots[0], auth=False, _info=info)
    except (OSError, ValueError, TimeoutError, PermissionError):
        return ""
    try:
        final_host = (urllib.parse.urlsplit(
            str(info.get("final_url") or "")).hostname or "").lower()
    except ValueError:
        return ""
    if not final_host or final_host == str(host).lower():
        return ""
    try:
        scope.check_or_raise(final_host, project.project_dir)
    except (ValueError, PermissionError):
        return ""
    return final_host


def _external(engine, host, project, workdir, proxy=None, timeout=300):
    """Require installed-tool scope/redirect flags; never silently use unsafe defaults.

    External engines are always anonymous: an operator session's cookies are
    never placed on a tool command line (process arguments are world-readable
    on most systems). When a session is bound, ``run`` additionally performs
    the authenticated Python crawl below, and merges both result sets.

    ``proxy`` is the loopback metering gateway. It is passed as a command-line
    flag to katana and as proxy environment variables to hakrawler, so every
    byte either tool sends is scope-checked and budget-claimed before it leaves
    the machine. Without it the shell gate refuses the command (126).
    """
    # The help flag is the tool's own, taken from its adapter contract, never
    # guessed here: hakrawler defines -h as "custom headers" and answers -help
    # instead, so a hardcoded -h made every scan look degraded (G-24). One
    # source of truth means the next tool with the same quirk is covered by
    # adding a contract, not by hunting for call sites.
    contract = adapters.CONTRACTS.get(engine)
    help_argv = list(contract.probe) if contract else ['-h']
    help_result = _shell.run([engine, *help_argv], timeout=15)
    if help_result.missing_binary:
        return None
    help_text = help_result.stdout + help_result.stderr
    if '-dr' not in help_text:
        log.warning('%s lacks a verified disable-redirect flag; using bounded fallback', engine)
        # Say it where the operator can see it. Measured 2026-10-31: hakrawler
        # contributed zero endpoints in two consecutive scans and the scan
        # reported nothing at all — the reason was a log line on a host the
        # operator was not reading. A tool that silently contributes nothing is
        # indistinguishable from a tool that found nothing.
        from app.runtime import mark_outcome
        mark_outcome('partial', f'{engine}: help lacks -dr, engine skipped')
        return None
    # Seeds come from the scope rules, not from a hardcoded https guess: an
    # http-only target (every lab in this repo, and plenty of real hosts)
    # otherwise fails TLS and reports zero endpoints while looking healthy.
    # robots.txt and sitemap.xml are seeds too, because katana does not fetch
    # them at depth 2 without -kf, and the paths they advertise (disallowed
    # admin routes, sitemap pages) are otherwise never discovered. Both
    # schemes are offered when the rule allows them; katana accepts repeated
    # -u and hakrawler reads one URL per stdin line.
    roots: list[str] = []
    for seed in scope.seed_urls(host, project.project_dir):
        parts = urllib.parse.urlsplit(seed)
        if parts.scheme not in ('http', 'https') or not parts.netloc:
            continue
        if seed not in roots:
            roots.append(seed)
    if not roots:
        roots = origins.seed_urls(project, host)
    # Operator seeds are first (scope.seed_urls). A 6-root cap silently
    # dropped the 7th+ operator route -- /redirect?to= and /rest/user/whoami
    # never reached an engine (measured 2026-11-03), so the seed list could
    # not cover the surface the operator explicitly named. 12 still bounds a
    # runaway scope file.
    roots = roots[:12]
    if engine != 'hakrawler' and '-cs' not in help_text:
        from app.runtime import mark_outcome
        mark_outcome('partial', f'{engine}: help lacks -cs, engine skipped')
        return None

    def _attempt(crawl_host, attempt_roots):
        if engine == 'hakrawler':
            cmd = [engine, '-d', '2', '-dr', '-t', '2']
            env = ({'HTTP_PROXY': proxy, 'HTTPS_PROXY': proxy,
                    'http_proxy': proxy, 'https_proxy': proxy} if proxy else None)
            res = _shell.run(cmd, timeout=timeout,
                             input_text='\n'.join(attempt_roots) + '\n', env=env)
        else:
            # -ndef drops katana's default extension filter: without it .map,
            # .lock, .txt and .json URLs are discovered but never reported, which
            # cost four matrix-all classes (composer.lock, robots.txt and both
            # sourcemaps) in the first integrated run.
            cmd = [engine] + [token for root in attempt_roots for token in ('-u', root)] + [
                '-d', '2', '-silent', '-dr', '-ndef', '-cs',
                '^https?://' + re.escape(crawl_host) + r'(?::\d+)?/', '-rl', '5', '-c', '2',
                '-jc']
            if proxy:
                cmd += ['-proxy', proxy]
            res = _shell.run(cmd, timeout=timeout)
        found_lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        found_pairs = [pair for line in found_lines if (pair := _pair(line, project))]
        return res, found_lines, found_pairs

    started = time.monotonic()
    result, lines, pairs = _attempt(host, roots)
    revisited = ''
    if (result.returncode == 0 and not result.timed_out and not pairs and not lines
            and (result.stderr or '').strip()):
        # K4/C3: "No URLs were found ... it redirects to a subdomain". Ask where
        # the seed actually lands and re-seed the engine there once; partial is
        # reported only if that also yields nothing.
        target_host = _redirect_host(roots, host, project)
        if target_host:
            retry_roots = (scope.seed_urls(target_host, project.project_dir)
                           or [f'https://{target_host}/'])
            log.info('%s: %s redirects to %s — re-seeding there', engine, host, target_host)
            result, lines, pairs = _attempt(target_host, retry_roots[:12])
            revisited = target_host
    if result.returncode != 0 or result.timed_out:
        elapsed = round(time.monotonic() - started, 1)
        log.warning('%s failed: %s', engine, result.stderr[:200])
        from app.runtime import mark_outcome
        reason = 'timed out' if result.timed_out else f'exited {result.returncode}'
        if result.timed_out and _is_real_project(project):
            _record_retry(workdir, engine, host, elapsed)
        mark_outcome('partial', f'{engine}: {reason} — '
                                f'{(result.stderr or "").strip()[:120]}')
        return None
    if not pairs:
        from app.runtime import mark_outcome
        if revisited:
            mark_outcome('partial',
                         f'{engine}: re-seeded on {revisited} after a redirect, '
                         f'still no usable output')
            return pairs
        if lines:
            # The engine SUCCEEDED and printed something we could not use.
            # Measured 2026-10-31: hakrawler exited 0 with no warning and
            # contributed zero endpoints on two scans; "returned nothing" and
            # "returned URLs we rejected" are different bugs and the scan must
            # say which.
            mark_outcome('partial',
                         f'{engine}: {len(lines)} line(s) returned, none usable '
                         f'(relative or out-of-scope) — first: {lines[0][:60]}')
        elif (result.stderr or '').strip():
            # Empty stdout WITH a message: the engine tried and failed quietly.
            mark_outcome('partial', f'{engine}: no output — '
                                    f'{(result.stderr or "").strip()[:150]}')
        else:
            # Exit 0, nothing on either stream. Either it never ran the crawl
            # or it considered there was nothing to report; both look identical
            # from here, and silence is not an answer.
            mark_outcome('partial', f'{engine}: exit 0 with empty stdout and '
                                    f'stderr — it produced nothing at all')
    elif revisited:
        from app.runtime import mark_outcome
        mark_outcome('note', f'{engine}: re-seeded on {revisited} after the host redirects')
    return pairs

def _fetch_text(url, auth=True, _hop: int = 0, _info: dict | None = None):
    """Fetch one page. ``auth=False`` NEVER attaches cookies, even when the
    run context names a session: the dual-mode rule needs an anonymous view of
    the same route as evidence, not a second authenticated one.

    ``_info`` is filled with the final status and URL after redirects.  It is
    deliberately an output parameter so the many existing callers keep the
    plain string return value they already expect.
    """
    if _info is not None:
        _info.setdefault('status', 0)
        _info.setdefault('final_url', url)
    headers = {'User-Agent': 'Udjat crawler'}
    ctx = runtime.current.get()
    session_name = ctx.get('session') if ctx and auth else None
    project = ctx.get('project') if ctx else None
    if session_name and project is not None:
        parts = urllib.parse.urlsplit(url)
        # Same host-binding / https_only rules as authcrawl: headers_for
        # returns {} for any host the session is not bound to, so a session
        # for A can never leak into a crawl of B. SessionError (deleted
        # session) is deliberately not swallowed — an anonymous downgrade
        # would be silent. Bearer sessions travel as Authorization here, not
        # only as Cookie.
        auth_headers = sessions.headers_for(project, session_name, parts.netloc,
                                           scheme=parts.scheme)
        if not auth_headers and parts.scheme == 'http':
            # https_only session + an http-recorded seed: the same host
            # serves the page on TLS. Without this the authenticated pass
            # was a second anonymous crawl (measured 2026-11-02: no bank
            # route discovered by any session-bound scan).
            try:
                https_url = urllib.parse.urlunsplit(
                    ('https', parts.netloc, parts.path, parts.query, ''))
                return _fetch_text(https_url, auth=auth, _hop=_hop,
                                   _info=_info)
            except (OSError, ValueError):
                pass
        if auth_headers:
            headers.update(auth_headers)
            if parts.scheme == 'http' and (session_name, parts.netloc.lower()) not in _cleartext_warned:
                _cleartext_warned.add((session_name, parts.netloc.lower()))
                log.warning(
                    'crawler[%s]: CLEARTEXT http request to %s carries the session '
                    'material — declare the session https_only to forbid this',
                    session_name, parts.netloc)
    req = urllib.request.Request(url, headers=headers)
    # Observe the first hop, then follow only a SAME-SCOPE Location. Following
    # blind meant an off-scope redirect target (PracticeC /redirect?to=...)
    # raised PermissionError, the crawl re-raised it, and every pair the
    # Python pass had collected for that host was lost — including the seed
    # that produced the redirect (measured 2026-11-03: 9 seeds, /redirect
    # missing, scan partial). The route's own 3xx is evidence, not a detour.
    # One page is worth at most PAGE_ACQUIRE_WAIT seconds of waiting for a host
    # permit; the transport default is 125 s per request.
    wait_token = budget_http.acquire_max_wait.set(PAGE_ACQUIRE_WAIT)
    try:
        with scope.urlopen(req, timeout=12, follow_redirects=False) as response:
            if _info is not None:
                _info['status'] = int(getattr(response, 'status', 200) or 200)
                _info['final_url'] = response.geturl() or url
            return response.read(500_000).decode('utf-8','replace')
    except urllib.error.HTTPError as exc:
        if not 300 <= exc.code < 400:
            raise
        if _info is not None:
            _info['status'] = int(exc.code or 0)
            _info['final_url'] = url
        location = ((exc.headers.get('Location') if exc.headers else '') or '').strip()
        try:
            exc.read(1024)
        finally:
            exc.close()
        target = urllib.parse.urljoin(url, location)
        if _hop < 2 and location and target != url:
            try:
                return _fetch_text(target, auth=auth, _hop=_hop + 1,
                                   _info=_info)
            except PermissionError:
                # The redirect leaves scope: the 3xx IS the answer. Do not
                # abort the crawl over a route whose whole point is its target.
                return ''
        return ''
    finally:
        budget_http.acquire_max_wait.reset(wait_token)

def _fetch_page(url, auth=True):
    """Return (body, page) where page carries status and the final URL.

    Kept separate from _fetch_text so callers and tests that patch the fetch
    primitive keep their string contract; the crawler opts into the metadata.
    """
    page: dict = {'status': 0, 'final_url': url}
    body = _fetch_text(url, auth=auth, _info=page)
    return body, page


def _python(host, project, auth=True, deadline=None):
    """Breadth-first crawl including sitemap locs; depth 2, pages 40, 5 req/s.

    ``auth=False`` is the anonymous half of the dual-mode rule. ``deadline`` is
    a ``time.monotonic()`` value: past it the pass stops and keeps everything
    it collected, instead of holding the scan open page by page.
    """
    from app.fuzzer.runner import RateLimiter
    limiter = RateLimiter(5)
    seeds = scope.seed_urls(host, project.project_dir)
    seed_set = set(seeds)
    page_budget = _page_budget(len(seeds))
    queue = [(url, 0) for url in seeds]
    seen, found = set(), set()
    page_edges: list[tuple[str, str]] = []
    max_page_edges = 2000
    budget_waits = 0
    for url, depth in queue:
        if deadline is not None and time.monotonic() >= deadline:
            log.warning('crawler: time budget reached for %s — remaining pages '
                        'skipped this run', host)
            break
        if len(seen) >= page_budget and url not in seed_set:
            continue
        if url in seen or _pair(url, project) is None:
            continue
        # Never end the operator's session mid-crawl: the authenticated pass
        # is worthless once /logout.php has been fetched (PracticeA regression).
        from app.crawl_modes import is_destructive
        if auth and is_destructive(url):
            continue
        seen.add(url)
        # An operator seed is a route the engagement explicitly names. Record
        # it once the fetch SUCCEEDS: a 3xx route (PracticeC /redirect?to=)
        # answers its own redirect and was never registered unless a link
        # happened to point at it, so the open-redirect surface stayed
        # invisible (measured 2026-11-03: 9 seeds, /redirect absent from the
        # inventory). Recording before the fetch was wrong in the other
        # direction: a dead host then produced six "discovered" roots and the
        # crawl looked healthy when every request had failed (measured
        # 2026-11-08: transport-failure test returned six seeds, not []).
        seed_pair = _pair(url, project)
        limiter.wait()
        try:
            body, page = _fetch_page(url, auth=auth)
        except SessionError:
            raise
        except PermissionError:
            # A scope/context refusal is NOT a dead link. It subclasses OSError,
            # so the catch-all below used to swallow it: the crawl then returned
            # zero endpoints and the scan looked like a healthy host with no
            # links instead of a broken run (measured 2026-10-28 while the
            # request-budget store was corrupt and every fetch died at the
            # permit). Refusals must surface; only transport failures are
            # per-URL.
            raise
        except TimeoutError:
            # The host is cooling down: a WAF signal opened its budget circuit,
            # or its permit queue never drained. Two attempts prove it; waiting
            # per page is what turned one hot host into a ten-minute stall.
            budget_waits += 1
            if budget_waits >= HOST_BUDGET_TIMEOUTS:
                log.warning('crawler: %s is cooling down (request budget) — '
                            'remaining pages skipped this run', host)
                break
            continue
        except (OSError, ValueError):
            if url.startswith('https://'):
                queue.append(('http://' + url[8:], depth))
            continue
        status = int(page.get('status') or 0)
        if status in (404, 410):
            # A seed that answers 404 is not an endpoint.  It used to be
            # recorded because _fetch_text returned '' for every HTTPError;
            # /robots.txt then existed in the inventory and the playbook
            # matcher suggested a robots disclosure for a page that was never
            # served (measured on PracticeD 2026-11-14).
            if seed_pair is not None:
                found.discard(seed_pair)
            continue
        if seed_pair is not None:
            found.add(seed_pair)
        # Resolve links against the URL that finally answered, not the seed.
        # A context path commonly redirects `/app` to `/app/`; resolving
        # `next` against the former produces `/next` and leaves the app.
        base_for_links = page.get('final_url') or url
        final_pair = _pair(base_for_links, project)
        if final_pair is not None:
            found.add(final_pair)
        # An href is HTML-escaped: `?id=0&amp;NewsAd=x`. Without one decode the
        # query parser sees a parameter named `amp;NewsAd` next to the real
        # `NewsAd`, and the bridge queues a second, duplicate suggestion for it
        # (measured on testaspnet.vulnweb.com 2026-10-30, G-14).
        links = [html.unescape(m.group(1)) for m in HREF_RE.finditer(body)]
        links += [html.unescape(m.group(1)) for m in JS_ROUTE_RE.finditer(body)]
        if url.endswith('robots.txt'):
            links += [line.split(':',1)[1].strip() for line in body.splitlines() if line.lower().startswith(('allow:', 'disallow:', 'sitemap:'))]
        if '<loc' in body or ':loc' in body:
            try:
                links += [e.text.strip() for e in ET.fromstring(body).iter() if e.tag.split('}')[-1] == 'loc' and e.text]
            except ET.ParseError:
                pass
        for link in links:
            absolute = urllib.parse.urljoin(base_for_links, link)
            pair = _pair(absolute, project)
            if pair is None:
                continue
            if len(page_edges) < max_page_edges:
                clean_target = urllib.parse.urldefrag(absolute)[0]
                if clean_target != base_for_links:
                    page_edges.append((base_for_links, clean_target))
            found.add(pair)
            if depth < 2 and len(queue) < page_budget * 4:
                queue.append((urllib.parse.urldefrag(absolute)[0], depth + 1))
    # Page-level edges are derived from pages already fetched.  A link whose
    # target has not been registered yet gets a NULL target id; the Target
    # Snapshot resolves it by URL later.  Failure here never loses discovery.
    if page_edges:
        try:
            scan_id = db.current_scan_id(project.db_path)
            for source_url, target_url in page_edges:
                db.add_endpoint_edge(
                    project.db_path, source_url=source_url,
                    target_url=target_url, relation_kind="links_to",
                    source_mode="auth" if auth else "anon", scan_id=scan_id)
        except (OSError, ValueError, sqlite3.Error) as exc:
            log.debug("page edge store failed: %s", exc)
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
    # Discovery filter, not authorization: a target that names a port has a
    # scope rule like `http://host:8080`, which a bare host never matches; the
    # old check then emptied the host list and the scan reported zero endpoints
    # as if the site were empty (measured 2026-10-29). Every fetch is still
    # authorized against its concrete URL by scope.urlopen.
    all_hosts = [h for h in (db.list_hostnames(project.db_path) or [project.root_target])
                 if scope.host_is_candidate(h, lines)]
    # Hosts the previous run could not reach (time budget or an engine timeout)
    # go first so the next run resumes with exactly those.
    pending = [h for h in _load_pending(project) if h in all_hosts]
    hosts = (pending + [h for h in all_hosts if h not in pending])[:MAX_HOSTS]
    if session:
        log.info("crawler: session %r bound — authenticated Python pass merges "
                 "with the anonymous external engines", session)
    results = []
    gateway = None
    proxy = None
    # The gateway IS the admission proof for a crawler, so it must exist before
    # the tool is judged, not after. The old condition asked for
    # adapters.live_verified('katana') here, which could only be earned by a run
    # whose traffic had already gone through this very gateway — a closed circle
    # that blocked both crawlers on every scan (measured 2026-10-31). What the
    # shell gate actually verifies is that the command is forced through a
    # loopback metering proxy, so starting it whenever a crawler is installed is
    # the honest order.
    if ctx is not None and (_shell.which('katana') or _shell.which('hakrawler')):
        try:
            from app.collectors import gateway as gateway_module
            gateway = gateway_module.start(project.project_dir, workdir,
                                           context={'project': project.name,
                                                    'scan_id': (ctx or {}).get('scan_id')})
            proxy = gateway.proxy_url
            # Declare it to the shell gate so it compares against THIS gateway
            # rather than accepting any loopback listener. The gate now REQUIRES
            # this declaration for a crawler, so the two must stay together:
            # a gateway that is started but not declared admits nothing.
            ctx['gateway_proxy'] = proxy
            log.info('crawler: metered gateway on %s — crawler traffic is '
                     'scope-checked and budget-claimed per exchange', proxy)
        except OSError as exc:
            log.warning('crawler: metered gateway unavailable (%s); external '
                        'engines stay blocked and the Python fallback runs', exc)
    deadline = time.monotonic() + CRAWL_TOTAL_SECONDS
    skipped_hosts: list[str] = []
    attempted_hosts: set[str] = set()
    try:
        for index, host in enumerate(hosts):
            if time.monotonic() >= deadline:
                skipped_hosts = list(hosts[index:])
                log.warning('crawler: total time budget (%ss) reached — %d host(s) '
                            'skipped this run: %s', int(CRAWL_TOTAL_SECONDS),
                            len(skipped_hosts), ', '.join(skipped_hosts)[:200])
                break
            if not scope.seed_urls(host, project.project_dir):
                # No concrete allowed URL for this host: skip it rather than
                # authorize a bare host and let the fetch guess a port.
                continue
            attempted_hosts.add(host)
            # Two engines overlap. Merge only after both finish, so UI sees unique rows.
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                per_host = max(15.0, min(PER_HOST_SECONDS,
                                         deadline - time.monotonic()))
                jobs = {pool.submit(copy_context().run, _external, engine, host,
                                    project, workdir, proxy, per_host): engine
                        for engine in ('hakrawler', 'katana')}
                for future in concurrent.futures.as_completed(jobs):
                    engine = jobs[future]
                    pairs = future.result()
                    if on_item is not None:
                        # Per-engine outcome on the live stream. The outcome
                        # channel (mark_outcome) is the normal path, but a
                        # crawler that returns nothing has to be visible on the
                        # scan itself: measured 2026-10-31, hakrawler reported
                        # zero endpoints in three scans and the operator had no
                        # way to tell "did not run" from "found nothing".
                        on_item({'type': 'engine', 'engine': engine,
                                 'endpoints': len(pairs) if pairs else 0,
                                 'outcome': ('skipped' if pairs is None else
                                             'empty' if not pairs else 'ok')})
                    if pairs is not None:
                        results.append((engine, pairs))
                # Dual-mode rule: both views are always attempted, and the two
                # anonymous views COMPLEMENT each other. Measured 2026-10-30 on
                # PracticeC.shop: katana alone returned 89 endpoints while the
                # bounded Python crawl returned 159, and on the 195-route matrix
                # katana alone missed six non-HTML assets. Replacing one view
                # with the other is therefore a coverage regression, not an
                # upgrade; the engines are merged instead of ranked.
                results.append(('python-crawler',
                                _python(host, project, auth=False, deadline=deadline)))
                if session:
                    results.append(('python-crawler-auth',
                                    _python(host, project, auth=True, deadline=deadline)))
    finally:
        if gateway is not None:
            stats = gateway.stats()
            gateway.close()
            log.info('crawler: gateway stats %s', stats)
    retry_entries = _retry_entries(workdir)
    engine_hosts = [str(entry['host']) for entry in retry_entries]
    next_hosts = sorted(set([h for h in pending if h not in attempted_hosts]
                            + skipped_hosts + engine_hosts))
    _save_pending(project, next_hosts)
    try:
        (workdir / 'crawler-retry.json').write_text(
            json.dumps({'skipped_hosts': skipped_hosts,
                        'engine_retries': retry_entries,
                        'next_run_hosts': next_hosts}, indent=2, sort_keys=True),
            encoding='utf-8')
    except OSError as exc:
        log.debug('crawler retry artifact failed: %s', exc)
    if retry_entries or skipped_hosts:
        log.info('crawler: %d host(s) queued for the next run (crawler-retry.json)',
                 len(next_hosts))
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
