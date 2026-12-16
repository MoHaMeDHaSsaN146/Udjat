"""Authenticated crawling and role-diff (decision 17.8).

Capped breadth-first crawl using an operator session: defaults 100 pages per
role and depth 3. Every link, redirect and subresource passes scope and budget
because every request goes through the single ``scope.urlopen`` opener (scope
check before the first request and each redirect, budget token bucket inside).
Cookies are only ever attached for the session's bound host — links to other
in-scope hosts are crawled anonymously, never with a forwarded jar.

Session expiry aborts with an explicit error; Udjat never guesses logins,
replays credentials or refreshes sessions on its own — that is operator work.
"""

from __future__ import annotations

import logging
import urllib.parse
import urllib.request

from app import db, runtime, scope, sessions
from app.collectors import crawler as _crawler

log = logging.getLogger(__name__)

MAX_AUTH_PAGES = 100
MAX_AUTH_DEPTH = 3
MAX_BODY = 500_000
MAX_CONSECUTIVE_401 = 5
USER_AGENT = "Udjat authcrawl"


class SessionExpired(RuntimeError):
    """The session no longer authenticates; operator refresh is required."""


class TargetAuthError(ValueError):
    """The session's host has no usable in-scope crawl start."""


def _login_like(url: str) -> bool:
    path = urllib.parse.urlsplit(url).path.lower()
    return any(token in path for token in ("/login", "/signin", "/sign-in", "/auth/login"))


def crawl(project, session_name: str, *, max_pages: int = MAX_AUTH_PAGES,
          max_depth: int = MAX_AUTH_DEPTH, on_item=None) -> dict:
    """Crawl one host while authenticated as ``session_name``.

    Returns ``{session, role, host, pages, blocked, failed, truncated}`` where
    ``pages`` rows are ``{host, path, method, status, url}`` for role-diff.
    Requires an active runtime context (same as any target HTTP).
    """
    from app.fuzzer.runner import RateLimiter
    if max_pages < 1 or max_depth < 0:
        raise ValueError("crawl caps must be max_pages>=1 and max_depth>=0")
    if runtime.current.get() is None:
        raise RuntimeError("authenticated crawl requires an explicit run context")
    session = sessions.get_session(project, session_name)
    host = session["host"]
    seeds = scope.seed_urls(host, project.project_dir)
    if not seeds:
        raise TargetAuthError(
            f"session host {host!r} has no in-scope crawl start (check scope and host binding)")
    limiter = RateLimiter(5)
    queue = [(url, 0) for url in seeds]
    seen: set[str] = set()
    pages: list[dict] = []
    blocked = failed = 0
    consecutive_401 = 0
    truncated = False
    cleartext_warned: set[str] = set()
    while queue:
        url, depth = queue.pop(0)
        if len(seen) >= max_pages:
            truncated = True
            break
        if url in seen:
            continue
        seen.add(url)
        parts = urllib.parse.urlsplit(url)
        limit_host = parts.netloc.lower()
        auth_headers = sessions.headers_for(project, session_name, limit_host,
                                           scheme=parts.scheme)
        if parts.scheme == "http" and limit_host not in cleartext_warned:
            cleartext_warned.add(limit_host)
            if auth_headers:
                log.warning(
                    "authcrawl[%s]: CLEARTEXT http request to %s will carry the "
                    "session material — declare the session https_only to forbid this",
                    session_name, limit_host)
            else:
                log.warning(
                    "authcrawl[%s]: cleartext http request to %s — no session "
                    "material sent", session_name, limit_host)
        headers = {"User-Agent": USER_AGENT}
        headers.update(auth_headers)
        limiter.wait()
        try:
            request = urllib.request.Request(url, headers=headers)
            with scope.urlopen(request, timeout=12) as response:
                status = getattr(response, "status", 200)
                final = response.geturl()
                body = response.read(MAX_BODY).decode("utf-8", "replace")
        except PermissionError:
            blocked += 1
            continue
        except (OSError, ValueError, TimeoutError):
            # No silent https->http requeue: a failed TLS fetch must never be
            # retried in cleartext (that would leak the session cookie).
            failed += 1
            continue
        if not pages and (status in (401, 403) or _login_like(final)):
            raise SessionExpired(
                f"session {session_name!r} appears expired or unauthenticated "
                f"(status {status} at {url}); refresh it explicitly — "
                "no login was attempted")
        consecutive_401 = consecutive_401 + 1 if status == 401 else 0
        if consecutive_401 >= MAX_CONSECUTIVE_401:
            raise SessionExpired(
                f"session {session_name!r} stopped authenticating during the crawl "
                f"({MAX_CONSECUTIVE_401} consecutive 401s after {len(pages)} pages); "
                "refresh it explicitly")
        parts = urllib.parse.urlsplit(url)
        pages.append({
            "host": sessions.canonical_host(parts.netloc),
            "path": _crawler.endpoint_path(url),
            "method": "GET", "status": status, "url": url,
        })
        if on_item:
            on_item({"type": "auth-page", "session": session_name,
                     "role": session["role"], "url": url, "status": status})
        if depth >= max_depth:
            continue
        links = [m.group(1) for m in _crawler.HREF_RE.finditer(body)]
        if url.endswith("robots.txt"):
            links += [line.split(":", 1)[1].strip() for line in body.splitlines()
                      if line.lower().startswith(("allow:", "disallow:", "sitemap:"))]
        for link in links:
            absolute = urllib.parse.urldefrag(urllib.parse.urljoin(url, link))[0]
            pair = _crawler._pair(absolute, project)
            if pair is None:
                continue
            if absolute not in seen and len(queue) < max_pages * 4:
                queue.append((absolute, depth + 1))
    log.info("authcrawl[%s]: %d pages, %d blocked, %d failed", session_name,
             len(pages), blocked, failed)
    return {
        "session": session_name, "role": session["role"], "host": host,
        "pages": pages, "blocked": blocked, "failed": failed, "truncated": truncated,
    }


def run_pair(project, name_a: str, name_b: str, *, max_pages: int = MAX_AUTH_PAGES,
             max_depth: int = MAX_AUTH_DEPTH, on_item=None) -> dict:
    """Crawl the same host as two sessions; the diff becomes matrix candidates."""
    from app import role_diff
    session_a = sessions.get_session(project, name_a)
    session_b = sessions.get_session(project, name_b)
    # A-34: compare canonical forms — the whole rest of the stack (jar_for,
    # role_diff keys, seeding) canonicalizes, so "app.test" vs "app.test:443"
    # is one host here too, not a spurious mismatch.
    if sessions.canonical_host(session_a["host"]) != sessions.canonical_host(
            session_b["host"]):
        raise ValueError(
            "role-diff requires both sessions bound to the same host "
            f"({session_a['host']} != {session_b['host']})")
    if name_a == name_b:
        raise ValueError("role-diff requires two different sessions")
    crawl_a = crawl(project, name_a, max_pages=max_pages, max_depth=max_depth,
                    on_item=on_item)
    crawl_b = crawl(project, name_b, max_pages=max_pages, max_depth=max_depth,
                    on_item=on_item)
    result = role_diff.diff(crawl_a["pages"], crawl_b["pages"])
    return {"a": crawl_a, "b": crawl_b, "diff": result,
            "label_a": name_a, "label_b": name_b}


def record_run(project, run: dict, scan_id: int | None = None,
               finish: bool = True) -> dict:
    """Persist crawled endpoints and diff candidates under one scan row."""
    from app import role_diff, services
    from app.normalize import endpoint_path
    scan_id = scan_id if scan_id is not None else db.create_scan(project.db_path)
    for side in ("a", "b"):
        crawl_result = run.get(side)
        if not crawl_result:
            continue
        label = f"auth-crawl:{crawl_result['session']}"
        for page in crawl_result["pages"]:
            host = page["host"] or project.root_target
            host_id = db.upsert_host(project.db_path, host, host, scan_id)
            path = page["path"] or endpoint_path(page["url"]) or "/"
            endpoint_id = services.add_endpoint(
                project.db_path, host_id, path, scan_id, source=label,
                method=page["method"], url=page["url"])
            db.add_finding(
                project.db_path, scan_id, host_id, endpoint_id,
                "INFO", "endpoint", f"{host}{path}",
                '{"sources": ["auth-crawl"], "session_label": "%s", "role": "%s"}'
                % (crawl_result["session"], crawl_result["role"]))
    recorded = {"recorded": 0}
    if run.get("diff") is not None:
        recorded = role_diff.record(project, scan_id, run["diff"],
                                    run["label_a"], run["label_b"])
    if finish:
        db.finish_scan(project.db_path, scan_id, "done")
    return {
        "scan_id": scan_id,
        "a_pages": len((run.get("a") or {}).get("pages", [])),
        "b_pages": len((run.get("b") or {}).get("pages", [])),
        "candidates": recorded["recorded"],
        "only_in_a": len((run.get("diff") or {}).get("only_in_a", [])),
        "only_in_b": len((run.get("diff") or {}).get("only_in_b", [])),
        "status_diff": len((run.get("diff") or {}).get("status_diff", [])),
        "blocked": ((run.get("a") or {}).get("blocked", 0)
                    + (run.get("b") or {}).get("blocked", 0)),
    }
