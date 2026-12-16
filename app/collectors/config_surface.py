"""config_surface: per-route configuration evidence (the A5/A9 surface).

A route that "exists" was never checked for what a security misconfiguration
actually looks like: which methods it answers, whether TRACE is one of them,
whether WebDAV is mounted on it, and whether the page can be framed. On PracticeB
the whole A5 block (17 entries) produced no suggestion at all, because nothing
in the scan ever sent an OPTIONS request or read a single response header for
those routes — the collector surface stopped at "the path answered".

Everything here is a plain OPTIONS/GET: no payload, no mutation, no state.
Bounds: MAX_ROUTES routes, MAX_PROBES_PER_HOST requests per host, SLEEP between
routes, RUN_DEADLINE for the whole collector, and every request goes through
app.scope.urlopen (scope + shared budget).
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from app import db, scope, sessions
from app.models import Finding, Project
from app.scope import urlopen as target_urlopen

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat config-surface)"
TIMEOUT = 10
SLEEP = 0.15
RUN_DEADLINE = 480.0
MAX_ROUTES = 100
MAX_PROBES_PER_HOST = 400
#: Host-level policy files worth one GET each (A5 "Robots File" /
#: "Cross-Domain Policy File" / Silverlight equivalent).
POLICY_PATHS = ("/robots.txt", "/crossdomain.xml", "/ClientAccessPolicy.xml")
_STATIC_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|otf|map|pdf|zip|gz)(?:$|\?)",
    re.I)
_WILDCARD_RE = re.compile(r"allow-access-from\s+domain\s*=\s*[\"']\*[\"']", re.I)


def _headers_for(project: Project, host: str, scheme: str) -> dict[str, str]:
    """The first stored session usable for this exact host (never cross-host)."""
    try:
        for meta in sessions.list_sessions(project):
            headers = sessions.headers_for(project, meta["name"], host, scheme)
            if headers:
                return headers
    except Exception:  # a broken session must not stop the collector
        return {}
    return {}


def _base_for(project: Project, host: str) -> str:
    """The project's own origin when it matches this host, else http://host."""
    try:
        from app.scan import project_base_url
        base = str(project_base_url(project) or "").rstrip("/")
    except (ImportError, ValueError, TypeError):
        base = ""
    if base:
        base_host = urllib.parse.urlsplit(base).netloc.lower()
        if base_host == host.lower():
            return base
    return f"http://{host}"


def _request(url: str, headers: dict[str, str], method: str = "GET"):
    """(status, lower-case headers, body, failure). failure is '' on a reply."""
    request = urllib.request.Request(
        url, headers=dict(headers, **{"User-Agent": UA}), method=method)
    try:
        with target_urlopen(request, timeout=TIMEOUT) as response:
            body = ""
            if method == "GET":
                body = response.read(60_000).decode("utf-8", "replace")
            return (response.status,
                    {str(k).lower(): str(v) for k, v in response.headers.items()},
                    body, "")
    except urllib.error.HTTPError as exc:
        return (exc.code,
                {str(k).lower(): str(v) for k, v in (exc.headers or {}).items()},
                "", "")
    except PermissionError as exc:
        return -1, {}, "", f"refused: {exc}"
    except (OSError, ValueError, TimeoutError) as exc:
        return -1, {}, "", f"{type(exc).__name__}: {exc}"


def _finding(host: str, path: str, kind: str, value: str, extra: dict) -> Finding:
    return Finding(hostname=host, category="CONFIG", kind=kind, value=value,
                   endpoint_path=path,
                   raw_json=json.dumps({"host": host, "path": path, **extra}))


def _methods(header_value: str) -> list[str]:
    return [item.strip().upper() for item in (header_value or "").split(",")
            if item.strip()]


def run(project: Project, workdir: Path) -> list[Finding]:
    """Per-route method/framing evidence plus host policy files. Never raises."""
    findings: list[Finding] = []
    try:
        endpoints = db.list_endpoints(project.db_path, limit=MAX_ROUTES * 4)
    except (OSError, ValueError):
        return findings
    from app.runtime import current as _current
    context = _current.get()
    lines = (context["scope"] if context
             else scope.load_scope_lines(project.project_dir))
    started = time.monotonic()
    spent: dict[str, int] = {}
    hosts_done: set[str] = set()
    routed = 0

    for row in endpoints:
        host = str(row.get("hostname") or "")
        path = str(row.get("path") or "")
        if not host or not path:
            continue
        # list_endpoints() already drops legacy-split/legacy-merged rows; a
        # 'legacy-unresolved' path is still a route worth one OPTIONS.
        if str(row.get("resolution") or "") in ("legacy-split", "legacy-merged"):
            continue
        if _STATIC_RE.search(path):
            continue
        if not scope.host_is_candidate(host, lines):
            continue
        if spent.get(host, 0) >= MAX_PROBES_PER_HOST:
            continue
        if routed >= MAX_ROUTES:
            break
        routed += 1
        if time.monotonic() - started > RUN_DEADLINE:
            log.info("config_surface: deadline hit after %d finding(s)", len(findings))
            break

        base = _base_for(project, host)
        url = base + path
        headers = _headers_for(project, host, urllib.parse.urlsplit(base).scheme)

        if host not in hosts_done:
            hosts_done.add(host)
            findings.extend(_policy_files(project, host, base, headers, started))

        status, response_headers, _body, failure = _request(url, headers, "OPTIONS")
        if failure:
            continue
        spent[host] = spent.get(host, 0) + 1
        methods = _methods(response_headers.get("allow", ""))
        if methods:
            findings.append(_finding(
                host, path, "http_allow_methods",
                f"{path} allows {', '.join(methods)}",
                {"status": status, "headers": response_headers, "methods": methods}))
        if "TRACE" in methods:
            findings.append(_finding(
                host, path, "trace_enabled", f"TRACE answered on {path}",
                {"status": status, "headers": response_headers, "methods": methods}))
        if "PROPFIND" in methods or "dav" in response_headers:
            findings.append(_finding(
                host, path, "webdav_enabled",
                f"WebDAV surface on {path} (allow={response_headers.get('allow', 'n/a')})",
                {"status": status, "headers": response_headers, "methods": methods}))

        status, response_headers, _body, failure = _request(url, headers, "GET")
        spent[host] = spent.get(host, 0) + 1
        if failure:
            continue
        csp = str(response_headers.get("content-security-policy", "")).lower()
        if "x-frame-options" not in response_headers and "frame-ancestors" not in csp:
            findings.append(_finding(
                host, path, "frame_protection_missing",
                f"no X-Frame-Options/CSP frame-ancestors on {path}",
                {"status": status, "headers": response_headers}))
        time.sleep(SLEEP)

    log.info("config_surface: %d finding(s) over %d host(s), %.0fs",
             len(findings), len(hosts_done), time.monotonic() - started)
    return findings


def _policy_files(project: Project, host: str, base: str,
                  headers: dict[str, str], started: float) -> list[Finding]:
    """Robots and cross-domain policy disclosure, one GET per file."""
    out: list[Finding] = []
    for path in POLICY_PATHS:
        if time.monotonic() - started > RUN_DEADLINE:
            break
        status, response_headers, body, failure = _request(base + path, headers, "GET")
        if failure or status != 200 or not body.strip():
            continue
        low = body.lower()
        if path == "/robots.txt":
            out.append(_finding(
                host, path, "robots_disclosure",
                f"robots.txt served ({len(body)} bytes, {low.count('disallow')} disallow rule(s))",
                {"status": status, "headers": response_headers,
                 "body_excerpt": body[:400]}))
        elif _WILDCARD_RE.search(body):
            out.append(_finding(
                host, path, "crossdomain_wildcard",
                f"{path} grants allow-access-from domain=* ",
                {"status": status, "headers": response_headers,
                 "body_excerpt": body[:400]}))
    return out
