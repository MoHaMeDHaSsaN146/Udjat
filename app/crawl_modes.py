"""Dual-mode observation: every discovered route is seen TWICE.

Operator rule (2026-10-24): a crawler that only ever sees the anonymous view
misses the pages that matter most on an authenticated target — the dashboard,
``/api/me``, the admin console behind a login wall. A route reachable only
after sign-in is invisible to an anonymous crawl, and a route the session can
see is exactly where "this page is mine" findings live. So any discovery stage
(crawler, content discovery / dirsearch-style probing, wayback, JS analysis)
must observe each route in BOTH modes:

    anonymous  — no cookies at all;
    authenticated — the operator's saved session for that host.

Rules this module enforces:

- Authenticated mode needs a bound operator session. It is never invented,
  guessed or replayed; without one, the route is recorded as *uncompared* and
  the missing mode is reported as a coverage limitation — never as "no
  difference".
- Cookies are attached only through ``sessions.jar_for`` (host-bound,
  ``https_only``-aware). A session for host A never travels to host B, and
  never over cleartext when the session forbids it.
- Redirects are NOT followed: the first-hop status and ``Location`` are the
  evidence (a 302 to ``/login`` is a login gate, not a detour).
- Response headers are stored with sensitive values redacted (cookies,
  authorization, API keys, CSRF tokens). The comparison is data the operator
  reads, so it must be safe to read.

Classification is deterministic and deliberately conservative:

    same          both modes returned the same final path and title
    auth-gated    anonymous was denied (401/403) or bounced to a login page,
                  authenticated returned a page — a login wall
    auth-diff     both returned a page but the final path or title differs —
                  candidate per-user content, needs review
    auth-blocked  anonymous sees the page, the session does not (expired or
                  role-limited session — never silently "fixed")
    anon-only     anonymous sees the page and authenticated also gets it but
                  with a non-2xx status, or anonymous got a non-login 3xx
    uncompared    no session bound: only the anonymous mode was observed
    unreachable   the anonymous observation failed at transport level

Everything here is evidence, never a verdict: a login wall is a *fact about
reachability*, not proof of an authorization flaw.
"""

from __future__ import annotations

import html
import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from app import db, scope, sessions

log = logging.getLogger(__name__)

MAX_PATHS_PER_HOST = 40
MAX_BODY = 200_000
TIMEOUT = 10
USER_AGENT = "Udjat crawl-modes"
LOGIN_HINT = re.compile(
    r"/(?:login|signin|sign-in|sign_in|auth|authenticate|session/new|sso)(?:[/?#]|$)",
    re.I)
SENSITIVE_HEADER = re.compile(
    r"cookie|authorization|token|api[-_]?key|secret|csrf|session|set-cookie", re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
SAFE_HEADERS = re.compile(
    r"^(?:server|content-type|content-length|location|allow|x-[a-z0-9-]+|"
    r"www-authenticate|docker-distribution-api-version|cache-control|"
    r"strict-transport-security|access-control-allow-(?:origin|credentials|methods)|"
    r"permissions-policy|referrer-policy|x-frame-options|content-security-policy)$",
    re.I)


def _targets(url: str) -> tuple[str, str]:
    """(host, path) for one absolute URL, never including the query string."""
    parts = urllib.parse.urlsplit(url)
    host = parts.netloc.lower()
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, path


def _login_like(url: str) -> bool:
    return bool(url and LOGIN_HINT.search(urllib.parse.urlsplit(url).path or "/"))


def _title(body: bytes) -> str:
    match = TITLE_RE.search(body.decode("utf-8", "replace"))
    if not match:
        return ""
    text = re.sub(r"\s+", " ", html.unescape(match.group(1))).strip()
    return text[:200]


def capture(url: str, *, auth: bool, project, session: dict | None = None) -> dict:
    """One bounded first-hop GET; returns the observed evidence, never raises
    for ordinary transport/HTTP failures (those become ``error``)."""
    headers = {"User-Agent": USER_AGENT}
    parts = urllib.parse.urlsplit(url)
    if auth:
        cookie = sessions.jar_for(project, session["name"], parts.netloc,
                                  scheme=parts.scheme)
        if not cookie:
            return {"error": "session-not-bound-to-host", "final_url": url}
        headers["Cookie"] = cookie
    request = urllib.request.Request(url, headers=headers)
    status = None
    response_headers = {}
    body = b""
    try:
        with scope.urlopen(request, timeout=TIMEOUT,
                           follow_redirects=False) as response:
            status = getattr(response, "status", None)
            response_headers = dict(response.headers.items())
            body = response.read(MAX_BODY)
            final_url = response.geturl()
    except urllib.error.HTTPError as exc:
        status = exc.code
        response_headers = dict(exc.headers.items()) if exc.headers else {}
        try:
            body = exc.read(MAX_BODY)
        except (OSError, ValueError):
            body = b""
        final_url = exc.geturl() if hasattr(exc, "geturl") else url
        exc.close()
    except (OSError, ValueError, TimeoutError) as exc:
        return {"error": type(exc).__name__, "final_url": url}
    kept = {}
    for name, value in response_headers.items():
        if not SAFE_HEADERS.match(name):
            continue
        kept[name.lower()] = ("[redacted]" if SENSITIVE_HEADER.search(name)
                              else str(value)[:300])
    location = str(response_headers.get("Location")
                   or response_headers.get("location") or "")[:500]
    from app.playbook_engine import detect_body_formats
    content_type = str(response_headers.get("Content-Type")
                       or response_headers.get("content-type") or "")[:120]
    return {
        "status": status,
        "final_url": final_url,
        "location": location,
        "title": _title(body),
        # Format ids only — never the body itself. The matcher's
        # `body:<id>` tokens come from here.
        "formats": detect_body_formats(body),
        # Field NAMES of a JSON response (no values): a documented field like
        # `chosen_discount` is structural evidence, while the ticket text next
        # to it stays out of the record.
        "json_keys": _json_keys(body, content_type),
        "content_type": content_type,
        "length": len(body),
        "headers": kept,
    }


def _json_keys(body: bytes, content_type: str, limit: int = 20) -> list[str]:
    """Top-level field names of a small JSON response; values are never read.

    Only identifier-shaped names (letters, digits, `_`, `-`, `.`) and only the
    first object's keys are kept, so the list cannot become a data dump.
    """
    if not body or "json" not in (content_type or "").lower():
        return []
    try:
        data = json.loads(body[:65_536].decode("utf-8", "replace"))
    except (TypeError, ValueError):
        return []
    if isinstance(data, list):
        data = next((item for item in data if isinstance(item, dict)), {})
    if not isinstance(data, dict):
        return []
    keep = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,40}")
    return [str(key) for key in list(data)[:limit]
            if keep.fullmatch(str(key))]


def classify(anon: dict | None, auth: dict | None) -> str:
    """Deterministic label for one route's two observations.

    Documented precedence: transport failure first, then the login-wall test,
    then content differences, then the order-dependent leftovers. The label
    names what was OBSERVED; none of them is an authorization verdict.
    """
    if anon is None:
        return "uncompared"
    if anon.get("error"):
        return "unreachable"
    anon_status = anon.get("status")
    if auth is None:
        return "uncompared"
    if auth.get("error"):
        return "auth-blocked"
    auth_status = auth.get("status")
    denied = anon_status in (401, 403)
    bounced = (isinstance(anon_status, int) and 300 <= anon_status < 400
               and _login_like(anon.get("location") or ""))
    if (denied or bounced) and isinstance(auth_status, int) and auth_status < 400:
        return "auth-gated"
    if (isinstance(anon_status, int) and anon_status < 400
            and isinstance(auth_status, int) and auth_status >= 400):
        return "auth-blocked"
    if (isinstance(anon_status, int) and anon_status < 400
            and isinstance(auth_status, int) and auth_status < 400):
        if (anon.get("final_url") != auth.get("final_url")
                or (anon.get("title") or "") != (auth.get("title") or "")):
            return "auth-diff"
        return "same"
    if denied or bounced or (isinstance(anon_status, int) and anon_status >= 400):
        return "auth-gated" if bounced else "anon-only"
    return "anon-only"


def compare_urls(project, urls: list[str], *, session: dict | None = None,
                 cap: int = MAX_PATHS_PER_HOST) -> list[dict]:
    """Observe each URL anonymously and (when a session is bound) authenticated.

    Pure ordering, no persistence: the caller decides where the rows go.
    """
    from app.fuzzer.runner import RateLimiter
    limiter = RateLimiter(5)
    rows: list[dict] = []
    for url in urls[:cap]:
        host, path = _targets(url)
        limiter.wait()
        anon = capture(url, auth=False, project=project)
        auth = None
        if session is not None:
            limiter.wait()
            auth = capture(url, auth=True, project=project, session=session)
        rows.append({
            "host": host,
            "path": path,
            "url": url,
            "anon": anon,
            "auth": auth,
            "classification": classify(anon, auth),
            "session_name": session["name"] if session else None,
            "role": session.get("role") if session else None,
        })
    return rows


def summary(rows: list[dict]) -> dict:
    """Counts by classification — the numbers the operator reads first."""
    counts: dict[str, int] = {}
    for row in rows:
        label = row.get("classification", "uncompared")
        counts[label] = counts.get(label, 0) + 1
    return {"observed": len(rows), "auth_available": any(
        row.get("auth") is not None for row in rows), "by_class": counts}


def record(project, scan_id: int | None, rows: list[dict],
           workdir: Path | None = None) -> dict:
    """Persist the comparison rows, and mirror them into the run directory.

    Persistence is what the dashboard reads; the JSON file is what the
    operator can diff or hand to another tool. Both always carry the same
    rows, so a page and a file can never disagree.
    """
    hosts = sorted({row["host"] for row in rows})
    for host in hosts:
        db.replace_crawl_modes(project.db_path, scan_id or 0, host,
                               [row for row in rows if row["host"] == host])
    result = summary(rows)
    result["hosts"] = hosts
    result["rows"] = rows
    if workdir is not None:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scan_id": scan_id,
            "auth_available": result["auth_available"],
            "summary": result["by_class"],
            "rows": rows,
        }
        (workdir / "crawl-modes.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    log.info("crawl-modes: %d routes observed, auth=%s, %s",
             len(rows), result["auth_available"], result["by_class"])
    return result


def endpoint_evidence(row: dict) -> dict:
    """The block attached to an endpoint finding's raw_json.

    Kept small and explicit so the matcher (``_response_tokens``) can promote
    header/status facts to first-hand evidence without guessing at JSON shape.
    """
    def side(entry):
        if entry is None:
            return None
        return {key: entry.get(key) for key in
                ("status", "final_url", "location", "title", "content_type",
                 "length", "headers", "formats", "json_keys", "error")}

    return {"modes": "anon+auth" if row.get("auth") is not None else "anon",
            "classification": row.get("classification"),
            "anon": side(row.get("anon")),
            "auth": side(row.get("auth"))}


def _attach(project, scan_id: int, rows: list[dict]) -> int:
    """Merge the observation into each route's endpoint finding.

    The response block is what the matcher reads (``_response_tokens``), so it
    must live on the finding the suggestion points at — never in a side table
    the scorer would have to trust separately.
    """
    if not rows or not scan_id:
        return 0

    def bare(host: str) -> str:
        # Comparison rows keep host:port (two services can share a path block);
        # findings and the hosts table use the bare hostname.
        return (urllib.parse.urlsplit("//" + str(host)).hostname
                or str(host)).lower()

    by_key: dict[tuple[str, str], dict] = {}
    for row in rows:
        by_key[(bare(row["host"]), row["path"])] = row
        by_key.setdefault((bare(row["host"]), row["path"].split("?")[0]), row)
    attached = 0
    for finding in db.endpoint_findings(project.db_path, scan_id):
        host = str(finding.get("hostname") or "").lower()
        path = str(finding.get("path") or "/")
        row = by_key.get((host, path)) or by_key.get((host, path.split("?")[0]))
        if row is None:
            continue
        try:
            raw = json.loads(finding.get("raw_json") or "{}")
        except (TypeError, ValueError):
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        raw["response"] = endpoint_evidence(row)
        db.set_finding_raw(project.db_path, finding["id"],
                           json.dumps(raw, sort_keys=True))
        attached += 1
    return attached


def run(project, workdir: Path, on_item=None) -> list:
    """Collector entry point: observe every known route in both modes.

    Runs after discovery (depends on ``crawler``) and reads the project's
    endpoint table for each in-scope host, so dirsearch-style content
    discovery, wayback and JS-derived routes are covered by the same rule as
    the crawler's own links. Returns no findings of its own: the evidence is
    attached to the endpoint findings and persisted as comparison rows.
    """
    from app import runtime
    ctx = runtime.current.get()
    if ctx is None:
        raise RuntimeError("dual-mode observation requires a run context")
    session_name = ctx.get("session")
    session = None
    if session_name:
        session = sessions.get_session(project, session_name)
        session = {**session, "name": session_name}
    lines = ctx.get("scope") or scope.load_scope_lines(project.project_dir)
    hosts = [host for host in (db.list_hostnames(project.db_path)
                               or [project.root_target])
             if scope.is_in_scope(host, lines)][:10]
    all_rows: list[dict] = []
    for host in hosts:
        urls = urls_for_host(project, host)
        if not urls:
            continue
        rows = compare_urls(project, urls, session=session)
        for row in rows:
            if on_item and row["classification"] in (
                    "auth-gated", "auth-diff", "auth-blocked"):
                on_item({"type": "mode-diff", "host": row["host"],
                         "path": row["path"],
                         "classification": row["classification"],
                         "anon_status": (row["anon"] or {}).get("status"),
                         "auth_status": (row["auth"] or {}).get("status")})
        all_rows.extend(rows)
    result = record(project, ctx.get("scan_id"), all_rows, workdir)
    _attach(project, ctx.get("scan_id"), all_rows)
    return []


def urls_for_host(project, host: str, extra: list[str] | None = None,
                  cap: int = MAX_PATHS_PER_HOST) -> list[str]:
    """The host's already-persisted endpoints plus this run's discovered ones.

    Discovery is not a crawler-only affair: content discovery (dirsearch-style
    probing), wayback and JS analysis all write endpoints into the project DB.
    Including them here is what makes the dual-mode rule cover those stages
    instead of only the crawler's own links.
    """
    seeds = [url for url in scope.seed_urls(host, project.project_dir)
             if urllib.parse.urlsplit(url).path in ("/", "")]
    parts = urllib.parse.urlsplit(seeds[0]) if seeds else None
    scheme = parts.scheme if parts else "https"
    # The seed carries the rule's port; a service row carries the port the
    # endpoint was actually found on. Both matter on a non-standard port.
    default_origin = (f"{scheme}://{parts.netloc}" if parts
                      else f"{scheme}://{host}")
    urls: list[str] = []
    seen: set[str] = set()
    for path in (extra or []):
        absolute = path if "://" in path else default_origin + path
        if absolute not in seen:
            seen.add(absolute)
            urls.append(absolute)
    # Endpoints table only grows within a scan, so listing it after discovery
    # includes the other collectors' routes too. Query strings are dropped:
    # the mode question is about the route, not one specific parameter set.
    lines = scope.load_scope_lines(project.project_dir)
    try:
        for item in db.list_endpoints_for_host(project.db_path, host):
            path = item.get("path") or "/"
            origin = default_origin
            if item.get("service_id") is not None:
                origin = db.service_source(project.db_path,
                                           item["service_id"]) or origin
            absolute = origin + (path.split("?")[0] or "/")
            if absolute not in seen and scope.is_in_scope(absolute, lines):
                seen.add(absolute)
                urls.append(absolute)
    except (OSError, ValueError) as exc:  # missing endpoint table/older DB
        log.debug("crawl-modes: endpoint lookup skipped: %s", exc)
    return urls[:cap]
