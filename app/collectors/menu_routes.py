"""menu_routes: server-declared routes behind a POST <select> menu.

Many legacy web apps (PracticeB, admin consoles, reporting front-ends) expose their
entire surface through one POST form whose `<select>` lists the pages:

    <form method="post" action="/portal.php">
      <select name="bug"><option value="0">SQL Injection</option>...</select>

Those routes are never linked, so a crawler cannot see them: on PracticeB the crawl
found 46 endpoints (portal, login, images, css) and *none* of the 127
vulnerability scripts. Every later stage then measures a surface that does not
exist.

This collector reads the POST forms already recorded in the project, fetches the
page once, parses each `<select>`'s option values together with the form's own
hidden inputs, and submits the options one at a time — nothing is invented, and
no payload is ever sent. A route is recorded from whichever evidence the app
gives:

  * the redirect target, when the menu answers 3xx with a Location;
  * otherwise the page the option renders still names its own routes — form
    actions, links and script sources — and those same-origin routes are
    harvested (measured on PracticeB: `portal.php` answers 200 inline for all 159
    options, and every rendered page names `/sqli_1.php`, `/xss_get.php`, ...).

Bounds, deliberately conservative:
  * POST forms only, on an in-scope host, MAX_FORMS pages fetched;
  * UDJAT_MENU_OPTIONS options per form and in total (default 500) — a full
    PracticeB sweep needs 159, and the cap is logged;
  * SLEEP between submissions, per-request TIMEOUT, RUN_DEADLINE;
  * every request goes through app.scope.urlopen (scope + shared budget).
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

from app import db, scope, sessions
from app.models import Finding, Project
from app.scope import urlopen as target_urlopen

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat menu-routes)"
TIMEOUT = 10
SLEEP = 0.15
#: A 159-entry menu costs one page GET plus one POST per option (~0.35s each
#: measured on PracticeB). 240s cut the sweep at option 234 and left the last
#: third of the surface unvisited; the cap below and this deadline are the two
#: bounds that actually decide coverage, so both are sized for a full sweep.
RUN_DEADLINE = 480.0
MAX_FORMS = 100
DEFAULT_OPTIONS = 500
#: A <select> with two entries is a yes/no, not a route list.
MIN_OPTIONS = 3
#: Routes one rendered menu page may contribute (a page with 200 links is a
#: navigation list, not a menu page). This counts routes that are NEW to the
#: project, never raw links: on PracticeB the bug's own link sat after 27
#: navigation links, so a cap on raw links dropped the very route the option
#: renders while keeping the chrome.
MAX_BODY_ROUTES = 25
#: Raw same-origin links read from one rendered page before giving up.
MAX_BODY_CANDIDATES = 400
_LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#]+)""", re.I)
_SKIP_VALUES = frozenset({"", "submit", "reset"})


class _MenuParser(HTMLParser):
    """Collects `<select name>` options and hidden input pairs from one page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.selects: list[dict] = []
        self.hidden: list[tuple[str, str]] = []
        self.submits: list[tuple[str, str]] = []
        self._select: dict | None = None

    def handle_starttag(self, tag, attrs):  # noqa: D102 - HTMLParser contract
        attrs_map = {k: (v or "") for k, v in attrs}
        if tag == "select":
            self._select = {"name": attrs_map.get("name", "").strip(),
                            "options": []}
        elif tag == "option" and self._select is not None:
            value = attrs_map.get("value", "").strip()
            if value:
                self._select["options"].append(value)
        elif tag == "input":
            name = attrs_map.get("name", "").strip()
            kind = attrs_map.get("type", "").lower()
            if name and kind == "hidden":
                self.hidden.append((name, attrs_map.get("value", "")))
            elif name and kind in ("submit", "image"):
                self.submits.append((name, attrs_map.get("value", "")
                                     or "submit"))
        elif tag == "button":
            name = attrs_map.get("name", "").strip()
            if name:
                self.submits.append((name, attrs_map.get("value", "")
                                     or "submit"))

    def handle_endtag(self, tag):  # noqa: D102 - HTMLParser contract
        if tag == "select" and self._select is not None:
            if self._select["name"] and self._select["options"]:
                self.selects.append(self._select)
            self._select = None


def parse_menus(body: str) -> tuple[list[dict], list[tuple[str, str]]]:
    """(selects, hidden inputs). Never raises on malformed markup."""
    if not body or "<select" not in body.lower():
        return [], []
    parser = _MenuParser()
    try:
        parser.feed(body[:300_000])
        parser.close()
    except (ValueError, AssertionError):
        parser.close()
    return parser.selects, parser.hidden + parser.submits


def body_routes(body: str, base_url: str) -> list[str]:
    """Same-origin routes a rendered page names for itself.

    Form actions, link hrefs and script sources. A menu that answers inline
    still discloses every script it can reach, which is exactly the route list
    the crawler could not see. Static assets are included here — the caller
    records routes, and param_discovery already ranks assets last.
    """
    if not body:
        return []
    base = urllib.parse.urlsplit(base_url)
    if not base.hostname:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in _LINK_RE.findall(body[:200_000]):
        candidate = urllib.parse.urljoin(base_url, raw.strip())
        parts = urllib.parse.urlsplit(candidate)
        if parts.scheme not in ("http", "https"):
            continue
        if (parts.hostname or "").lower() != base.hostname.lower():
            continue
        route = parts.path or "/"
        if parts.query:
            route += "?" + parts.query
        if route == "/" or route in seen:
            continue
        seen.add(route)
        out.append(route)
        if len(out) >= MAX_BODY_CANDIDATES:
            break
    return out


def _headers(project, host: str, scheme: str) -> dict[str, str]:
    """The first stored session usable for this exact host (never cross-host)."""
    try:
        for meta in sessions.list_sessions(project):
            headers = sessions.headers_for(project, meta["name"], host, scheme)
            if headers:
                return headers
    except Exception:  # a broken session must not stop the collector
        return {}
    return {}


def _request(url: str, headers: dict[str, str],
             data: bytes | None = None) -> tuple[int, str, str, str]:
    """(status, body, final_url, failure). failure is '' when a reply arrived."""
    request = urllib.request.Request(
        url, data=data,
        headers=dict(headers, **{"User-Agent": UA}),
        method="POST" if data is not None else "GET")
    try:
        with target_urlopen(request, timeout=TIMEOUT) as response:
            body = response.read(200_000).decode("utf-8", "replace")
            return response.status, body, response.geturl(), ""
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(200_000).decode("utf-8", "replace")
        except (OSError, ValueError):
            body = ""
        return exc.code, body, getattr(exc, "url", url), ""
    except PermissionError as exc:
        return -1, "", url, f"refused: {exc}"
    except (OSError, ValueError, TimeoutError) as exc:
        return -1, "", url, f"{type(exc).__name__}: {exc}"


def _record(host: str, route: str, *, action: str, select: str, value: str,
            code: int, source: str) -> Finding:
    return Finding(
        hostname=host, category="INFO", kind="endpoint",
        value=f"{host}{route}", endpoint_path=route,
        raw_json=json.dumps({"host": host, "path": route, "source": source,
                             "form_action": action, "select": select,
                             "option": value, "status": code}))


def _discover_menus(project: Project, inventory: list[dict], lines: list[str],
                    started: float) -> tuple[list[dict], int]:
    """Fetch eligible form pages and collect their menus before sending a POST.

    PracticeB declares the full 159-route menu on `portal.php`, but the inventory
    also contains dozens of three-option `security_level` forms.  Submitting in
    inventory order spent the old cap on those tiny forms and never reached the
    large menu.  Discovery is deliberately separate from submission: the
    largest menus get the scarce option budget first.
    """
    candidates: list[dict] = []
    seen_menus: set[tuple[str, str, tuple[str, ...]]] = set()
    forms_done = 0
    for row in inventory:
        if forms_done >= MAX_FORMS:
            break
        if time.monotonic() - started > RUN_DEADLINE:
            log.info("menu_routes: deadline hit during menu discovery")
            break
        host = str(row.get("hostname") or "")
        if not host or not scope.host_is_candidate(host, lines):
            continue
        for form in row.get("forms") or ():
            if forms_done >= MAX_FORMS:
                break
            if str(form.get("method") or "get").lower() != "post":
                continue
            action = str(form.get("action") or "")
            parts = urllib.parse.urlsplit(action)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                continue
            if not scope.host_is_candidate(parts.hostname, lines):
                log.warning("menu_routes: out-of-scope form skipped: %s", action)
                continue
            forms_done += 1
            headers = _headers(project, parts.netloc, parts.scheme)
            page_url = urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, parts.path or "/", "", ""))
            _code, body, _final, failure = _request(page_url, headers)
            if failure:
                log.info("menu_routes: %s unreadable (%s)", page_url, failure)
                continue
            selects, extras = parse_menus(body)
            for select in selects:
                name = str(select["name"])
                options = [value for value in select["options"]
                           if value.lower() not in _SKIP_VALUES]
                if len(options) < MIN_OPTIONS:
                    continue
                signature = (action, name, tuple(options))
                if signature in seen_menus:
                    continue
                seen_menus.add(signature)
                candidates.append({
                    "host": host,
                    "action": action,
                    "headers": headers,
                    "name": name,
                    "options": options,
                    "extras": extras,
                })
    return candidates, forms_done


def run(project: Project, workdir: Path) -> list[Finding]:
    """Enumerate menu routes; returns endpoint findings, never raises."""
    try:
        cap = max(1, min(500, int(os.environ.get("UDJAT_MENU_OPTIONS",
                                                 str(DEFAULT_OPTIONS)))))
    except ValueError:
        cap = DEFAULT_OPTIONS
    findings: list[Finding] = []
    try:
        inventory = db.list_endpoint_inventory(project.db_path)
    except (OSError, ValueError):
        return findings
    from app.runtime import current as _current
    context = _current.get()
    lines = (context["scope"] if context
             else scope.load_scope_lines(project.project_dir))
    known = {str(row.get("path") or "") for row in inventory}
    started = time.monotonic()
    candidates, forms_done = _discover_menus(project, inventory, lines, started)
    candidates.sort(key=lambda item: (-len(item["options"]),
                                      item["action"], item["name"]))
    log.info("menu_routes: %d menu(s) from %d form(s), ordered largest first",
             len(candidates), forms_done)
    spent = 0
    inline_pages = 0
    started = time.monotonic()
    for item in candidates:
        if spent >= cap:
            break
        if time.monotonic() - started > RUN_DEADLINE:
            log.info("menu_routes: deadline hit after %d option(s)", spent)
            break
        host = item["host"]
        action = item["action"]
        headers = item["headers"]
        name = item["name"]
        extras = item["extras"]
        for value in item["options"]:
            if spent >= cap:
                break
            if time.monotonic() - started > RUN_DEADLINE:
                break
            spent += 1
            data = urllib.parse.urlencode(
                list(extras) + [(name, value)]).encode()
            code, page, final, failure = _request(
                action,
                dict(headers, **{"Content-Type":
                                 "application/x-www-form-urlencoded"}),
                data)
            time.sleep(SLEEP)
            if failure:
                continue
            final_parts = urllib.parse.urlsplit(final or action)
            route = final_parts.path or "/"
            if final_parts.query:
                route = route + "?" + final_parts.query
            if route in ("", "/") or route in known:
                # The menu answered inline. Its rendered page still names the
                # routes it can reach.
                if 200 <= code < 400 and page:
                    inline_pages += 1
                    added = 0
                    for found in body_routes(page, final or action):
                        if found in known:
                            continue
                        if added >= MAX_BODY_ROUTES:
                            break
                        added += 1
                        known.add(found)
                        findings.append(_record(
                            host, found, action=action, select=name,
                            value=value, code=code,
                            source="menu_option_body"))
                continue
            known.add(route)
            findings.append(_record(host, route, action=action,
                                    select=name, value=value,
                                    code=code,
                                    source="menu_option"))
    log.info("menu_routes: %d route(s) from %d option(s) across %d form(s) "
             "(inline pages=%d, cap=%d)", len(findings), spent, forms_done,
             inline_pages, cap)
    if spent and not findings:
        from app.runtime import mark_outcome
        mark_outcome(
            "partial",
            f"menu_routes: {spent} option(s) sent, {inline_pages} answered "
            f"inline, and neither a redirect nor the rendered page named a "
            f"new route")
    return findings
