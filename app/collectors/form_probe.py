"""form_probe: GET forms become endpoints and each parameter is probed safely.

The crawler kept action="/search.jsp" but dropped the input names, so nothing
could ever probe ?query=. A bound operator session is used when present, and
every response is checked for an error signature.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from app import db, origins, sessions
from app.models import WSTG_CATEGORIES, Finding, Project

log = logging.getLogger(__name__)

FORM_OPEN = re.compile(r"<form\b([^>]*)>", re.I)
INPUT = re.compile(r"<input\b([^>]*)>", re.I)
ATTR = re.compile(r'([\w:-]+)\s*=\s*"([^"]*)"')
ANCHOR = re.compile(r'href\s*=\s*"([^"#]+)"', re.I)
ERROR_SIG = re.compile(
    r"(SQLException|ORA-\d{4,}|PSQLException|SQLSTATE|Microsoft OLE DB|"
    r"ODBC Driver|Stack trace|at [\w.$]+\([^)]*\.java:\d+\))", re.I)

MAX_PAGES, MAX_FORMS, MAX_PARAMS, TIMEOUT = 6, 12, 4, 20
MARKER = "udjat7391"
CAT = "INPVAL" if "INPVAL" in WSTG_CATEGORIES else "CONFIG"


def _get(url, auth=None):
    """One GET through the scoped, budgeted transport (P9).

    This used to call ``urllib.request.urlopen`` directly, which bypassed
    scope enforcement, the shared request budget and the audit log: a form
    action pointing at an external host was fetched with no check at all.
    ``scope.urlopen`` re-checks every hop and refuses an out-of-scope URL
    with PermissionError, which callers count as a skip — never as an answer.
    """
    from app.scope import urlopen as scoped_urlopen

    headers = {"User-Agent": "Mozilla/5.0 (Udjat form_probe)"}
    headers.update(auth or {})
    return scoped_urlopen(urllib.request.Request(url, headers=headers),
                          timeout=TIMEOUT)


def _auth_for(project, host, scheme):
    """Session headers for THIS scheme — never a fixed "https" guess.

    A https_only session must be refused on the cleartext candidate, so the
    lookup has to happen per scheme; passing "https" for an http fallback sent
    the cookie over cleartext.
    """
    try:
        for meta in sessions.list_sessions(project):
            headers = sessions.headers_for(project, meta["name"], host, scheme)
            if headers:
                return headers
    except Exception:
        return None
    return None


def _get_any(url, project=None, auth=None, stats=None):
    parts = urllib.parse.urlsplit(url)
    for scheme in (parts.scheme, "https" if parts.scheme == "http" else "http"):
        candidate = urllib.parse.urlunsplit((scheme, parts.netloc, parts.path or "/",
                                             parts.query, ""))
        candidate_auth = auth if auth is not None else (
            _auth_for(project, parts.netloc, scheme) if project is not None else None)
        try:
            with _get(candidate, candidate_auth) as resp:
                return resp.read(300_000).decode("utf-8", "replace")
        except PermissionError:
            # Out of scope: counted once, never retried on the other scheme
            # and never mistaken for an empty answer.
            if stats is not None:
                stats["scope_refused"] = stats.get("scope_refused", 0) + 1
            return None
        except (OSError, ValueError, urllib.error.URLError):
            continue
    return None


def _attrs(text):
    return {k.lower(): v for k, v in ATTR.findall(text)}


def _forms(html, base):
    out = []
    for match in FORM_OPEN.finditer(html):
        attrs = _attrs(match.group(1))
        # POST forms belong in the inventory too. Keeping GET only hid every
        # POST action from the endpoint table — measured 2026-11-02:
        # /bank/showTransactions never appeared for demo.example.test although
        # /bank/main.jsp declares it. Only GET forms are probed for reflection
        # below; a POST action is recorded, never submitted from here.
        method = (attrs.get("method") or "get").strip().lower()
        if method not in ("get", "post"):
            continue
        action = urllib.parse.urljoin(base, attrs.get("action") or base)
        tail = html[match.end():]
        end = tail.lower().find("</form>")
        body = tail if end < 0 else tail[:end]
        params = []
        for raw in INPUT.finditer(body):
            fields = _attrs(raw.group(1))
            name = fields.get("name")
            if not name or fields.get("type", "text").lower() in ("submit", "button", "image", "reset"):
                continue
            params.append({"name": name, "value": fields.get("value", "1")})
        if params:
            out.append({"action": action, "method": method,
                        "params": params[:MAX_PARAMS]})
    return out


def _probe(url, param, project, stats=None):
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    payload = f"<b>{MARKER}</b>"
    query = [(k, payload if k == param else v) for k, v in query] or [(param, payload)]
    target = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                      urllib.parse.urlencode(query), ""))
    text = _get_any(target, project, stats=stats) or ""
    return MARKER in text, payload in text, text


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = (db.list_hostnames(project.db_path) or [project.root_target])[:2]
    findings = []
    stats: dict[str, int] = {}
    for host in hosts:
        root = origins.target_url(project, host) or f"https://{host}/"
        if not root.endswith("/"):
            root += "/"
        html = _get_any(root, project, stats=stats)
        if html is None:
            continue
        pages = [root]
        for link in ANCHOR.findall(html)[:MAX_PAGES]:
            absolute = urllib.parse.urljoin(root, link)
            if urllib.parse.urlsplit(absolute).hostname == host and absolute not in pages:
                pages.append(absolute)
        seen = set()
        for page in pages[:MAX_PAGES]:
            page_html = html if page == root else _get_any(page, project, stats=stats)
            if not page_html:
                continue
            for form in _forms(page_html, page)[:MAX_FORMS]:
                path = urllib.parse.urlsplit(form["action"]).path or "/"
                method = str(form.get("method") or "get").lower()
                key = (method + " " + path + "?"
                       + ",".join(p["name"] for p in form["params"]))
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    hostname=host, category="INFO", kind="form_endpoint", value=key,
                    endpoint_path=path, endpoint_method=method.upper(),
                    raw_json=json.dumps({"page": page, "method": method,
                                         "params": [p["name"] for p in form["params"]]})))
                if method != "get":
                    # A POST action is inventory, not a GET probe target: a
                    # marker in its query string tests a request the form never
                    # makes. Submitting it stays behind the approval gate in
                    # settings.json (post_allow).
                    continue
                for param in form["params"]:
                    reflected, tag, body = _probe(form["action"], param["name"],
                                                  project, stats)
                    sig = ERROR_SIG.search(body)
                    if sig:
                        findings.append(Finding(
                            hostname=host, category="ERR", kind="error_signature_get",
                            value=f"{param['name']} @ {path}: {sig.group(1)}",
                            endpoint_path=path, endpoint_method="GET",
                            raw_json=json.dumps({"page": page, "param": param["name"]})))
                    if not reflected:
                        continue
                    findings.append(Finding(
                        hostname=host, category=CAT,
                        kind="reflected_input_raw" if tag else "reflected_input_escaped",
                        value=f"{param['name']} @ {path}", endpoint_path=path,
                        endpoint_method="GET",
                        raw_json=json.dumps({"page": page, "param": param["name"],
                                             "marker": MARKER, "tag_survived": tag})))
    refused = stats.get("scope_refused", 0)
    if refused:
        from app.runtime import mark_outcome

        mark_outcome("note", f"form_probe: {refused} request(s) skipped as "
                             f"out-of-scope (external form actions)")
        log.warning("form_probe: %d request(s) refused by scope", refused)
    log.info("form_probe: %d findings", len(findings))
    return findings
