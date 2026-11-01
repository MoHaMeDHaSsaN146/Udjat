"""form_probe: GET forms become endpoints, and each parameter is probed safely.

Measured 2026-11-01: the crawler records `action="/search.jsp"` but drops the
input names, so nothing can ever probe `?query=`. On demo.testfire.net the
search form sits on every page and reflects its parameter verbatim — a whole
reflected XSS that no scan reported because no probe ran.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from app import db
from app.models import WSTG_CATEGORIES, Finding, Project

log = logging.getLogger(__name__)

FORM_OPEN = re.compile(r"<form\b([^>]*)>", re.I)
INPUT = re.compile(r"<input\b([^>]*)>", re.I)
ATTR = re.compile(r'([\w:-]+)\s*=\s*"([^"]*)"')
ANCHOR = re.compile(r'href\s*=\s*"([^"#]+)"', re.I)

MAX_PAGES = 6
MAX_FORMS = 12
MAX_PARAMS = 4
TIMEOUT = 15
MARKER = "udjat7391"
CAT = "INPVAL" if "INPVAL" in WSTG_CATEGORIES else "CONFIG"


def _get(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Udjat form_probe)"})
    return urllib.request.urlopen(req, timeout=TIMEOUT)


def _get_any(url: str) -> str | None:
    """Fetch with https then http; returns text, never raises."""
    parts = urllib.parse.urlsplit(url)
    for scheme in (parts.scheme, "https" if parts.scheme == "http" else "http"):
        candidate = urllib.parse.urlunsplit((scheme, parts.netloc, parts.path or "/",
                                             parts.query, ""))
        try:
            with _get(candidate) as resp:
                return resp.read(300_000).decode("utf-8", "replace")
        except (OSError, ValueError, urllib.error.URLError):
            continue
    return None


def _attrs(text: str) -> dict[str, str]:
    return {k.lower(): v for k, v in ATTR.findall(text)}


def _forms(html: str, base: str) -> list[dict]:
    """GET forms (method default is GET per the HTML spec)."""
    out = []
    for match in FORM_OPEN.finditer(html):
        attrs = _attrs(match.group(1))
        if attrs.get("method", "get").strip().lower() != "get":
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
            out.append({"action": action, "params": params[:MAX_PARAMS]})
    return out


def _probe(url: str, param: str) -> tuple[bool, bool]:
    """(raw marker, raw tag) for one parameter injected over GET."""
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    payload = f"<b>{MARKER}</b>"
    query = [(k, payload if k == param else v) for k, v in query] or [(param, payload)]
    target = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                      urllib.parse.urlencode(query), ""))
    text = _get_any(target)
    if text is None:
        return False, False
    return MARKER in text, payload in text


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = (db.list_hostnames(project.db_path) or [project.root_target])[:2]
    findings: list[Finding] = []
    for host in hosts:
        root = f"https://{host}/"
        html = _get_any(root)
        if html is None:
            continue
        pages = [root]
        for link in ANCHOR.findall(html)[:MAX_PAGES]:
            absolute = urllib.parse.urljoin(root, link)
            if urllib.parse.urlsplit(absolute).netloc == host and absolute not in pages:
                pages.append(absolute)
        seen: set[str] = set()
        for page in pages[:MAX_PAGES]:
            page_html = html if page == root else _get_any(page)
            if not page_html:
                continue
            for form in _forms(page_html, page)[:MAX_FORMS]:
                path = urllib.parse.urlsplit(form["action"]).path or "/"
                key = path + "?" + ",".join(p["name"] for p in form["params"])
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    hostname=host, category="INFO", kind="form_endpoint",
                    value=key, endpoint_path=path,
                    endpoint_method="GET",
                    raw_json=json.dumps({"page": page, "params": [p["name"] for p in form["params"]]})))
                for param in form["params"]:
                    reflected, tag = _probe(form["action"], param["name"])
                    if not reflected:
                        continue
                    findings.append(Finding(
                        hostname=host, category=CAT,
                        kind="reflected_input_raw" if tag else "reflected_input_escaped",
                        value=f"{param['name']} @ {path}",
                        endpoint_path=path,
                        endpoint_method="GET",
                        raw_json=json.dumps({"page": page, "param": param["name"],
                                             "marker": MARKER, "tag_survived": tag})))
    log.info("form_probe: %d findings", len(findings))
    return findings
