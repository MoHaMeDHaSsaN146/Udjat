"""post_probe: POST forms, but only where the operator listed the path.

Every other collector stays read-only. A POST can create a record or change
state, so it is never automatic: the allowlist (``UDJAT_POST_ALLOW`` or the
project meta key ``post_allow``) names the exact paths the operator authorized,
**and** the request still passes the mutation gate (``mutation.permit`` inside
``scope.urlopen``).  The allowlist is the first condition, not a substitute for
the policy: a live host needs ``UDJAT_MUTATION_POLICY=allow`` for it as well.
The probe sends ONE request per form with a benign marker in the text fields,
and only looks at what came back: reflection, error signatures, status.
"""

from __future__ import annotations

import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from app import db, origins, sessions
from app.models import Finding, Project
from app.scope import urlopen as target_urlopen

log = logging.getLogger(__name__)

FORM = re.compile(r"<form\b([^>]*)>(.*?)(?:</form>|$)", re.I | re.S)
INPUT = re.compile(r"<input\b([^>]*)>", re.I)
ATTR = re.compile(r'([\w:-]+)\s*=\s*"([^"]*)"')
MARKER = "udjat7391"
MAX_FORMS = 4
TIMEOUT = 20
ERROR_SIG = re.compile(
    r"(SQLException|ORA-\d{4,}|PSQLException|SQLSTATE|Microsoft OLE DB|"
    r"ODBC Driver|Stack trace|at [\w.$]+\([^)]*\.java:\d+\))", re.I)


def allowlist(project) -> list[str]:
    """settings.json is canonical; env stays a one-off override."""
    from app import project_settings
    env = os.environ.get("UDJAT_POST_ALLOW")
    if env:
        return [item.strip() for item in env.split(",") if item.strip()]
    stored = project_settings.get(project, "post_allow")
    items = stored if isinstance(stored, list) else str(stored or "").split(",")
    items = [str(item).strip() for item in items if str(item).strip()]
    if items:
        return items
    raw = db.get_meta(project.db_path, "post_allow") or ""
    return [item.strip() for item in str(raw).split(",") if item.strip()]


def _attrs(text: str) -> dict[str, str]:
    return {k.lower(): v for k, v in ATTR.findall(text)}


def _auth(project, host: str, scheme: str) -> dict[str, str] | None:
    """Session headers for this candidate scheme (never a fixed https)."""
    try:
        for meta in sessions.list_sessions(project):
            headers = sessions.headers_for(project, meta["name"], host, scheme)
            if headers:
                return headers
    except Exception:  # a broken session must not stop the scan
        return None
    return None


def _open(url: str, data: bytes | None, project):
    """Try the URL's scheme, then the other one: an expired certificate must
    not make an allowlisted POST silently disappear."""
    parts = urllib.parse.urlsplit(url)
    for scheme in (parts.scheme, "https" if parts.scheme == "http" else "http"):
        candidate = urllib.parse.urlunsplit((scheme, parts.netloc, parts.path,
                                             parts.query, ""))
        auth = _auth(project, parts.netloc, scheme)
        status, body = _open_once(candidate, data, auth)
        if status is not None:
            return status, body
    return None, ""


def _open_once(url: str, data: bytes | None, auth: dict[str, str] | None):
    headers = {"User-Agent": "Mozilla/5.0 (Udjat post_probe)"}
    headers.update(auth or {})
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(url, data=data, headers=headers,
                                     method="POST" if data is not None else "GET")
    try:
        with target_urlopen(request, timeout=TIMEOUT) as response:
            return response.status, response.read(300_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(300_000).decode("utf-8", "replace")
    except (OSError, ValueError, urllib.error.URLError, PermissionError):
        return None, ""


def run(project: Project, workdir: Path) -> list[Finding]:
    allowed = allowlist(project)
    if not allowed:
        log.info("post_probe: no allowlist, nothing to do")
        return []
    hosts = (db.list_hostnames(project.db_path) or [project.root_target])[:2]
    findings: list[Finding] = []
    for host in hosts:
        for entry in allowed:
            # "page=>action" names both the page that carries the form and the
            # POST target the operator authorized; a bare entry does both.
            page_part, _, action_part = entry.partition("=>")
            page_url = (page_part if page_part.startswith("http")
                        else origins.target_url(project, host, page_part or "/")
                        or f"https://{host}{page_part}")
            status, page = _open(page_url, None, project)
            if not page:
                continue
            for match in list(FORM.finditer(page))[:MAX_FORMS]:
                attrs = _attrs(match.group(1))
                if (attrs.get("method") or "get").lower() != "post":
                    continue
                action = urllib.parse.urljoin(page_url, action_part or attrs.get("action") or page_url)
                action_path = urllib.parse.urlsplit(action).path
                if action_part:
                    pass  # the operator named this exact target
                elif not any(action_path.endswith(a) or a.endswith(action_path) for a in allowed):
                    continue
                fields = []
                for raw in INPUT.finditer(match.group(2)):
                    meta = _attrs(raw.group(1))
                    if not meta.get("name") or meta.get("type", "text").lower() in (
                            "submit", "button", "image", "reset", "file"):
                        continue
                    fields.append(meta)
                if not fields:
                    continue
                data = [(f["name"], f.get("value", "") if f.get("type", "text").lower() == "hidden"
                         else MARKER) for f in fields]
                post_status, body = _open(action, urllib.parse.urlencode(data).encode(), project)
                if post_status is None:
                    continue
                finding = None
                if ERROR_SIG.search(body):
                    finding = Finding(hostname=host, category="ERR", kind="error_signature_post",
                                      value=f"{action_path}: {ERROR_SIG.search(body).group(1)}",
                                      endpoint_path=action_path, endpoint_method="POST",
                                      raw_json=json.dumps({"status": post_status,
                                                           "fields": [f["name"] for f in fields]}))
                elif MARKER in body:
                    finding = Finding(hostname=host, category="INPVAL", kind="reflected_input_post",
                                      value=f"{action_path} reflects {MARKER}",
                                      endpoint_path=action_path, endpoint_method="POST",
                                      raw_json=json.dumps({"status": post_status,
                                                           "fields": [f["name"] for f in fields]}))
                if finding:
                    findings.append(finding)
    log.info("post_probe: %d allowed paths, %d findings", len(allowed), len(findings))
    return findings
