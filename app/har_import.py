"""Fully passive HAR import (decision 17.8).

Local bounded parse only: no DNS, no replay, no resource fetch — this module
contains zero network calls and imports nothing that performs them. Entry
bodies and secret headers/cookies are dropped before storage, and
credential-looking material in URLs is masked. Actual auth data enters the
tool only through the explicit session store — never automatically from a HAR.
In-scope URLs become seeds tagged with provenance + session label; out-of-scope
URLs are written to a discovery-only file that never widens the test policy.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.parse
from pathlib import Path

from app import db, scope

log = logging.getLogger(__name__)

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 10_000
MAX_URL_LEN = 2048
SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie",
                  "x-api-key", "x-auth-token"}
_SECRET_QUERY_RE = re.compile(
    r"(?i)^(token|secret|password|passwd|pass|api[_-]?key|apikey|session|sid|"
    r"auth|access[_-]?token|id[_-]?token|code)$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
NOTE = ("Fully passive import: no network was used, bodies and secret headers were "
        "dropped, credential-looking URL parameters were masked. Add real credentials "
        "explicitly through the session store (they are never taken from a HAR).")


class HarError(ValueError):
    """Invalid HAR input (missing/oversized/unparseable file, bad label)."""


def valid_label(label: str) -> bool:
    """Labels become file-name components — validate BEFORE any path is built."""
    return bool(_LABEL_RE.match(label or ""))


def _redact_url(url: str) -> tuple[str, int]:
    """Mask secret-looking query values (and drop userinfo); returns count."""
    parts = urllib.parse.urlsplit(url)
    redactions = 0
    if parts.username or parts.password:
        redactions += 1
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        parts = parts._replace(netloc=host)
    if parts.query:
        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        masked = []
        for name, value in pairs:
            if _SECRET_QUERY_RE.match(name) and value:
                redactions += 1
                value = "REDACTED"
            masked.append((name, value))
        parts = parts._replace(query=urllib.parse.urlencode(masked))
    return urllib.parse.urlunsplit(parts), redactions


def import_har(project, har_path, label: str = "har", on_item=None) -> dict:
    """Parse a HAR file locally into scope-checked seeds + a passive summary."""
    path = Path(har_path)
    if not valid_label(label):
        raise HarError("label must be 1-40 chars of letters, digits, . _ -")
    if not path.is_file():
        raise HarError(f"HAR file not found: {path}")
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise HarError(f"HAR file too large ({size} bytes; max {MAX_FILE_BYTES})")
    try:
        root = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except ValueError as exc:
        raise HarError(f"unreadable HAR JSON: {exc}")
    try:
        entries = root["log"]["entries"]
        if not isinstance(entries, list):
            raise TypeError
    except (KeyError, TypeError):
        raise HarError("HAR file has no log.entries list")
    truncated = len(entries) > MAX_ENTRIES
    results, seen_keys = [], set()
    redactions = bodies_omitted = skipped_long = 0
    lines = scope.load_scope_lines(project.project_dir)
    for entry in entries[:MAX_ENTRIES]:
        if not isinstance(entry, dict):
            continue
        # Malformed per-entry shapes are skipped individually — a hostile or
        # broken entry must never abort the whole import (or escape as a 500).
        request = entry.get("request")
        if not isinstance(request, dict):
            continue
        url = request.get("url")
        if not isinstance(url, str) or not url:
            continue
        if len(url) > MAX_URL_LEN:
            skipped_long += 1
            continue
        method = str(request.get("method") or "GET").upper()
        response = entry.get("response")
        if not isinstance(response, dict):
            response = {}
        status = response.get("status")
        for header in request.get("headers") or []:
            if isinstance(header, dict) and \
                    str(header.get("name", "")).lower() in SECRET_HEADERS:
                redactions += 1
        for cookie_holder in (request, response):
            cookies = cookie_holder.get("cookies")
            if isinstance(cookies, list):
                redactions += len(cookies)
        post = request.get("postData")
        if isinstance(post, dict) and post.get("text"):
            bodies_omitted += 1
        clean_url, url_redactions = _redact_url(url)
        redactions += url_redactions
        key = (method, clean_url)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        in_scope = scope.is_in_scope(clean_url, lines)
        results.append({"url": clean_url, "method": method,
                        "status": status if isinstance(status, int) else None,
                        "in_scope": in_scope})
        if in_scope and on_item:
            on_item({"type": "har-seed", "label": label, "url": clean_url,
                     "method": method})
    in_scope_rows = [row for row in results if row["in_scope"]]
    out_rows = [row for row in results if not row["in_scope"]]
    out_file = None
    if out_rows:
        out_dir = Path(project.project_dir) / "har_imports"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / f"{label}-out-of-scope.txt"
        content = ["# discovery-only: out-of-scope URLs from HAR import;",
                   "# recorded for operator awareness — they never widen scope",
                   "# or trigger any request."]
        content += [f"{row['method']} {row['url']}" for row in out_rows]
        out_file.write_text("\n".join(content) + "\n", encoding="utf-8")
    summary = {
        "label": label, "file": str(path), "entries_total": len(entries),
        "entries_used": min(len(entries), MAX_ENTRIES), "unique_urls": len(results),
        "seeds": [row["url"] for row in in_scope_rows],
        "seeds_meta": in_scope_rows,
        "out_of_scope": len(out_rows), "out_of_scope_file": str(out_file) if out_file else None,
        "redactions": redactions, "bodies_omitted": bodies_omitted,
        "skipped_long": skipped_long, "truncated": truncated, "note": NOTE,
    }
    log.info("har-import[%s]: %d unique urls (%d in scope, %d out), %d redactions",
             label, len(results), len(in_scope_rows), len(out_rows), redactions)
    return summary


def record(project, summary: dict, scan_id: int | None = None) -> dict:
    """Persist in-scope seeds with provenance + session label under one scan."""
    from app import services
    from app.normalize import endpoint_path
    scan_id = scan_id if scan_id is not None else db.create_scan(project.db_path)
    label = summary.get("label", "har")
    for row in summary.get("seeds_meta", []):
        parts = urllib.parse.urlsplit(row["url"])
        host = (parts.netloc or project.root_target).lower()
        host_id = db.upsert_host(project.db_path, host, host, scan_id)
        path = endpoint_path(row["url"]) or "/"
        endpoint_id = services.add_endpoint(
            project.db_path, host_id, path, scan_id, source=f"har:{label}",
            method=row["method"], url=row["url"])
        db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id, "INFO", "endpoint",
            f"{host}{path}",
            json.dumps({"sources": ["har"], "session_label": label,
                        "provenance": "har-import"}))
    db.finish_scan(project.db_path, scan_id, "done")
    return {"scan_id": scan_id, "recorded": len(summary.get("seeds_meta", []))}
