"""Manual request interceptor (repeater) helpers for the dashboard.

A full Burp-style MITM proxy needs a browser/CA proxy and captures traffic
from every tool; that is outside this project's slow, scope-gated, one-request-
at-a-time model.  This module backs the in-dashboard interceptor instead:
pick a discovered endpoint or type any URL inside the project scope, edit the
method, headers and body, hold it for review, then send it through the same
scope, session, mutation-gate and budget checks as the HTTP probe.

History is kept in process memory only (bounded, redacted by the route) and
never stores cookie values.
"""

from __future__ import annotations

import threading
import time
import urllib.parse

from app import probe_http, scope

MAX_HISTORY = 50
_HISTORY: dict[str, list[dict]] = {}
_LOCK = threading.Lock()


class InterceptorError(ValueError):
    """The operator-supplied request is invalid or not allowed."""


def validate_target(url: str, project) -> str:
    """Accept only an absolute http(s) URL that passes the project scope."""
    raw = str(url or "").strip()
    if not raw:
        raise InterceptorError("URL is required")
    if len(raw) > probe_http.MAX_URL:
        raise InterceptorError(f"URL is too long (max {probe_http.MAX_URL})")
    try:
        parts = urllib.parse.urlsplit(raw)
        _ = parts.port
    except ValueError as exc:
        raise InterceptorError("URL is not valid") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise InterceptorError("URL must be an absolute http:// or https:// URL")
    if parts.username is not None or parts.password is not None:
        raise InterceptorError("URL must not contain credentials")
    # scope.check_or_raise enforces the project's .scope file, including any
    # explicit deny line and the wildcard rules.
    try:
        scope.check_or_raise(raw, project.project_dir)
    except PermissionError as exc:
        raise InterceptorError(f"out of scope: {exc}") from exc
    return raw


def record(project_name: str, entry: dict) -> None:
    """Store the newest entry first; bounded per project."""
    with _LOCK:
        bucket = _HISTORY.setdefault(str(project_name), [])
        bucket.insert(0, dict(entry))
        del bucket[MAX_HISTORY:]


def history(project_name: str) -> list[dict]:
    with _LOCK:
        return [dict(item) for item in _HISTORY.get(str(project_name), [])]


def clear(project_name: str) -> None:
    with _LOCK:
        _HISTORY.pop(str(project_name), None)


def make_entry(*, method: str, url: str, session: str, reason: str,
               status, elapsed_ms: int, body_len: int, error: str = "",
               request_headers: dict | None = None,
               response_headers: dict | None = None,
               body: str = "") -> dict:
    """One history row; callers pass already-redacted strings."""
    return {
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": str(method or "GET").upper(),
        "url": str(url or ""),
        "session": str(session or ""),
        "reason": str(reason or ""),
        "status": status,
        "elapsed_ms": int(elapsed_ms or 0),
        "body_len": int(body_len or 0),
        "error": str(error or ""),
        "request_headers": dict(request_headers or {}),
        "response_headers": dict(response_headers or {}),
        "body": str(body or ""),
    }


__all__ = ["InterceptorError", "MAX_HISTORY", "clear", "history",
           "make_entry", "record", "validate_target"]
