"""Pilot confirmation-only check: cross-site WebSocket hijacking readiness."""
from __future__ import annotations

import base64
import os
import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line,
        response_excerpt=response_excerpt[:checks.EXCERPT_CAP],
    )


def _absolute(url: str) -> str:
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must be absolute http(s)")
    return url.strip()


def _endpoint(base: str, path: str) -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def _has_csrf_token(url: str) -> bool:
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    return any(key.lower() in {"token", "csrf", "csrf_token", "state", "nonce"}
               for key in query)


def check_websocket_cswsh(finding: dict, inputs: dict,
                          project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    path = (inputs.get("path") or "/chat").strip()
    url = _endpoint(base, path)
    origin = (inputs.get("origin") or "https://evil.example").strip()
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    headers = {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": key,
        "Origin": origin,
    }
    try:
        code, response_headers, _body = checks._http(
            "GET", url, headers=headers, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    accepted = (response_headers.get("sec-websocket-accept") or "").strip()
    tokenized = _has_csrf_token(url)
    evidence = (f"status={code}; origin={origin!r}; "
                f"accept-present={bool(accepted)}; "
                f"csrf-token-in-url={tokenized}; no-message-sent=True")
    excerpt = (f"HTTP {code}\nOrigin: {origin}\n"
               f"Sec-WebSocket-Accept: {accepted[:80]}\n"
               f"csrf-token-in-url: {tokenized}")
    if code == 101 and accepted and not tokenized:
        return _result(
            "confirmed",
            "the WebSocket handshake accepts a foreign Origin without a CSRF "
            "token; no WebSocket message was sent and no chat data was read",
            evidence, target, f"GET {url}", excerpt,
        )
    return _result(
        "not_found",
        "a foreign-origin WebSocket upgrade without a CSRF token was not "
        "confirmed",
        evidence, target, f"GET {url}", excerpt,
    )
