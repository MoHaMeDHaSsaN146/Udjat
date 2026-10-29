"""Pilot confirmation-only check: URL-based access control bypass.

Staging area: not wired into CHECK_FUNCS or any live route.
Two status-only requests; no admin body, no admin action.
"""
from __future__ import annotations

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


def _root(base: str) -> str:
    parts = urllib.parse.urlsplit(base)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def _admin_url(base: str, path: str) -> str:
    parts = urllib.parse.urlsplit(base)
    if not path.startswith("/"):
        path = "/" + path
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _allowed(code: int, location: str, admin_path: str) -> bool:
    if 200 <= code < 300:
        return True
    return 300 <= code < 400 and admin_path in (location or "")


def check_url_based_access_control(finding: dict, inputs: dict,
                                   project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    admin_path = (inputs.get("param") or "/admin").strip()
    header = (inputs.get("header") or "X-Original-URL").strip()
    admin_url = _admin_url(base, admin_path)
    root = _root(base)
    try:
        direct_code, direct_headers, _ = checks._http(
            "GET", admin_url, follow_redirects=False)
        override_code, override_headers, _ = checks._http(
            "GET", root, headers={header: admin_path}, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)
    direct_loc = (direct_headers.get("location") or "").strip()
    override_loc = (override_headers.get("location") or "").strip()
    evidence = (f"direct={direct_code} loc={direct_loc[:80]!r}; "
                f"{header}={admin_path} -> {override_code} "
                f"loc={override_loc[:80]!r}")
    excerpt = (f"HTTP {direct_code}\nlocation: {direct_loc[:120]}\n\n"
               f"HTTP {override_code}\nlocation: {override_loc[:120]}")
    if direct_code in (401, 403) and _allowed(override_code, override_loc,
                                              admin_path):
        return _result(
            "confirmed",
            "URL-based access control bypass: the direct admin path is denied but "
            "the override header reaches it (status only)",
            evidence, target, f"GET {root}", excerpt,
        )
    return _result(
        "not_found",
        "no denied-to-allowed transition via the override header",
        evidence, target, f"GET {root}", excerpt,
    )
