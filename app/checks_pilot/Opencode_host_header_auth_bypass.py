"""Pilot confirmation-only check: Host-header authentication bypass.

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


def _admin_url(base: str, path: str) -> str:
    parts = urllib.parse.urlsplit(base)
    if not path.startswith("/"):
        path = "/" + path
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _allowed(code: int, location: str, admin_path: str) -> bool:
    if 200 <= code < 300:
        return True
    return 300 <= code < 400 and admin_path in (location or "")


def check_host_header_auth_bypass(finding: dict, inputs: dict,
                                  project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    admin_path = (inputs.get("param") or "/admin").strip()
    admin_url = _admin_url(base, admin_path)
    spoof_host = (inputs.get("spoof_host") or "localhost").strip()
    try:
        baseline_code, baseline_headers, _ = checks._http(
            "GET", admin_url, follow_redirects=False)
        spoof_code, spoof_headers, _ = checks._http(
            "GET", admin_url, headers={"Host": spoof_host},
            follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)
    baseline_loc = (baseline_headers.get("location") or "").strip()
    spoof_loc = (spoof_headers.get("location") or "").strip()
    evidence = (f"baseline={baseline_code} loc={baseline_loc[:80]!r}; "
                f"host={spoof_host} -> {spoof_code} loc={spoof_loc[:80]!r}")
    excerpt = (f"HTTP {baseline_code}\nlocation: {baseline_loc[:120]}\n\n"
               f"HTTP {spoof_code}\nlocation: {spoof_loc[:120]}")
    if baseline_code in (401, 403) and _allowed(spoof_code, spoof_loc, admin_path):
        return _result(
            "confirmed",
            "Host-header authentication bypass: the admin path is denied with the "
            "canonical Host and allowed with the spoofed Host (status only)",
            evidence, target, f"GET {admin_url}", excerpt,
        )
    return _result(
        "not_found",
        "no denied-to-allowed transition for the spoofed Host",
        evidence, target, f"GET {admin_url}", excerpt,
    )
