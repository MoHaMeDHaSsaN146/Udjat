"""Pilot confirmation-only check: method-based access control bypass.

Staging area: not wired into CHECK_FUNCS or any live route.
Two body-less requests; no promotion parameters and no state change.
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


def check_method_based_access_control(finding: dict, inputs: dict,
                                      project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    method = (inputs.get("method") or "POST").strip().upper()
    alternate = (inputs.get("alternate_method") or "POSTX").strip().upper()
    if method == alternate:
        return _result("error", "the two HTTP methods must differ", "", target)
    try:
        base_code, _, base_body = checks._http(
            method, url, follow_redirects=False)
        alt_code, _, alt_body = checks._http(
            alternate, url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)
    marker = next((m for m in ("missing parameter", "missing param",
                               "required parameter")
                   if m in (alt_body or "").lower()), "")
    evidence = (f"{method}={base_code}; {alternate}={alt_code}; "
                f"alternate_marker={marker or 'none'}")
    excerpt = (f"{method} {url}\nHTTP {base_code}\n\n"
               f"{alternate} {url}\nHTTP {alt_code}\nmarker: {marker[:80]}")
    if base_code in (401, 403) and (marker or 200 <= alt_code < 400):
        return _result(
            "confirmed",
            "method-based access control bypass: the denied action is reachable "
            "with a nonstandard method (no action body sent)",
            evidence, target, f"{alternate} {url}", excerpt,
        )
    return _result(
        "not_found",
        "the nonstandard method did not reach the handler",
        evidence, target, f"{alternate} {url}", excerpt,
    )
