"""Pilot confirmation-only check: clickjacking frame protection.

Staging area: not wired into CHECK_FUNCS or any live route.
One header-only GET; no iframe, no browser, no click.
"""
from __future__ import annotations

import re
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


def _frame_ancestors(csp: str) -> str:
    match = re.search(r"(?i)(?:^|;)\s*frame-ancestors\s+([^;]+)", csp or "")
    return (match.group(1).strip() if match else "")


def check_clickjacking_frame_protection(finding: dict, inputs: dict,
                                        project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    try:
        code, headers, _body = checks._http("GET", url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)
    ctype = (headers.get("content-type") or "").lower()
    if not 200 <= code < 300:
        return _result("inconclusive", f"HTTP {code} is not a usable HTML page",
                       f"status={code}", target, f"GET {url}",
                       f"HTTP {code}\ncontent-type: {ctype}")
    if "html" not in ctype:
        return _result("inconclusive", f"content-type {ctype!r} is not HTML",
                       f"status={code}; content-type={ctype}", target,
                       f"GET {url}", f"HTTP {code}\ncontent-type: {ctype}")
    xfo = (headers.get("x-frame-options") or "").strip()
    csp = headers.get("content-security-policy") or ""
    ancestors = _frame_ancestors(csp)
    xfo_denies = bool(re.search(r"(?i)\b(deny|sameorigin)\b", xfo))
    csp_denies = bool(ancestors) and "*" not in ancestors
    evidence = (f"status={code}; x-frame-options={xfo[:80]!r}; "
                f"frame-ancestors={ancestors[:80]!r}")
    excerpt = (f"HTTP {code}\nx-frame-options: {xfo[:80]}\n"
               f"content-security-policy: {csp[:200]}")
    if xfo_denies or csp_denies:
        return _result("not_found", "the page declares a frame protection",
                       evidence, target, f"GET {url}", excerpt)
    return _result(
        "confirmed",
        "clickjacking exposure: no X-Frame-Options and no CSP frame-ancestors",
        evidence, target, f"GET {url}", excerpt,
    )
