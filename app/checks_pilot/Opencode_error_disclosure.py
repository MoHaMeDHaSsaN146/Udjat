"""Pilot confirmation-only check: verbose error information disclosure.

Staging area: not wired into CHECK_FUNCS or any live route.
Two GETs; only a framework/version token or stack-trace marker is kept.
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


_VERSION_RE = re.compile(
    r"(?i)\b(apache\s+struts\s+2|apache\s+tomcat|apache|struts|spring|"
    r"django|flask|express|nginx|php|python|ruby|node\.js)"
    r"[\s/:-]+v?(\d+(?:\.\d+){1,3})")
_STACK_RE = re.compile(
    r"(?i)(traceback \(most recent call last\)|java\.lang\.|"
    r"at [\w.$]+\([^)]*:\d+\)|stack trace|sqlstate\[|ora-\d{5}|"
    r"unhandled exception)")


def _marker(body: str) -> str:
    version = _VERSION_RE.search(body or "")
    if version:
        return f"{version.group(1)} {version.group(2)}".strip()
    stack = _STACK_RE.search(body or "")
    return stack.group(1) if stack else ""


def check_verbose_error_disclosure(finding: dict, inputs: dict,
                                   project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    param = (inputs.get("param") or "productId").strip()
    baseline = (inputs.get("baseline") or "1").strip()
    invalid = (inputs.get("value") or "udjat-invalid").strip()
    try:
        base_code, _, base_body = checks._http(
            "GET", checks._with_param(url, param, baseline),
            follow_redirects=False)
        bad_code, _, bad_body = checks._http(
            "GET", checks._with_param(url, param, invalid),
            follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)
    base_marker = _marker(base_body)
    bad_marker = _marker(bad_body)
    evidence = (f"baseline={base_code} len={len(base_body or '')} "
                f"marker={base_marker or 'none'}; invalid={bad_code} "
                f"len={len(bad_body or '')} marker={bad_marker or 'none'}")
    excerpt = (f"HTTP {base_code}\nmarker: {base_marker[:120]}\n\n"
               f"HTTP {bad_code}\nmarker: {bad_marker[:120]}")
    if bad_marker and bad_marker != base_marker:
        return _result(
            "confirmed",
            "verbose error disclosure: invalid input exposes a framework/version "
            "or stack-trace marker (only the marker is kept)",
            evidence, target,
            f"GET {checks._with_param(url, param, invalid)}", excerpt,
        )
    return _result(
        "not_found",
        "the invalid input did not add a version/stack-trace marker",
        evidence, target, f"GET {checks._with_param(url, param, invalid)}",
        excerpt,
    )
