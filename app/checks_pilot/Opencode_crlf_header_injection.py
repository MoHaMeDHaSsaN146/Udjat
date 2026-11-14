"""Pilot confirmation-only check: CRLF response-header injection.

Staging area: not wired into CHECK_FUNCS or any live route.
One GET with a benign custom header; no Set-Cookie injection, no body read.
"""
from __future__ import annotations

import urllib.parse
import uuid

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


def check_crlf_header_injection(finding: dict, inputs: dict,
                                project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    param = (inputs.get("param") or "search").strip()
    marker = (inputs.get("marker") or ("udjat-" + uuid.uuid4().hex[:10])).strip()
    payload = "udjat\r\nX-Udjat-Probe: " + marker
    probe = checks._with_param(url, param, payload)
    try:
        code, headers, _body = checks._http(
            "GET", probe, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)
    seen = (headers.get("x-udjat-probe") or "").strip()
    evidence = f"status={code}; x-udjat-probe={seen[:80]!r}; marker={marker!r}"
    excerpt = (f"HTTP {code}\nx-udjat-probe: {seen[:120]}\n"
               f"marker: {marker}")
    if marker in seen:
        return _result(
            "confirmed",
            "CRLF response-header injection: the benign injected header appears "
            "in the response (no cookie was set or used)",
            evidence, target, f"GET {probe}", excerpt,
        )
    return _result(
        "not_found",
        "the injected X-Udjat-Probe header did not appear in the response",
        evidence, target, f"GET {probe}", excerpt,
    )
