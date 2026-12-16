"""Pilot confirmation-only check: server-side template arithmetic."""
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


def check_ssti_arithmetic(finding: dict, inputs: dict,
                          project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    param = (inputs.get("param") or "search").strip()
    prefix = "udjat7391"
    expression = "{{7391*3}}"
    expected = f"{prefix}22173"
    payload = f"{prefix}{expression}"
    probe = checks._with_param(url, param, payload)
    try:
        code, _headers, body = checks._http(
            "GET", probe, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    evaluated = expected in body
    literal = expression in body
    evidence = (f"status={code}; evaluated-marker={evaluated}; "
                f"literal-expression-present={literal}; "
                f"no-object-access=True")
    excerpt = (f"HTTP {code}\nevaluated-marker={evaluated}\n"
               f"literal-expression-present={literal}")
    if code == 200 and evaluated:
        return _result(
            "confirmed",
            "the unique prefix is followed by the evaluated product in the "
            "response, proving server-side template evaluation; only benign "
            "arithmetic was used and no object or command was accessed",
            evidence, target, f"GET {probe}", excerpt,
        )
    return _result(
        "not_found",
        "the template arithmetic marker was not evaluated",
        evidence, target, f"GET {probe}", excerpt,
    )
