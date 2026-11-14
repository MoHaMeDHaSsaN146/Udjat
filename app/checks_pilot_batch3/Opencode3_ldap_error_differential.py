"""Pilot confirmation-only check: LDAP filter error differential."""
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


def _marker(body: str) -> str:
    low = body.lower()
    for marker in ("ldap_search", "javax.naming", "namingexception",
                   "invalid dn", "bad search filter", "protocol error",
                   "ldap exception"):
        if marker in low:
            return marker
    return "none"


def check_ldap_error_differential(finding: dict, inputs: dict,
                                  project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    param = (inputs.get("param") or "q").strip()
    baseline_url = checks._with_param(url, param, "test")
    injected_url = checks._with_param(url, param, "*)(uid=*")
    try:
        base_code, _headers, base_body = checks._http(
            "GET", baseline_url, follow_redirects=False)
        inj_code, _headers, inj_body = checks._http(
            "GET", injected_url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    base_marker = _marker(base_body)
    inj_marker = _marker(inj_body)
    evidence = (f"baseline={base_code}/{base_marker!r}; "
                f"injected={inj_code}/{inj_marker!r}; "
                f"no-auth-bypass=True; no-directory-read=True")
    excerpt = (f"baseline marker: {base_marker}\n"
               f"injected marker: {inj_marker}")
    if (base_code < 500 and inj_code < 600 and base_marker == "none"
            and inj_marker != "none"):
        return _result(
            "confirmed",
            "the malformed LDAP filter fragment introduces a parser or "
            "exception marker absent from the baseline; no authentication "
            "bypass was attempted and no directory entry was read",
            evidence, target, f"GET {injected_url}", excerpt,
        )
    return _result(
        "not_found",
        "the malformed LDAP fragment did not introduce a distinct parser error",
        evidence, target, f"GET {injected_url}", excerpt,
    )
