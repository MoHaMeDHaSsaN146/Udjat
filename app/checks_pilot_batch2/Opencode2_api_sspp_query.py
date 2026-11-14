"""Pilot confirmation-only check: server-side parameter pollution in a query."""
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


def _endpoint(base: str, path: str) -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def _marker(body: str) -> str:
    low = body.lower()
    for marker in ("invalid username", "invalid field",
                   "parameter is not supported", "username is invalid",
                   "invalid parameter"):
        if marker in low:
            return marker
    return "none"


def check_api_sspp_query(finding: dict, inputs: dict,
                         project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    path = (inputs.get("path") or "/forgot-password").strip()
    url = _endpoint(base, path)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    baseline_body = urllib.parse.urlencode(
        {"username": (inputs.get("username") or "administrator")}).encode()
    injected_body = urllib.parse.urlencode(
        {"username": (inputs.get("injected_username")
                      or "administrator&field=x#")}).encode()
    try:
        base_code, _headers, base_resp = checks._http(
            "POST", url, headers=headers, body=baseline_body,
            follow_redirects=False)
        inj_code, _headers, inj_resp = checks._http(
            "POST", url, headers=headers, body=injected_body,
            follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    base_marker = _marker(base_resp)
    inj_marker = _marker(inj_resp)
    evidence = (f"baseline={base_code}/{base_marker!r}; "
                f"injected={inj_code}/{inj_marker!r}; "
                f"baseline-bytes={len(base_resp)}; injected-bytes={len(inj_resp)}")
    excerpt = (f"baseline marker: {base_marker}\n"
               f"injected marker: {inj_marker}")
    if (base_code < 500 and inj_code < 500 and base_marker != "none"
            and inj_marker in ("invalid field", "parameter is not supported",
                               "invalid parameter")):
        return _result(
            "confirmed",
            "a URL-encoded ampersand and fragment change the internal API "
            "error, proving server-side query parameter pollution; no reset "
            "token was requested",
            evidence, target, f"POST {url}", excerpt,
        )
    return _result(
        "not_found",
        "the injected field did not produce a distinct internal API error",
        evidence, target, f"POST {url}", excerpt,
    )
