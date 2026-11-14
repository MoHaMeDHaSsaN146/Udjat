"""Pilot confirmation-only check: open redirect via a return parameter."""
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


def _redirect_host(location: str, base: str) -> str:
    target = urllib.parse.urljoin(base, (location or "").strip())
    return (urllib.parse.urlsplit(target).hostname or "").lower()


def check_open_redirect(finding: dict, inputs: dict,
                        project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    param = (inputs.get("param") or "next").strip()
    destination = (inputs.get("destination")
                   or "https://evil.example/udjat").strip()
    expected_host = (urllib.parse.urlsplit(destination).hostname or "").lower()
    if not expected_host:
        return _result("error", "destination must be an absolute URL", "", target)
    probe = checks._with_param(url, param, destination)
    try:
        code, headers, _body = checks._http(
            "GET", probe, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    location = headers.get("location") or ""
    host = _redirect_host(location, probe)
    evidence = (f"status={code}; location-host={host!r}; "
                f"expected-host={expected_host!r}; redirect-followed=False")
    excerpt = (f"HTTP {code}\nLocation host: {host}\n"
               f"expected host: {expected_host}")
    if code in (301, 302, 303, 307, 308) and host == expected_host:
        return _result(
            "confirmed",
            "a redirect parameter controls the Location host and redirects "
            "to the external test host; the redirect was not followed",
            evidence, target, f"GET {probe}", excerpt,
        )
    return _result(
        "not_found",
        "the parameter did not redirect to the supplied external host",
        evidence, target, f"GET {probe}", excerpt,
    )
