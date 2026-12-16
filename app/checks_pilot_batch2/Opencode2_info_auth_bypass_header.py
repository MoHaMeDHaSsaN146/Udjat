"""Pilot confirmation-only check: auth bypass via a disclosed IP header."""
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


def _disclosed_header(headers: dict[str, str]) -> str | None:
    for name in headers:
        low = name.lower()
        if "ip-authorization" in low or low == "x-custom-ip":
            return name
    return None


def check_info_auth_bypass_header(finding: dict, inputs: dict,
                                  project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    path = (inputs.get("admin_path") or "/admin").strip()
    admin_url = _endpoint(base, path)
    try:
        baseline_code, _headers, _body = checks._http(
            "GET", admin_url, follow_redirects=False)
        trace_code, trace_headers, _trace_body = checks._http(
            "TRACE", admin_url, follow_redirects=False)
        header_name = _disclosed_header(trace_headers) or "X-Custom-IP-Authorization"
        spoofed_code, spoofed_headers, _spoofed_body = checks._http(
            "GET", admin_url,
            headers={header_name: "127.0.0.1"},
            follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    location = (spoofed_headers.get("location") or "")[:100]
    evidence = (f"baseline={baseline_code}; trace={trace_code}; "
                f"header={header_name!r}; spoofed={spoofed_code}; "
                f"location={location!r}")
    excerpt = (f"baseline: {baseline_code}\ntrace: {trace_code}\n"
               f"{header_name}: 127.0.0.1\nspoofed: {spoofed_code}")
    baseline_denied = (baseline_code in (401, 403)
                        or 300 <= baseline_code < 400)
    if baseline_denied and spoofed_code == 200:
        return _result(
            "confirmed",
            "the admin path changes from denied to allowed when a disclosed "
            "IP-authorization header is spoofed; no admin body was read",
            evidence, target, f"GET {admin_url}", excerpt,
        )
    return _result(
        "not_found",
        "the admin path was not shown to change from denied to allowed",
        evidence, target, f"GET {admin_url}", excerpt,
    )
