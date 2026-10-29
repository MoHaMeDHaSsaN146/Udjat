"""Pilot confirmation-only check: routing-based SSRF via Host header.

Staging area: not wired into CHECK_FUNCS or any live route.
Two requests to one operator-supplied internal host; no scan, no body.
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


def check_host_header_routing_ssrf(finding: dict, inputs: dict,
                                   project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    internal = (inputs.get("internal_host") or "").strip()
    if not internal:
        return _result("error", "one operator-supplied internal Host is required",
                       "", target)
    admin_path = (inputs.get("param") or "/admin").strip()
    try:
        base_code, base_headers, _ = checks._http(
            "GET", url, follow_redirects=False)
        probe_code, probe_headers, _ = checks._http(
            "GET", url, headers={"Host": internal}, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)
    base_loc = (base_headers.get("location") or "").strip()
    probe_loc = (probe_headers.get("location") or "").strip()
    evidence = (f"canonical={base_code} loc={base_loc[:80]!r}; "
                f"host={internal} -> {probe_code} loc={probe_loc[:80]!r}")
    excerpt = (f"HTTP {base_code}\nlocation: {base_loc[:120]}\n\n"
               f"HTTP {probe_code}\nlocation: {probe_loc[:120]}")
    routed_to_admin = (300 <= probe_code < 400
                       and admin_path in (probe_loc or ""))
    routed_service = (200 <= probe_code < 300 and base_code >= 400)
    if routed_to_admin or routed_service:
        return _result(
            "confirmed",
            "routing-based SSRF: the Host header routes the request to an "
            "internal service (status/Location only, no internal body read)",
            evidence, target, f"GET {url}", excerpt,
        )
    return _result(
        "not_found",
        "the supplied internal Host did not produce a routing difference",
        evidence, target, f"GET {url}", excerpt,
    )
