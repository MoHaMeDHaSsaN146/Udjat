"""Pilot confirmation-only check: unused API endpoint with a write method."""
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


def check_api_unused_endpoint(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    product_id = str(inputs.get("product_id") or "1").strip()
    template = (inputs.get("path")
                or "/api/products/{id}/price").strip()
    path = template.replace("{id}", product_id)
    url = _endpoint(base, path)
    try:
        opt_code, opt_headers, _body = checks._http(
            "OPTIONS", url, follow_redirects=False)
        get_code, get_headers, _body = checks._http(
            "GET", url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    opt_allow = opt_headers.get("allow") or ""
    get_allow = get_headers.get("allow") or ""
    allowed = ", ".join(part for part in (opt_allow, get_allow) if part)
    methods = sorted({m.strip().upper() for m in allowed.split(",") if m.strip()})
    reachable = any(200 <= code < 500 for code in (opt_code, get_code))
    evidence = (f"options={opt_code}/{opt_allow[:80]!r}; "
                f"get={get_code}/{get_allow[:80]!r}; methods={methods}; "
                f"reachable={reachable}")
    excerpt = (f"OPTIONS -> {opt_code}, Allow: {opt_allow[:120]}\n"
               f"GET -> {get_code}, Allow: {get_allow[:120]}")
    if reachable and "PATCH" in methods:
        return _result(
            "confirmed",
            "an unused product-price API endpoint exists and advertises PATCH; "
            "no PATCH request was sent and no price or order was changed",
            evidence, target, f"OPTIONS {url}", excerpt,
        )
    return _result(
        "not_found",
        "no reachable unused endpoint advertising a write method was found",
        evidence, target, f"OPTIONS {url}", excerpt,
    )
