"""Pilot confirmation-only check: exposed API documentation."""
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


def check_api_doc_exposure(finding: dict, inputs: dict,
                           project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    path = (inputs.get("path") or "/api").strip()
    url = _endpoint(base, path)
    try:
        code, headers, body = checks._http(
            "GET", url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    low = body.lower()
    ctype = (headers.get("content-type") or "").lower()
    markers = [m for m in ("swagger", "openapi", '"paths"', '"users"',
                           "api documentation") if m in low]
    evidence = (f"status={code}; content-type={ctype[:60]!r}; "
                f"markers={markers}; body-bytes={len(body)}")
    excerpt = (f"HTTP {code}\ncontent-type: {ctype[:120]}\n"
               f"markers: {', '.join(markers) or 'none'}")
    if code == 200 and len(markers) >= 1 and (
            "swagger" in markers or "openapi" in markers
            or '"paths"' in markers or "api documentation" in markers):
        return _result(
            "confirmed",
            "API documentation is exposed at the API base path; no documented "
            "endpoint was called and no user was modified",
            evidence, target, f"GET {url}", excerpt,
        )
    return _result(
        "not_found",
        "no API documentation markers were found at the API base path",
        evidence, target, f"GET {url}", excerpt,
    )
