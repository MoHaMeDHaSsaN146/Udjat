"""Pilot confirmation-only check: Swagger UI exposure (H1 #1736466).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two GET requests with no parameters appended; the UI marker text
decides the verdict. No definition-loading parameter is ever sent and no API
operation is ever executed.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
MARKERS = ("swagger", "openapi")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_swagger_ui_exposed(finding: dict, inputs: dict,
                             project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the host root or docs path is required",
                       "", target)
    paths = [base + "/swagger-ui.html", base + "/api-docs"]
    try:
        for path in paths:
            urllib.parse.urlsplit(path)
            check_or_raise(path, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    seen_status = None
    request_line = ""
    excerpt = ""
    for index, url in enumerate(paths[:REQUEST_CAP], 1):
        capture: list[checks.HTTPExchange] = []
        try:
            code, _hdrs, body = checks._http("GET", url, follow_redirects=False,
                                             capture=capture)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive",
                           f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                           f"attempt={index}", target, "GET " + url)
        if capture:
            request_line = capture[0].request_line
            excerpt = capture[0].response_excerpt
        seen_status = code
        if code in (401, 403):
            return _result("not_found",
                           "documentation path refused the anonymous request",
                           f"status={code}; auth-enforced", target, request_line, excerpt)
        if 200 <= code < 300 and any(marker in body.lower() for marker in MARKERS):
            matched = sorted(m for m in MARKERS if m in body.lower())
            return _result(
                "confirmed",
                "documentation UI rendered for an unauthenticated visitor "
                "(marker text only; no definition-loading parameter sent)",
                f"status={code}; markers={matched}", target, request_line, excerpt)
    return _result("not_found",
                   "no documentation UI rendered",
                   f"statuses_handled; last={seen_status}", target, request_line)


CHECK_SWAGGER = check_swagger_ui_exposed
