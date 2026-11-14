"""Pilot confirmation-only check: HTTP methods allow disclosure (H1 #8242).

Staging area: not wired into CHECK_FUNCS or any live route.
Exactly one OPTIONS request; the Allow-style headers decide the verdict. No
state-changing method (PUT, DELETE, TRACE) is ever attempted and no request
body is ever sent.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_http_methods_allow_disclosure(finding: dict, inputs: dict,
                                        project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    if not url:
        return _result("error", "root url is required", "", target)
    try:
        urllib.parse.urlsplit(url)
        check_or_raise(url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    capture: list[checks.HTTPExchange] = []
    try:
        code, headers, _body = checks._http("OPTIONS", url, follow_redirects=False,
                                            capture=capture)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive",
                       f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                       "attempt=1", target, "OPTIONS " + url)
    request_line = capture[0].request_line if capture else ""
    excerpt = capture[0].response_excerpt if capture else ""
    allow = []
    for key, value in headers.items():
        lowered = key.lower()
        if lowered in ("allow", "access-control-allow-methods"):
            allow.append(value.strip())
    if allow:
        return _result(
            "confirmed",
            "reply carried an explicit method list "
            "(header tokens only; no state-changing request attempted)",
            f"status={code}; headers={allow}", target, request_line, excerpt)
    return _result("not_found",
                   "no method-list header answered the OPTIONS probe",
                   f"status={code}; headers=none", target, request_line)


CHECK_METHODS_ALLOW = check_http_methods_allow_disclosure
