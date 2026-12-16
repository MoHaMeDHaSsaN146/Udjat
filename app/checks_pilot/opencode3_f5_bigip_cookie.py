"""Pilot confirmation-only check: F5 BIG-IP cookie disclosure (H1 #330716).

Staging area: not wired into CHECK_FUNCS or any live route.
One GET of /; the response markers decide the verdict.
Header names only; header/cookie values are never captured.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
PATH_SUFFIX = "/"

MARKERS = ()


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_f5_bigip_cookie_disclosure(finding: dict, inputs: dict,
                 project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the host root is required", "", target)
    url = base + PATH_SUFFIX
    try:
        urllib.parse.urlsplit(url)
        check_or_raise(url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    capture: list[checks.HTTPExchange] = []
    try:
        code, hdrs, body = checks._http("GET", url, follow_redirects=False,
                                        capture=capture)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive",
                       f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                       "attempt=1", target, "GET " + url)
    request_line = capture[0].request_line if capture else ""
    excerpt = capture[0].response_excerpt if capture else ""
    if code in (401, 403):
        return _result("not_found",
                       "endpoint secured behind authentication",
                       f"status={code}; auth-enforced", target, request_line, excerpt)
    matched = sorted(k for k in (hdrs or {})
                     if "bigipserver" in str((hdrs or {})[k]).lower()
                     or "bigipserver" in str(k).lower())
    if 200 <= code < 300 and matched:
        return _result(
            "confirmed",
            "cookie-name only; cookie values never captured",
            f"status={{code}}; header_names={{sorted(matched)}} (BIGip match)",
            target, request_line, excerpt)
    return _result("not_found",
                   "no marker match on the served response",
                   f"status={code}", target, request_line)


CHECK_F5_BIGIP_COOKIE_DISCLOSURE = check_f5_bigip_cookie_disclosure
