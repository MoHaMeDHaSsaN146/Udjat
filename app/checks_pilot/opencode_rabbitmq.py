"""Pilot confirmation-only check: RabbitMQ management API (H1 #753602).

Staging area: not wired into CHECK_FUNCS or any live route.
Exactly one GET of /api/overview; the version key markers decide the verdict.
Queue, exchange and message listings are never requested.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
MARKERS = ('"management_version"', '"rabbitmq_version"')


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_rabbitmq_management_reachable(finding: dict, inputs: dict,
                                        project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "management API root URL is required", "", target)
    url = base + "/api/overview"
    try:
        urllib.parse.urlsplit(url)
        check_or_raise(url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    capture: list[checks.HTTPExchange] = []
    try:
        code, _hdrs, body = checks._http("GET", url, follow_redirects=False,
                                         capture=capture)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive",
                       f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                       "attempt=1", target, "GET " + url)
    request_line = capture[0].request_line if capture else ""
    excerpt = capture[0].response_excerpt if capture else ""
    if code in (401, 403):
        return _result("not_found",
                       "overview endpoint required authentication",
                       f"status={code}; auth-enforced", target, request_line, excerpt)
    if 200 <= code < 300 and any(marker in body for marker in MARKERS):
        return _result(
            "confirmed",
            "management overview answered without authentication "
            "(version key names only; queue data is never listed)",
            f"status={code}; markers={sorted(m for m in MARKERS if m in body)}",
            target, request_line, excerpt)
    return _result("not_found",
                   "overview endpoint did not answer with the marker keys",
                   f"status={code}", target, request_line)


CHECK_RABBITMQ = check_rabbitmq_management_reachable
