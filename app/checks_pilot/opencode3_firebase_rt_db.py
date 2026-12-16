"""Pilot confirmation-only check: Firebase Realtime Database unauth REST read (H1 #736283).

Staging area: not wired into CHECK_FUNCS or any live route.
One GET of /.json; the response markers decide the verdict.
Shape/count-only inspection; returned data, names and identities are never captured.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
PATH_SUFFIX = "/.json"

MARKERS = ()


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_firebase_realtime_db_unauth(finding: dict, inputs: dict,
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
    b = body.strip()
    if 200 <= code < 300 and (b == "null" or b[:1] in ("{", "[")):
        if b == "null":
            shape = "null-literal"
        elif b[0] == "{":
            shape = "json-object"
        else:
            shape = "json-array"
        return _result(
            "confirmed",
            "response shape only; database contents never captured",
            f"status={{code}}; response_shape={{shape}}", target, request_line, excerpt)
    return _result("not_found",
                   "no marker match on the served response",
                   f"status={code}", target, request_line)


CHECK_FIREBASE_REALTIME_DB_UNAUTH = check_firebase_realtime_db_unauth
