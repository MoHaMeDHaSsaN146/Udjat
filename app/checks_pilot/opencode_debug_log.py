"""Pilot confirmation-only check: exposed debug.log file (H1 #775504).

Staging area: not wired into CHECK_FUNCS or any live route.
One GET of the file; log-severity prefix markers decide the verdict, and their
counts are quoted. Line text itself is never reported.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
PREFIXES = ("ERROR", "WARNING", "DEBUG", "Stack trace")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_exposed_debug_log_file(finding: dict, inputs: dict,
                                 project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the host root is required", "", target)
    url = base + "/debug.log"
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
    if 200 <= code < 300:
        counts = {prefix: body.count(prefix) for prefix in PREFIXES}
        hit = sorted(p for p, count in counts.items() if count)
        if hit:
            return _result(
                "confirmed",
                "debug log file served to an unauthenticated visitor "
                "(prefix markers and counts only; line text never reported)",
                f"status={code}; markers={hit}; counts={{{', '.join(f'{p}={counts[p]}' for p in hit)}}}",
                target, request_line, excerpt)
    return _result("not_found",
                   "no log-severity markers answered",
                   f"status={code}", target, request_line)


CHECK_DEBUG_LOG = check_exposed_debug_log_file
