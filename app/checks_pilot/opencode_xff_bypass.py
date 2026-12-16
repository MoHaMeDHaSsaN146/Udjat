"""Pilot confirmation-only check: X-Forwarded-For internal access bypass (H1 #1011767).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two requests: status 403 baseline versus status 200 with a
forwarded-for claim. Response bodies are ignored entirely.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
CLAIM = "127.0.0.1"


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_xff_internal_bypass(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    if not url:
        return _result("error", "url of the protected path is required", "", target)
    try:
        urllib.parse.urlsplit(url)
        check_or_raise(url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    statuses: list[int] = []
    bypass_headers: list[str] = []
    for index, headers in enumerate((None, {"X-Forwarded-For": CLAIM}), 1):
        capture: list[checks.HTTPExchange] = []
        try:
            code, hdrs, _body = checks._http("GET", url, headers=headers,
                                             follow_redirects=False, capture=capture)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive",
                           f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                           f"attempt={index}", target, "GET " + url)
        statuses.append(code)
        if index == 2:
            named = [name for name, value in hdrs.items()
                     if any(token in name for token in
                            ("internal", "forwarded", "client-ip"))]
            bypass_headers = sorted(named)
            request_line = (capture[0].request_line if capture else "GET " + url)
    baseline, bypass = statuses
    if baseline == 403 and 200 <= bypass < 300:
        return _result(
            "confirmed",
            "403 baseline flips to 200 under the forwarded-for claim - edge "
            "middleware trusts the header for access control (status-only "
            "verdict; no body stored)",
            f"statuses={statuses}; note_headers={bypass_headers}",
            target, "GET " + url)
    if baseline == 403 and bypass >= 400:
        return _result("not_found",
                       "forwarded-for claim did not lift the refusal",
                       f"statuses={statuses}", target)
    return _result("not_found",
                   "baseline was not a 403 refusal - nothing to bypass here "
                   "(status differential has no meaning)",
                   f"statuses={statuses}", target)


CHECK_XFF_BYPASS = check_xff_internal_bypass
