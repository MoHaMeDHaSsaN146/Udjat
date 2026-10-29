"""Pilot confirmation-only check: password reset user enumeration (H1 #806151).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two POSTs: one synthetic non-existent address plus the operator's
OWN test-account address. Only the message-shape differential is evaluated;
rate-limited wording is reported as not_found.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
SYNTHETIC = "reject-me@invalid.example"
RATE_MARKERS = ("rate limit", "too many", "try again later")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_password_reset_user_enum(finding: dict, inputs: dict,
                                   project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    field = (inputs.get("field") or "email").strip()
    test_email = (inputs.get("test_email") or "").strip()
    if not url or not test_email:
        return _result(
            "error",
            "url and test_email (the operator's OWN test account) are required",
            "", target)
    try:
        urllib.parse.urlsplit(url)
        check_or_raise(url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    heads: list[str] = []
    statuses: list[int] = []
    request_line = ""
    excerpt = ""
    for index, address in enumerate((SYNTHETIC, test_email), 1):
        capture: list[checks.HTTPExchange] = []
        payload = urllib.parse.urlencode({field: address}).encode()
        try:
            code, _hdrs, body = checks._http(
                "POST", url, body=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                follow_redirects=False, capture=capture)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive",
                           f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                           f"post={index}", target)
        statuses.append(code)
        head = next((line for line in body.splitlines() if line.strip()), "")
        if capture:
            request_line = capture[0].request_line
            excerpt = capture[0].response_excerpt
        heads.append(head.replace(address, "<address-masked>"))
    if all(_rate_limited(h) or code == 429 for code, h in zip(statuses, heads)):
        return _result("not_found",
                       "reset endpoint rate-limited the probe - no verdict yet",
                       f"statuses={statuses}", target, request_line)
    if statuses != [200, 200] and not all(200 <= c < 300 for c in statuses):
        return _result("inconclusive",
                       "reset POSTs were not both accepted - rerun",
                       f"statuses={statuses}", target, request_line)
    if heads[0] != heads[1]:
        return _result(
            "confirmed",
            "reset responses differ by account existence - message wording is "
            "an enumeration oracle",
            f"statuses={statuses}; messages_differ=true; "
            f"head_synthetic={heads[0][:100]}; head_test={heads[1][:100]}",
            target, request_line, excerpt)
    return _result("not_found",
                   "reset wording is identical for both addresses",
                   f"statuses={statuses}; messages_differ=false",
                   target, request_line)


def _rate_limited(head: str) -> bool:
    low = head.lower()
    return any(marker in low for marker in RATE_MARKERS)


CHECK_USER_ENUM_RESET = check_password_reset_user_enum
