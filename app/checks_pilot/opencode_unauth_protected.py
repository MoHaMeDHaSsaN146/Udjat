"""Pilot confirmation-only check: unauthenticated protected endpoint reachability (H1 #992618).

Staging area: not wired into CHECK_FUNCS or any live route.
One anonymous GET; the verdict is a guard-miss determination from status,
redirect target, and login-form markers only. No user data is read, stored,
modulated, or exported, and no record identifiers are substituted.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

AUTH_HINTS = ("login", "signin", "sign-in", "auth")
LOGIN_FORM_MARKERS = ('type="password"', 'type="Password"', "name=password",
                      "name=\"password\"")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_unauth_protected_reachable(finding: dict, inputs: dict,
                                     project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    if not url:
        return _result("error",
                       "url of the path the finding marks as session-protected "
                       "is required (operator must have verified the "
                       "sensitivity first)",
                       "", target)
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
        return _result("inconclusive", f"request failed: {exc} - rerun",
                       "", target, "GET " + url)
    request_line = capture[0].request_line if capture else "GET " + url
    location = (hdrs.get("location") or "").lower()
    auth_redirect = (300 <= code < 400
                     and any(hint in location for hint in AUTH_HINTS))
    login_form = any(marker in body for marker in LOGIN_FORM_MARKERS)
    evidence = (f"status={code}; auth_redirect={auth_redirect}; "
                f"login_form={login_form}; data_harvested=none")
    if 200 <= code < 300 and not auth_redirect and not login_form:
        return _result(
            "confirmed",
            "session-protected path answered an anonymous request with real "
            "content rather than an auth flow - guard miss confirmed "
            "(reachability only; response body is never stored)",
            evidence, target, request_line)
    if code in (401, 403) or auth_redirect or login_form:
        return _result("not_found",
                       "guard held: refusal, auth redirect, or login form",
                       evidence, target, request_line)
    return _result("inconclusive",
                   "unexpected response shape - rerun or verify by hand",
                   evidence, target, request_line)


CHECK_UNAUTH_PROTECTED = check_unauth_protected_reachable
