"""Pilot confirmation-only check: OAuth authorization missing state (H1 #2688).

Staging area: not wired into CHECK_FUNCS or any live route.
One GET of the operator-supplied authorization start URL; only parameter names
in the outbound redirect decide the verdict. Codes, tokens and exchange
endpoints are never touched.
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


def check_oauth_state_parameter_missing(finding: dict, inputs: dict,
                                        project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    if not url:
        return _result("error", "authorization start url is required", "", target)
    try:
        urllib.parse.urlsplit(url)
        check_or_raise(url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    capture: list[checks.HTTPExchange] = []
    try:
        code, headers, _body = checks._http("GET", url, follow_redirects=False,
                                            capture=capture)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive",
                       f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                       "attempt=1", target, "GET " + url)
    request_line = capture[0].request_line if capture else ""
    excerpt = capture[0].response_excerpt if capture else ""
    location = ""
    for key, value in headers.items():
        if key.lower() == "location":
            location = value
            break
    if not location or code not in (301, 302, 303, 307):
        return _result("not_found",
                       "authorization start did not redirect to the provider",
                       f"status={code}; outbound=unobservable",
                       target, request_line, excerpt)
    outbound = urllib.parse.urlsplit(location)
    params = {chunk.split("=", 1)[0].lower()
              for chunk in outbound.query.split("&") if chunk}
    has_client = "client_id" in params
    has_redirect = "redirect_uri" in params
    has_state = "state" in params or "nonce" in params
    if has_client and has_redirect and not has_state:
        return _result(
            "confirmed",
            "outbound authorization address carried no state or nonce "
            "(parameter names only; values are never recorded)",
            "params=client_id+redirect_uri-no-state",
            target, request_line, excerpt)
    return _result("not_found",
                   "outbound authorization address carries a state or nonce",
                   f"params={'state-present' if has_state else 'incomplete'}",
                   target, request_line, excerpt)


CHECK_OAUTH_STATE = check_oauth_state_parameter_missing
