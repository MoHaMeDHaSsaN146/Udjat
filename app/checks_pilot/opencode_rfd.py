"""Pilot confirmation-only check: reflected file download readiness (H1 #158505).

Staging area: not wired into CHECK_FUNCS or any live route.
One GET with a harmless canary parameter; the verdict reads only the reflected
canary and the content type. No Content-Disposition header is ever injected
and no download is ever forced.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
CANARY = "opencode-rfd-canary"


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def _media_type(headers) -> str:
    for key, value in headers.items():
        if key.lower() == "content-type":
            return value
    return ""


def check_response_file_download_json(finding: dict, inputs: dict,
                                      project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    if not url:
        return _result("error", "reflective url is required", "", target)
    parts = urllib.parse.urlsplit(url)
    query = (parts.query + "&" if parts.query else "?")
    probe = url + f"{query}name={CANARY}.json"
    try:
        urllib.parse.urlsplit(probe)
        check_or_raise(probe, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    capture: list[checks.HTTPExchange] = []
    try:
        code, headers, body = checks._http("GET", probe, follow_redirects=False,
                                           capture=capture)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive",
                       f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                       "attempt=1", target, "GET " + probe)
    request_line = capture[0].request_line if capture else ""
    excerpt = capture[0].response_excerpt if capture else ""
    media = _media_type(headers)
    reflected = CANARY in body
    if code in (401, 403):
        return _result("not_found",
                       "endpoint refused the anonymous request",
                       f"status={code}; auth-enforced", target, request_line, excerpt)
    if 200 <= code < 300 and reflected and media.split(";")[0].strip().lower() in (
            "application/json", "text/xml", "application/xml"):
        return _result(
            "confirmed",
            "reflective response with a file-download-suitable media type "
            "(canary and media type only; no header injection performed)",
            f"status={code}; content_type={media}; reflected=canary",
            target, request_line, excerpt)
    if 200 <= code < 300 and not reflected:
        return _result("not_found",
                       "canary did not reflect in the reply",
                       f"status={code}; content_type={media}; reflected=absent",
                       target, request_line, excerpt)
    return _result("not_found",
                   "reply not compatible with reflected file download",
                   f"status={code}; content_type={media}",
                   target, request_line, excerpt)


CHECK_RFD = check_response_file_download_json
