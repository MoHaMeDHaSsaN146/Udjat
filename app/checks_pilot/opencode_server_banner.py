"""Pilot confirmation-only check: server banner version disclosure (H1 #215372).

Staging area: not wired into CHECK_FUNCS or any live route.
One request of the operator-supplied root; the version token in the Server
header decides the verdict. Response bodies are never stored.
"""
from __future__ import annotations

import re
import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
VERSION_RE = re.compile(r"^[^\s]+/\d+")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_server_banner_version_disclosure(finding: dict, inputs: dict,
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
        code, headers, _body = checks._http("GET", url, follow_redirects=False,
                                            capture=capture)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive",
                       f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                       "attempt=1", target, "GET " + url)
    request_line = capture[0].request_line if capture else ""
    excerpt = capture[0].response_excerpt if capture else ""
    banner = ""
    for key, value in headers.items():
        if key.lower() == "server":
            banner = value
            break
    if 200 <= code < 400 and banner and VERSION_RE.match(banner.strip()):
        return _result(
            "confirmed",
            "Server header carried an explicit product version "
            "(header value only; bodies are never stored)",
            f"status={code}; server_header={banner}",
            target, request_line, excerpt)
    return _result("not_found",
                   "Server header absent or masked to a generic token",
                   f"status={code}; server_header={banner or 'absent'}",
                   target, request_line)


CHECK_SERVER_BANNER = check_server_banner_version_disclosure
