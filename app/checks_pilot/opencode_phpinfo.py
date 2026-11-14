"""Pilot confirmation-only check: phpinfo page exposure (H1 #907701).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two GET requests; only the phpinfo marker text and the version
line are quoted. Environment and server variable values are never echoed.
"""
from __future__ import annotations

import re
import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
VERSION_RE = re.compile(r"PHP Version [\w.\-]+")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_phpinfo_page_exposed(finding: dict, inputs: dict,
                               project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the host root is required", "", target)
    paths = [base + "/phpinfo.php", base + "/info.php"]
    try:
        for path in paths:
            urllib.parse.urlsplit(path)
            check_or_raise(path, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    seen_status = None
    request_line = ""
    excerpt = ""
    for index, url in enumerate(paths[:REQUEST_CAP], 1):
        capture: list[checks.HTTPExchange] = []
        try:
            code, _hdrs, body = checks._http("GET", url, follow_redirects=False,
                                             capture=capture)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive",
                           f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                           f"attempt={index}", target, "GET " + url)
        if capture:
            request_line = capture[0].request_line
            excerpt = capture[0].response_excerpt
        seen_status = code
        if 200 <= code < 300 and ("phpinfo()" in body or "PHP Version" in body):
            match = VERSION_RE.search(body)
            version = match.group(0) if match else "version-line-absent"
            return _result(
                "confirmed",
                "phpinfo() output rendered for an unauthenticated visitor "
                "(version line only; variable values are never echoed)",
                f"status={code}; {version}; body_bytes={len(body)}",
                target, request_line, excerpt)
    return _result("not_found",
                   "no phpinfo script rendered an output page",
                   f"statuses_handled; last={seen_status}", target, request_line)


CHECK_PHPINFO = check_phpinfo_page_exposed
