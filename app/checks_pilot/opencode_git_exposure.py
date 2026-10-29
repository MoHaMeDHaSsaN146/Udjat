"""Pilot confirmation-only check: exposed .git configuration (H1 #248693).

Staging area: not wired into CHECK_FUNCS or any live route.
One metadata read of /.git/config; confirmation stops at the config-section
marker. Object storage enumeration and repository reconstruction are never
attempted.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

MARKERS = ("repositoryformatversion", "[core]")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_git_config_exposure(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the host root is required", "", target)
    url = base + "/.git/config"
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
        return _result("inconclusive", f"request failed: {exc} - rerun",
                       "", target, "GET " + url)
    request_line = capture[0].request_line if capture else "GET " + url
    matched = next((m for m in MARKERS if m in body), "")
    if 200 <= code < 300 and matched:
        return _result(
            "confirmed",
            ".git/config is served publicly (config-section marker matched) - "
            "repository metadata is anonymously reachable; detection stops at "
            "this metadata read",
            f"status={code}; marker={matched!r}; objects_enumerated=never",
            target, request_line)
    return _result("not_found",
                   ".git/config is not served with a config-section marker",
                   f"status={code}; marker=absent", target, request_line)


CHECK_GIT_EXPOSURE = check_git_config_exposure
