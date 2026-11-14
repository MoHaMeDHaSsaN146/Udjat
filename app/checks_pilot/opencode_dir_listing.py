"""Pilot confirmation-only check: directory listing exposure (H1 #1948562).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two requests; confirmation stops at the autoindex signature. No
listed file is ever fetched, and file names are not stored.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
SIGNATURES = ("Index of /", "Parent Directory", "Directory listing for",
              "<title>Index of")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_directory_listing(finding: dict, inputs: dict,
                            project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip()
    if not base:
        return _result("error", "url of the directory path is required", "", target)
    try:
        urllib.parse.urlsplit(base)
        check_or_raise(base, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    paths = [base, base + "/"] if not base.endswith("/") else [base]
    for index, url in enumerate(paths[:REQUEST_CAP], 1):
        capture: list[checks.HTTPExchange] = []
        try:
            code, _hdrs, body = checks._http("GET", url, follow_redirects=False,
                                             capture=capture)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive",
                           f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                           f"attempt={index}", target, "GET " + url)
        request_line = capture[0].request_line if capture else "GET " + url
        signature = next((s for s in SIGNATURES if s in body), "")
        if 200 <= code < 300 and signature:
            return _result(
                "confirmed",
                "autoindex page served for the directory (signature matched) - "
                "no index guard present; listing contents are never fetched "
                "or stored",
                f"status={code}; signature={signature!r}; files_fetched=none",
                target, request_line)
        if 200 <= code < 300:
            return _result("not_found",
                           "directory serves content with no autoindex marker",
                           f"status={code}; signature=absent", target, request_line)
    return _result("not_found",
                   "directory path never answered with 200 under any variant",
                   f"statuses_refused=true", target, request_line)


CHECK_DIR_LISTING = check_directory_listing
