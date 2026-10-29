"""Pilot confirmation-only check: nginx alias off-by-slash (H1 #317201).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two GET requests: the alias stitch probe and a baseline request of
the plain alias. Only the directory-index marker decides the verdict; no file
content beyond the first marker line is stored.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
INDEX_MARKERS = ("<title>Index of", "Index of /")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_nginx_alias_off_by_slash(finding: dict, inputs: dict,
                                   project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    alias_url = (inputs.get("url") or "").strip().rstrip("/")
    if not alias_url or not urllib.parse.urlsplit(alias_url).path.strip("/"):
        return _result("error", "alias url such as https://host/static is required",
                       "", target)
    probe = alias_url + "../"
    try:
        urllib.parse.urlsplit(probe)
        check_or_raise(probe, project.project_dir)
        check_or_raise(alias_url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    probe_status = None
    request_line = ""
    excerpt = ""
    for index, url in enumerate((probe, alias_url), 1):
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
        if index == 1:
            probe_status = code
            if code in (401, 403, 404):
                return _result("not_found",
                               "stitched path refused without an index render",
                               f"status={probe_status}", target, request_line, excerpt)
            if 200 <= code < 300 and any(marker in body for marker in INDEX_MARKERS):
                return _result(
                    "confirmed",
                    "alias stitch rendered a parent directory index "
                    "(title marker only; file contents are never stored)",
                    f"status={probe_status}; marker=directory-index",
                    target, request_line, excerpt)
    return _result("not_found",
                   "stitched path did not render a directory index",
                   f"probe_status={probe_status}", target, request_line)


CHECK_NGINX_ALIAS = check_nginx_alias_off_by_slash
