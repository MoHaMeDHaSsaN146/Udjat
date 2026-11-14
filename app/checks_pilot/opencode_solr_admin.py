"""Pilot confirmation-only check: Apache Solr admin panel (H1 #822002).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two GET requests; the admin UI marker text decides the verdict.
Config, cores and handler listings are never requested and nothing is
submitted.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
MARKERS = ("Solr Admin", "solr")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_solr_admin_panel_reachable(finding: dict, inputs: dict,
                                     project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the Solr root is required", "", target)
    paths = [base + "/solr/", base + "/solr/admin/"]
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
        body_lower = ("Solr Admin", "solr")
        if code in (401, 403):
            return _result("not_found",
                           "admin panel required authentication",
                           f"status={code}; auth-enforced", target, request_line, excerpt)
        if 200 <= code < 300 and "Solr Admin" in body:
            return _result(
                "confirmed",
                "admin UI rendered for an unauthenticated visitor "
                "(marker text only; no config or core data fetched)",
                f"status={code}; markers={sorted(m for m in body_lower if m in body)}",
                target, request_line, excerpt)
    return _result("not_found",
                   "no admin UI rendered",
                   f"statuses_handled; last={seen_status}", target, request_line)


CHECK_SOLR_ADMIN = check_solr_admin_panel_reachable
