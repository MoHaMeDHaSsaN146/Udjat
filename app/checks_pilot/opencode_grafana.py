"""Pilot confirmation-only check: anonymous Grafana dashboards (H1 #764731).

Staging area: not wired into CHECK_FUNCS or any live route.
Exactly one GET of the anonymous-home API; the dashboard marker key decides
the verdict. Datasource queries are never executed and no panel data is
fetched.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
MARKER = '"dashboard"'


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_grafana_anon_dashboards(finding: dict, inputs: dict,
                                  project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the Grafana root is required", "", target)
    url = base + "/api/dashboards/home"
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
        return _result("inconclusive",
                       f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                       "attempt=1", target, "GET " + url)
    request_line = capture[0].request_line if capture else ""
    excerpt = capture[0].response_excerpt if capture else ""
    if code in (401, 403):
        return _result("not_found",
                       "home API required authentication",
                       f"status={code}; auth-enforced", target, request_line, excerpt)
    if 200 <= code < 300 and MARKER in body:
        return _result(
            "confirmed",
            "anonymous home dashboard answered without authentication "
            "(marker key only; datasource queries never executed)",
            f"status={code}; marker=dashboard-key", target, request_line, excerpt)
    return _result("not_found",
                   "home API did not answer with the dashboard marker",
                   f"status={code}", target, request_line)


CHECK_GRAFANA = check_grafana_anon_dashboards
