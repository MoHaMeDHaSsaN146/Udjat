"""Pilot confirmation-only check: unauthenticated Elasticsearch API (H1 #2231261).

Staging area: not wired into CHECK_FUNCS or any live route.
Exactly one GET of the node root descriptor; marker keys decide the verdict.
No search, no index listing and no document body is ever fetched.
"""
from __future__ import annotations

import re
import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
MARKERS = ('"cluster_name"', '"version"')
CLUSTER_RE = re.compile(r'"cluster_name"\s*:\s*"([^"]*)"')


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_elasticsearch_unauth_api(finding: dict, inputs: dict,
                                   project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    if not url:
        return _result("error", "root URL of the node is required", "", target)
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
                       "node root refused the unauthenticated request",
                       f"status={code}; auth-enforced", target, request_line, excerpt)
    if 200 <= code < 300 and all(marker in body for marker in MARKERS):
        cluster = CLUSTER_RE.search(body)
        info = cluster.group(1) if cluster else "cluster-name-unparsed"
        return _result(
            "confirmed",
            "root descriptor answered without authentication "
            "(marker keys and cluster name only; no search or index listing)",
            f"status={code}; markers=present; cluster_name={info}",
            target, request_line, excerpt)
    return _result("not_found",
                   "root descriptor did not answer with the marker keys",
                   f"status={code}", target, request_line)


CHECK_ELASTICSEARCH = check_elasticsearch_unauth_api
