"""Pilot confirmation-only check: Prometheus metrics exposure (H1 #1200583).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two GET requests; Go runtime family names are counted, metric
values and label series are never echoed.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
FAMILIES = ("go_gc_duration_seconds", "promhttp_metric_handler_requests",
            "prometheus_build_info")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_prometheus_metrics_exposed(finding: dict, inputs: dict,
                                     project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the host root is required", "", target)
    paths = [base + "/metrics"]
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
    for index, url in enumerate(paths, 1):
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
        if 200 <= code < 300 and any(family in body for family in FAMILIES):
            matched = sorted(f for f in FAMILIES if f in body)
            return _result(
                "confirmed",
                "runtime metrics published without authentication "
                "(family names only; series values are never echoed)",
                f"status={code}; families={matched}; families_count={len(matched)}",
                target, request_line, excerpt)
    return _result("not_found",
                   "no metrics rendering answered",
                   f"statuses_handled; last={seen_status}", target, request_line)


CHECK_PROMETHEUS = check_prometheus_metrics_exposed
