"""Pilot confirmation-only check: Docker registry v2 anonymous (H1 #179103).

Staging area: not wired into CHECK_FUNCS or any live route.
Exactly one GET of the /v2/ base endpoint; the registry marker header decides
the verdict. Catalog and manifests are never listed and no layer is ever
downloaded.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
MARKER_HEADER = "docker-distribution-api-version"
MARKER_VALUE = "registry/2.0"


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_docker_registry_v2_anonymous(finding: dict, inputs: dict,
                                       project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "registry root url is required", "", target)
    url = base + "/v2/"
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
    marker = ""
    for key, value in headers.items():
        if key.lower() == MARKER_HEADER:
            marker = value
            break
    if code in (401, 403):
        return _result("not_found",
                       "registry v2 base required authentication",
                       f"status={code}; auth-enforced", target, request_line, excerpt)
    if 200 <= code < 300 and marker.lower() == MARKER_VALUE:
        return _result(
            "confirmed",
            "registry v2 base answered anonymously "
            "(marker header only; catalog and manifests never requested)",
            f"status={code}; marker_header={marker}",
            target, request_line, excerpt)
    return _result("not_found",
                   "registry v2 base did not answer anonymously",
                   f"status={code}; marker_header={'present' if marker else 'absent'}",
                   target, request_line)


CHECK_DOCKER_REGISTRY = check_docker_registry_v2_anonymous
