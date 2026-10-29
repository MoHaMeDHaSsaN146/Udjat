"""Pilot confirmation-only check: Spring Boot Actuator exposure (H1 #1662474).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to three requests: one (optionally two) mapping GET plus a HEAD; the
mapping JSON key names decide the verdict. Heap dumps or env values are never
downloaded.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 3
LINK_KEYS = ('"env"', '"heapdump"', '"mappings"', '"beans"', '"loggers"',
             '"health"', '"refresh"')


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_spring_actuator_exposure(finding: dict, inputs: dict,
                                   project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the host root is required", "", target)
    try:
        urllib.parse.urlsplit(base)
        check_or_raise(base + "/actuator", project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    paths = [base + "/actuator", base + "/actuator/"]
    mapping_status = None
    request_line = ""
    excerpt = ""
    for index, url in enumerate(paths[:2], 1):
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
        if 200 <= code < 300 and "_links" in body:
            exposed = [k.strip('"') for k in LINK_KEYS if k in body]
            if not exposed:
                mapping_status = code
                continue
            reach = "none"
            env_url = base + "/actuator/env"
            try:
                head_code, _h, _b = checks._http("HEAD", env_url,
                                                 follow_redirects=False)
            except (OSError, ValueError, TimeoutError) as exc:
                head_code = None
                reach_note = f"head-request-failed: {exc}"
            else:
                reach_note = f"head-env={head_code}"
                if head_code in (200, 204):
                    reach = "reachable-head-only"
            return _result(
                "confirmed",
                "management mapping JSON answers with actuator links "
                "(names only; env content and heap dumps are never fetched)",
                f"links={sorted(exposed)}; {reach_note}",
                target, request_line, excerpt)
        mapping_status = code
    return _result("not_found",
                   "no actuator mapping JSON answered",
                   f"statuses={mapping_status}", target, request_line)


CHECK_ACTUATOR = check_spring_actuator_exposure
