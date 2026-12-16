"""Pilot confirmation-only check: HTTP parameter pollution (H1 #298265).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two GET requests with harmless canary strings: a baseline
reflection and one `;`-separated duplicate. No functional or state-changing
parameter is ever exercised.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
CANARY_A = "canaryA"
CANARY_B = "canaryB"
PARAM = "param"


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def _with_param(url: str, query: str) -> str:
    parts = urllib.parse.urlsplit(url)
    new_query = (parts.query + "&" + query) if parts.query else query
    return urllib.parse.urlunsplit(parts._replace(query=new_query))


def check_http_parameter_pollution(finding: dict, inputs: dict,
                                   project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    if not url:
        return _result("error", "reflective url with a parameter is required", "", target)
    probe_urls = [_with_param(url, f"{PARAM}={CANARY_A}"),
                  _with_param(url, f"{PARAM}={CANARY_A};{CANARY_B}")]
    try:
        for probe in probe_urls:
            urllib.parse.urlsplit(probe)
            check_or_raise(probe, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    bodies = []
    request_line = ""
    excerpt = ""
    for index, probe in enumerate(probe_urls[:REQUEST_CAP], 1):
        capture: list[checks.HTTPExchange] = []
        try:
            code, _hdrs, body = checks._http("GET", probe, follow_redirects=False,
                                             capture=capture)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive",
                           f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                           f"attempt={index}", target, "GET " + probe)
        if capture:
            request_line = capture[0].request_line
            excerpt = capture[0].response_excerpt
        bodies.append(body)
    baseline, polluted = bodies
    if CANARY_A not in baseline:
        return _result("not_found",
                       "baseline canary did not reflect; nothing to differentiate",
                       "reflection=absent", target, request_line, excerpt)
    if CANARY_B in polluted and CANARY_A not in polluted:
        return _result(
            "confirmed",
            "duplicate parameter separator changed the parsed value "
            "(canary strings only, no functional parameter touched)",
            "reflected=canaryB-only; baseline=value-and-separator-aware",
            target, request_line, excerpt)
    if CANARY_A in polluted and CANARY_B not in polluted and ";" in polluted:
        return _result("not_found",
                       "separator respected literally; no parser divergence",
                       "reflected=raw-pair", target, request_line, excerpt)
    return _result("not_found",
                   "reflection did not change between baseline and duplicate",
                   "reflection=unchanged", target, request_line, excerpt)


CHECK_HPP = check_http_parameter_pollution
