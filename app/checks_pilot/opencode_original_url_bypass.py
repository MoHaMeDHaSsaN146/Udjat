"""Pilot confirmation-only check: X-Original-Url / X-Rewrite-Url ACL bypass (H1 #737323).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to three requests: 403 baseline plus two header variants. The verdict
cites status codes and header names only; no protected content is stored.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 3
VARIANTS = ("X-Original-Url", "X-Rewrite-Url")


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_original_url_acl_bypass(finding: dict, inputs: dict,
                                  project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    if not url:
        return _result("error", "url of the refused path is required", "", target)
    try:
        parts = urllib.parse.urlsplit(url)
        check_or_raise(url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    path = parts.path or "/"
    baseline = None
    tried = 0
    request_line = ""
    for index, (name, headers) in enumerate(
            ((None, None), (VARIANTS[0], {VARIANTS[0]: path}),
             (VARIANTS[1], {VARIANTS[1]: path})), 1):
        if index > 1 and baseline != 403:
            break
        tried = index
        capture: list[checks.HTTPExchange] = []
        try:
            code, _hdrs, _body = checks._http("GET", url, headers=headers,
                                              follow_redirects=False, capture=capture)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive",
                           f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                           f"attempt={index}", target, "GET " + url)
        request_line = capture[0].request_line if capture else "GET " + url
        if index == 1:
            baseline = code
            continue
        if 200 <= code < 300:
            return _result(
                "confirmed",
                f"403 baseline flips to 200 with {name} - front tier authorizes "
                "a different normalized path than the back tier serves",
                f"baseline={baseline}; header={name}; statuses={baseline},{code}",
                target, request_line)
    if baseline != 403:
        return _result("not_found",
                       "baseline was not a 403 refusal - nothing to bypass here",
                       f"statuses={baseline}", target, request_line)
    return _result("not_found",
                   "neither header variant lifted the refusal",
                   f"variants_tried={tried - 1}", target, request_line)


CHECK_ORIGINAL_URL_BYPASS = check_original_url_acl_bypass
