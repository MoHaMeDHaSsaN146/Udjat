"""Pilot confirmation-only check: S3 bucket public listing (H1 #778931).

Staging area: not wired into CHECK_FUNCS or any live route.
Exactly one GET of the operator-supplied bucket URL; the XML root marker and
the count of <Key> entries decide the verdict. Object contents are never
downloaded and key names are never echoed.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
ROOT_MARKER = "ListBucketResult"
KEY_TAG = "<Key>"


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_s3_bucket_listing(finding: dict, inputs: dict,
                            project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    if not url:
        return _result("error", "bucket URL is required", "", target)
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
                       "bucket refused the anonymous request",
                       f"status={code}; auth-enforced", target, request_line, excerpt)
    if code in (404,):
        return _result("not_found",
                       "bucket not found or listing suppressed",
                       f"status={code}", target, request_line, excerpt)
    if 200 <= code < 300 and ROOT_MARKER in body:
        keys_count = body.count(KEY_TAG)
        return _result(
            "confirmed",
            "bucket answered with a public listing document "
            "(root marker and entry count only; object bodies never fetched)",
            f"status={code}; root_marker={ROOT_MARKER}; keys_count={keys_count}",
            target, request_line, excerpt)
    return _result("not_found",
                   "bucket did not answer with a listing document",
                   f"status={code}", target, request_line)


CHECK_S3_LISTING = check_s3_bucket_listing
