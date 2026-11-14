"""Pilot confirmation-only check: .DS_Store file exposure (H1 #142549).

Staging area: not wired into CHECK_FUNCS or any live route.
One GET of the file; only the magic byte marker decides the verdict. Directory
entry names are counted, never echoed.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 1
MAGIC = "Bud1"


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def check_ds_store_file_exposed(finding: dict, inputs: dict,
                                project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    base = (inputs.get("url") or "").strip().rstrip("/")
    if not base:
        return _result("error", "url of the host root is required", "", target)
    url = base + "/.DS_Store"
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
    if 200 <= code < 300 and MAGIC in body[:16]:
        return _result(
            "confirmed",
            ".DS_Store served to an unauthenticated visitor "
            "(magic marker only; entry names are counted out, not reported)",
            f"status={code}; magic={MAGIC}; body_bytes={len(body)}",
            target, request_line, excerpt)
    return _result("not_found",
                   "no .DS_Store magic marker answered",
                   f"status={code}", target, request_line)


CHECK_DS_STORE = check_ds_store_file_exposed
