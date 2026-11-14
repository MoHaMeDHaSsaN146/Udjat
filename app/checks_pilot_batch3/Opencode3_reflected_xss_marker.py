"""Pilot confirmation-only check: reflected HTML injection marker."""
from __future__ import annotations

import html
import urllib.parse
import uuid

from app import checks
from app.checks import CheckResult
from app.models import Project


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line,
        response_excerpt=response_excerpt[:checks.EXCERPT_CAP],
    )


def _absolute(url: str) -> str:
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must be absolute http(s)")
    return url.strip()


def check_reflected_xss_marker(finding: dict, inputs: dict,
                               project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    param = (inputs.get("param") or "search").strip()
    marker = "udjat-" + uuid.uuid4().hex[:8]
    payload = f'"><{marker}>'
    probe = checks._with_param(url, param, payload)
    try:
        code, _headers, body = checks._http(
            "GET", probe, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    raw = payload in body
    encoded_form = html.escape(payload)
    encoded = encoded_form in body
    evidence = (f"status={code}; raw-reflection={raw}; "
                f"encoded-reflection={encoded}; marker={marker!r}; "
                f"no-script-executed=True")
    excerpt = (f"HTTP {code}\nraw-reflection={raw}\n"
               f"encoded-reflection={encoded}\nmarker={marker}")
    if code == 200 and raw:
        return _result(
            "confirmed",
            "a harmless quote-plus-tag marker is reflected verbatim in the "
            "HTML response, proving unencoded reflected HTML injection; no "
            "JavaScript was sent or executed",
            evidence, target, f"GET {probe}", excerpt,
        )
    return _result(
        "not_found",
        "the raw HTML marker was not reflected unencoded",
        evidence, target, f"GET {probe}", excerpt,
    )
