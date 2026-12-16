"""Pilot confirmation-only check: web cache deception via path confusion (H1 #1271944).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to three requests with the operator's own test-account session;
confirmation stops at a boolean marker-presence plus cache headers. The
marker value and the response body are never stored.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 3


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def _cache_view(headers: dict[str, str]) -> dict[str, str]:
    return {
        "x-cache": (headers.get("x-cache") or "").strip(),
        "age": (headers.get("age") or "").strip(),
        "cache-control": (headers.get("cache-control") or "").strip(),
    }


def _cache_signal(view: dict[str, str]) -> str:
    cc = (view.get("cache-control") or "").lower()
    if any(token in cc for token in ("max-age", "s-maxage", "public")):
        return "cache-control"
    if (view.get("x-cache") or "").strip():
        return "x-cache"
    if (view.get("age") or "").strip():
        return "age"
    return ""


def check_web_cache_deception_marker(finding: dict, inputs: dict,
                                     project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    marker = (inputs.get("marker") or "").strip()
    if not url:
        return _result("error", "url of the private page is required", "", target)
    if not marker:
        return _result(
            "error",
            "marker is required: one string from YOUR OWN test-account page "
            "(its value never enters evidence)",
            "", target)
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("URL must be absolute http(s)")
        check_or_raise(url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    extension = (inputs.get("extension") or ".css").strip()
    variants = (url.rstrip("/") + extension,
                url.rstrip("/") + "/" + extension)
    headers = {}
    cookie = (inputs.get("cookie") or "").strip()
    if cookie:
        headers["Cookie"] = cookie
    tried = 0
    for index, probe in enumerate(variants, 1):
        tried = index
        capture: list[checks.HTTPExchange] = []
        try:
            code, hdrs, body = checks._http("GET", probe, headers=headers or None,
                                            follow_redirects=False, capture=capture)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive",
                           f"request failed: {exc} - rerun (bounded to {REQUEST_CAP})",
                           f"variant={index}", target, "GET " + probe)
        if 200 <= code < 300 and marker in body:
            view = _cache_view(hdrs)
            signal = _cache_signal(view)
            request_line = capture[0].request_line if capture else "GET " + probe
            excerpt = capture[0].response_excerpt if capture else ""
            if signal:
                return _result(
                    "confirmed",
                    "private page served (marker present) through a cacheable "
                    "path confusion - deception confirmed via headers only",
                    f"variant={index}; status={code}; cache_signal={signal}"
                    f"({'present' if signal == 'cache-control' else 'value-hidden'})",
                    target, request_line, excerpt[:200])
            continue
    return _result("not_found",
                   "no cacheable variant served the marker response",
                   f"variants_tried={tried}", target)


CHECK_CACHE_DECEPTION = check_web_cache_deception_marker
