"""Pilot confirmation-only check: web cache deception via static extension.

Staging area: not wired into CHECK_FUNCS or any live route.
Two requests, cache metadata only; the response body is never read or stored.
"""
from __future__ import annotations

import urllib.parse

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


def _cache_view(headers: dict[str, str]) -> dict[str, str]:
    return {
        "x-cache": (headers.get("x-cache") or "").strip(),
        "cf-cache-status": (headers.get("cf-cache-status") or "").strip(),
        "age": (headers.get("age") or "").strip(),
        "cache-control": (headers.get("cache-control") or "").strip(),
    }


def _is_hit(view: dict[str, str]) -> bool:
    return any("hit" in (view.get(k) or "").lower()
               for k in ("x-cache", "cf-cache-status"))


def _cacheable(view: dict[str, str]) -> bool:
    cc = (view.get("cache-control") or "").lower()
    return any(token in cc for token in ("max-age", "s-maxage", "public"))


def check_web_cache_deception(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    segment = (inputs.get("segment") or "udjat-wcd").strip()
    extension = (inputs.get("extension") or ".js").strip()
    if not extension.startswith("."):
        extension = "." + extension
    parts = urllib.parse.urlsplit(url)
    parts = parts._replace(
        path=parts.path.rstrip("/") + "/" + segment + extension)
    probe = urllib.parse.urlunsplit(parts)
    headers = {}
    cookie = (inputs.get("cookie") or "").strip()
    if cookie:
        headers["Cookie"] = cookie
    views: list[dict[str, str]] = []
    codes: list[int] = []
    for _attempt in range(2):
        try:
            code, response_headers, _body = checks._http(
                "GET", probe, headers=headers or None, follow_redirects=False)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive", f"request failed: {exc}",
                           f"attempt={len(codes) + 1}", target,
                           f"GET {probe}")
        codes.append(code)
        views.append(_cache_view(response_headers))
    evidence = (f"first={codes[0]} {views[0]}; second={codes[1]} {views[1]}")
    excerpt = (f"HTTP {codes[0]}\n" +
               "\n".join(f"{k}: {v}" for k, v in views[0].items()) +
               f"\n\nHTTP {codes[1]}\n" +
               "\n".join(f"{k}: {v}" for k, v in views[1].items()))
    if not (200 <= codes[0] < 300 and 200 <= codes[1] < 300):
        return _result("inconclusive",
                       "one or both cache probes did not reach the account page",
                       evidence, target, f"GET {probe}", excerpt)
    if _is_hit(views[1]) and _cacheable(views[1]):
        return _result(
            "confirmed",
            "web cache deception: the authenticated static-extension URL is cached "
            "(cache metadata only; body not read)",
            evidence, target, f"GET {probe}", excerpt,
        )
    return _result("not_found",
                   "no cache hit for the authenticated static-extension URL",
                   evidence, target, f"GET {probe}", excerpt)
