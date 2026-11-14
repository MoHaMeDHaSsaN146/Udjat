"""CVE-2023-23752 Joomla webservice access check — confirmation only.

Pilot module: NOT wired into CHECK_FUNCS or any route.

Proves: the configuration webservice answers an unauthenticated JSON:API
request, i.e. the access check is missing.

Deliberately does NOT: read, store or return the response body. A 200 on this
route carries database credentials, so the check stops at reachability and
content type — the documented reachability-not-content boundary.
"""
from __future__ import annotations

from dataclasses import replace

PRIMARY = "/api/index.php/v1/config/application?public=true"
FALLBACK = "/api/v1/config/application?public=true"
DENIED = (401, 403, 404)


def _checks():
    from app import checks
    return checks


def _result(finding: dict, verdict: str, summary: str, exchanges, evidence: str = ""):
    c = _checks()
    tail = exchanges[-1] if exchanges else None
    return replace(
        c.CheckResult(verdict, summary, evidence, finding["hostname"], c._now()),
        request_line=tail.request_line if tail else "",
        response_excerpt=tail.response_excerpt if tail else "")


def check_joomla_api_access(finding: dict, inputs: dict, project):
    c = _checks()
    base = (inputs.get("url") or f"https://{finding['hostname']}/").strip()
    try:
        c._checked_host(base, project, finding["hostname"])
    except PermissionError as exc:
        return c.CheckResult("error", f"scope refusal: {exc}", "",
                             finding["hostname"], c._now())
    except ValueError as exc:
        return c.CheckResult("error", f"bad URL: {exc}", "",
                             finding["hostname"], c._now())

    root = base.rstrip("/")
    exchanges: list = []
    try:
        primary, primary_hdrs, _ = c._http("GET", root + PRIMARY,
                                           follow_redirects=False,
                                           capture=exchanges)
        fallback, fallback_hdrs, _ = (None, {}, {})
        if primary in DENIED:
            fallback, fallback_hdrs, _ = c._http("GET", root + FALLBACK,
                                                 follow_redirects=False,
                                                 capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result(finding, "error", f"request failed: {exc}", exchanges)

    def is_json(headers: dict) -> bool:
        return "json" in (headers.get("content-type", "") or "").lower()

    tried = [(PRIMARY, primary, primary_hdrs)]
    if fallback is not None:
        tried.append((FALLBACK, fallback, fallback_hdrs))
    evidence = "; ".join(f"{path} -> {code} "
                         f"(content-type {hdrs.get('content-type', 'none')})"
                         for path, code, hdrs in tried)
    evidence += " (statuses and headers only, body never read)"

    for path, code, hdrs in tried:
        if code == 200 and is_json(hdrs):
            return _result(finding, "confirmed",
                           f"{path} answered unauthenticated JSON:API — the "
                           "access check is missing (content deliberately not read)",
                           exchanges, evidence)
    if all(code in DENIED for _, code, _ in tried):
        return _result(finding, "not_found",
                       "configuration endpoint denied or absent — access check "
                       "in place or webservice disabled",
                       exchanges, evidence)
    return _result(finding, "inconclusive",
                   "the endpoint answered without a JSON:API content type — a "
                   "routing error or a front-end page, not proof either way",
                   exchanges, evidence)
