"""Pilot confirmation-only check: mass assignment in a checkout API."""
from __future__ import annotations

import json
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


def _endpoint(base: str, path: str) -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def _discount_error(body: str) -> bool:
    low = body.lower()
    return "discount" in low and any(
        word in low for word in ("invalid", "must be", "not a number",
                                 "could not convert", "error"))


def check_api_mass_assignment(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    cookie = (inputs.get("cookie") or "").strip()
    if not cookie:
        return _result("error", "missing cookie for an authenticated checkout",
                       "", target)
    path = (inputs.get("path") or "/api/checkout").strip()
    url = _endpoint(base, path)
    headers = {"Content-Type": "application/json", "Cookie": cookie}
    baseline = json.dumps({"chosen_products": []}).encode()
    injected = json.dumps({"chosen_discount": "x",
                           "chosen_products": []}).encode()
    try:
        get_code, _headers, get_body = checks._http(
            "GET", url, headers={"Cookie": cookie}, follow_redirects=False)
        base_code, _headers, base_body = checks._http(
            "POST", url, headers=headers, body=baseline,
            follow_redirects=False)
        inj_code, _headers, inj_body = checks._http(
            "POST", url, headers=headers, body=injected,
            follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    exposed = get_code == 200 and "chosen_discount" in get_body.lower()
    injected_error = _discount_error(inj_body)
    baseline_error = _discount_error(base_body)
    evidence = (f"get={get_code}; field-exposed={exposed}; "
                f"baseline={base_code}/discount-error={baseline_error}; "
                f"injected={inj_code}/discount-error={injected_error}; "
                f"no-discount-used=True")
    excerpt = (f"GET -> {get_code}, field-exposed={exposed}\n"
               f"baseline POST -> {base_code}, discount-error={baseline_error}\n"
               f"invalid POST -> {inj_code}, discount-error={injected_error}")
    if exposed and inj_code < 500 and injected_error and not baseline_error:
        return _result(
            "confirmed",
            "the checkout API exposes chosen_discount and binds an invalid "
            "value to that hidden field; no numeric discount was used and no "
            "order was placed",
            evidence, target, f"POST {url}", excerpt,
        )
    return _result(
        "not_found",
        "the hidden discount field was not shown to be mass-assignable",
        evidence, target, f"POST {url}", excerpt,
    )
