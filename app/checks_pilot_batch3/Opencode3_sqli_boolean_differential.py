"""Pilot confirmation-only check: boolean SQL-injection differential."""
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


def check_sqli_boolean_differential(finding: dict, inputs: dict,
                                    project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    param = (inputs.get("param") or "category").strip()
    baseline = checks._with_param(url, param, "Gifts")
    true_url = checks._with_param(url, param, "Gifts' AND '1'='1")
    false_url = checks._with_param(url, param, "Gifts' AND '1'='2")
    try:
        base_code, _headers, base_body = checks._http(
            "GET", baseline, follow_redirects=False)
        true_code, _headers, true_body = checks._http(
            "GET", true_url, follow_redirects=False)
        false_code, _headers, false_body = checks._http(
            "GET", false_url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    base_len, true_len, false_len = len(base_body), len(true_body), len(false_body)
    true_same = abs(true_len - base_len) <= max(30, int(base_len * 0.01))
    false_smaller = (base_len - false_len) >= max(80, int(base_len * 0.02))
    evidence = (f"baseline={base_code}/{base_len}; true={true_code}/{true_len}; "
                f"false={false_code}/{false_len}; true-same={true_same}; "
                f"false-smaller={false_smaller}; no-data-extracted=True")
    excerpt = (f"baseline: {base_code}, bytes={base_len}\n"
               f"always-true: {true_code}, bytes={true_len}\n"
               f"always-false: {false_code}, bytes={false_len}")
    if (base_code == 200 and true_code == 200 and false_code == 200
            and base_len > 200 and true_same and false_smaller):
        return _result(
            "confirmed",
            "an always-true SQL condition matches the baseline result size "
            "while an always-false condition is materially smaller; no UNION "
            "or data extraction was used",
            evidence, target, f"GET {false_url}", excerpt,
        )
    return _result(
        "not_found",
        "the boolean SQL differential was not observed",
        evidence, target, f"GET {false_url}", excerpt,
    )
