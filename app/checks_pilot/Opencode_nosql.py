"""Pilot confirmation-only check: NoSQL injection in a category filter.

Staging area: not wired into CHECK_FUNCS or any live route.
Four bounded GETs; compares error markers and body lengths, never extracts data.
"""
from __future__ import annotations

import re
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


_ERROR_RE = re.compile(
    r"(?i)(syntaxerror|mongoerror|unexpected token|referenceerror|"
    r"syntax error|unterminated string|invalid regular expression)")


def _error_marker(body: str) -> str:
    match = _ERROR_RE.search(body or "")
    return match.group(1) if match else ""


def check_nosql_injection(finding: dict, inputs: dict,
                          project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    param = (inputs.get("param") or "category").strip()
    baseline = (inputs.get("baseline") or "Gifts").strip()
    if not param:
        return _result("error", "the parameter to test is required", "", target)
    headers = {}
    cookie = (inputs.get("cookie") or "").strip()
    if cookie:
        headers["Cookie"] = cookie
    cases = [
        ("baseline", baseline),
        ("quote", baseline + "'"),
        ("false", baseline + "' && 0 && 'x"),
        ("true", baseline + "' && 1 && 'x"),
    ]
    seen: list[tuple[str, int, int, str]] = []
    for label, value in cases:
        probe = checks._with_param(url, param, value)
        try:
            code, _headers, body = checks._http(
                "GET", probe, headers=headers or None, follow_redirects=False)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive", f"request failed: {exc}",
                           f"case={label}", target, f"GET {probe}")
        seen.append((label, code, len(body or ""), _error_marker(body)))
    data = {label: (code, length, marker)
            for label, code, length, marker in seen}
    evidence = "; ".join(
        f"{label}={code}/{length}/{marker or 'no-error'}"
        for label, code, length, marker in seen
    )
    base_code, base_len, base_err = data["baseline"]
    quote_code, quote_len, quote_err = data["quote"]
    false_code, false_len, false_err = data["false"]
    true_code, true_len, true_err = data["true"]
    excerpt = (f"HTTP {base_code}\ncase=baseline len={base_len}\n\n"
               f"HTTP {quote_code}\ncase=quote len={quote_len} "
               f"error={quote_err or 'none'}")
    if quote_err and not base_err:
        return _result(
            "confirmed",
            "NoSQL injection indicator: a single quote produces a database/JS "
            "syntax-error marker (detection only, no data extracted)",
            evidence, target, f"GET {checks._with_param(url, param, baseline + chr(39))}",
            excerpt,
        )
    if (true_code == 200 and false_code == 200 and not true_err and not false_err
            and abs(true_len - base_len) <= 64
            and false_len < true_len - 40):
        return _result(
            "confirmed",
            "NoSQL injection indicator: true/false conditions produce a stable "
            "response-length difference (detection only, no data extracted)",
            evidence, target,
            f"GET {checks._with_param(url, param, baseline + chr(39) + ' && 0 && ' + chr(39) + 'x')}",
            excerpt,
        )
    return _result(
        "not_found",
        "no stable NoSQL error or boolean response difference in this bounded set",
        evidence, target, f"GET {url}", excerpt,
    )
