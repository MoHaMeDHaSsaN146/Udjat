"""Pilot confirmation-only check: GraphQL introspection enabled."""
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


def check_graphql_introspection(finding: dict, inputs: dict,
                                project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    path = (inputs.get("path") or "/graphql").strip()
    url = _endpoint(base, path)
    query = {"query": "{__schema{queryType{name}}}"}
    try:
        code, _headers, body = checks._http(
            "POST", url,
            headers={"Content-Type": "application/json",
                     "Accept": "application/json"},
            body=json.dumps(query).encode(), follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    low = body.lower()
    introspected = "querytype" in low or "__schema" in low
    errors = '"errors"' in low or "'errors'" in low
    evidence = (f"status={code}; introspection-data={introspected}; "
                f"errors-present={errors}; mutation-sent=False")
    excerpt = (f"HTTP {code}\nintrospection-data={introspected}\n"
               f"errors-present={errors}")
    if code == 200 and introspected and not errors:
        return _result(
            "confirmed",
            "the GraphQL endpoint returned introspection schema data without "
            "errors; only the fixed introspection query was sent",
            evidence, target, f"POST {url}", excerpt,
        )
    return _result(
        "not_found",
        "GraphQL introspection was not confirmed",
        evidence, target, f"POST {url}", excerpt,
    )
