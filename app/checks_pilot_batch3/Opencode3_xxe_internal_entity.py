"""Pilot confirmation-only check: internal XML entity expansion."""
from __future__ import annotations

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


def _endpoint(base: str, path: str) -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def check_xxe_internal_entity(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    path = (inputs.get("path") or "/product/stock").strip()
    url = _endpoint(base, path)
    marker = "udjat-xxe-" + uuid.uuid4().hex[:8]
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<!DOCTYPE stockCheck [<!ENTITY udjat "{marker}">]>'
        '<stockCheck><productId>&udjat;</productId>'
        '<storeId>1</storeId></stockCheck>'
    ).encode()
    try:
        code, _headers, body = checks._http(
            "POST", url, headers={"Content-Type": "application/xml"},
            body=xml, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    expanded = marker in body
    literal = "&udjat;" in body
    evidence = (f"status={code}; expanded-marker={expanded}; "
                f"literal-entity-present={literal}; "
                f"external-entity-used=False")
    excerpt = (f"HTTP {code}\nexpanded-marker={expanded}\n"
               f"literal-entity-present={literal}")
    if code < 500 and expanded:
        return _result(
            "confirmed",
            "the response contains the unique value of a locally declared "
            "XML entity, proving internal entity expansion; no external "
            "entity, file path, or network callback was used",
            evidence, target, f"POST {url}", excerpt,
        )
    return _result(
        "not_found",
        "the internal XML entity was not expanded",
        evidence, target, f"POST {url}", excerpt,
    )
