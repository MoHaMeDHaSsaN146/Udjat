"""Pilot confirmation-only check: CORS origin reflection with credentials."""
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


def _endpoint(base: str, path: str) -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def check_cors_credentials(finding: dict, inputs: dict,
                           project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    path = (inputs.get("path") or "/").strip()
    origin = (inputs.get("origin") or "https://evil.example").strip()
    url = _endpoint(base, path)
    try:
        code, headers, _body = checks._http(
            "GET", url, headers={"Origin": origin}, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    acao = (headers.get("access-control-allow-origin") or "").strip()
    acac = (headers.get("access-control-allow-credentials") or "").strip()
    reflected = acao.lower() == origin.lower() and bool(acao)
    credentialed = acac.lower() == "true"
    evidence = (f"status={code}; origin={origin!r}; "
                f"acao={acao[:80]!r}; acac={acac[:20]!r}; "
                f"reflected={reflected}; credentialed={credentialed}")
    excerpt = (f"HTTP {code}\nAccess-Control-Allow-Origin: {acao[:120]}\n"
               f"Access-Control-Allow-Credentials: {acac[:40]}")
    if code < 400 and reflected and credentialed:
        return _result(
            "confirmed",
            "the server reflects an arbitrary Origin and allows credentials, "
            "permitting cross-origin reads for a logged-in user; no "
            "authenticated data was requested",
            evidence, target, f"GET {url}", excerpt,
        )
    return _result(
        "not_found",
        "the arbitrary Origin was not reflected with credentials enabled",
        evidence, target, f"GET {url}", excerpt,
    )
