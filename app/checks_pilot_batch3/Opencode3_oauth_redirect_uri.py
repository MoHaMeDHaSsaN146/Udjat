"""Pilot confirmation-only check: weak OAuth redirect_uri validation."""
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


def _with_query(url: str, values: dict[str, str]) -> str:
    parts = urllib.parse.urlsplit(url)
    query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    query.update(values)
    return urllib.parse.urlunsplit((
        parts.scheme, parts.netloc, parts.path,
        urllib.parse.urlencode(query), parts.fragment))


def _redirect_host(location: str, base: str) -> str:
    target = urllib.parse.urljoin(base, (location or "").strip())
    return (urllib.parse.urlsplit(target).hostname or "").lower()


def check_oauth_redirect_uri(finding: dict, inputs: dict,
                             project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    client_id = (inputs.get("client_id") or "").strip()
    if not client_id:
        return _result("error", "client_id is required", "", target)
    path = (inputs.get("path") or "/oauth/authorize").strip()
    authorize_url = _endpoint(base, path)
    redirect_uri = (inputs.get("redirect_uri")
                    or "https://evil.example/callback").strip()
    expected_host = (urllib.parse.urlsplit(redirect_uri).hostname or "").lower()
    if not expected_host:
        return _result("error", "redirect_uri must be an absolute URL", "", target)
    probe = _with_query(authorize_url, {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid",
        "state": "udjat-state",
    })
    try:
        code, headers, _body = checks._http(
            "GET", probe, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    location = headers.get("location") or ""
    host = _redirect_host(location, probe)
    evidence = (f"status={code}; redirect-host={host!r}; "
                f"expected-host={expected_host!r}; login-attempted=False; "
                f"code-exchange-attempted=False")
    excerpt = (f"HTTP {code}\nLocation host: {host}\n"
               f"expected host: {expected_host}")
    if code in (301, 302, 303, 307, 308) and host == expected_host:
        return _result(
            "confirmed",
            "the authorization endpoint redirects to an arbitrary external "
            "redirect_uri; no login was attempted and no authorization code "
            "was exchanged",
            evidence, target, f"GET {probe}", excerpt,
        )
    return _result(
        "not_found",
        "the authorization endpoint did not redirect to the external "
        "redirect_uri",
        evidence, target, f"GET {probe}", excerpt,
    )
