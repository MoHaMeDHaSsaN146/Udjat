"""Pilot confirmation-only check: debug page information disclosure."""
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


def _endpoint(base: str, path: str) -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def _debug_path(html: str) -> str:
    for comment in re.findall(r"<!--(.*?)-->", html, re.DOTALL):
        match = re.search(r"href=[\"']([^\"']*(?:phpinfo|debug)[^\"']*)",
                          comment, re.IGNORECASE)
        if match:
            return match.group(1)
    return "/cgi-bin/phpinfo.php"


def check_info_debug_page(finding: dict, inputs: dict,
                          project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    try:
        home_code, _headers, home = checks._http(
            "GET", _endpoint(base, "/"), follow_redirects=False)
        path = _debug_path(home) if home_code == 200 else "/cgi-bin/phpinfo.php"
        debug_url = _endpoint(base, path)
        code, headers, body = checks._http(
            "GET", debug_url, follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    low = body.lower()
    ctype = (headers.get("content-type") or "").lower()
    has_phpinfo = "phpinfo" in low or "php version" in low
    has_secret = "secret_key" in low or "secret key" in low
    evidence = (f"home={home_code}; debug={code}; path={path!r}; "
                f"content-type={ctype[:60]!r}; phpinfo={has_phpinfo}; "
                f"secret-marker={has_secret}; debug-bytes={len(body)}")
    excerpt = (f"HTTP {code}\ncontent-type: {ctype[:120]}\n"
               f"phpinfo={has_phpinfo}; secret-marker={has_secret}")
    if code == 200 and has_phpinfo and has_secret:
        return _result(
            "confirmed",
            "the debug page exposes phpinfo data and a SECRET_KEY label; "
            "the secret value was not extracted or stored",
            evidence, target, f"GET {debug_url}", excerpt,
        )
    return _result(
        "not_found",
        "no exposed debug/phpinfo page with a secret marker was found",
        evidence, target, f"GET {debug_url}", excerpt,
    )
