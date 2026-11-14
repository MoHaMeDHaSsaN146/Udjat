"""Pilot confirmation-only check: first-factor session reaches account page."""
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


def _cookie_pair(set_cookie: str | None) -> str:
    raw = (set_cookie or "").split(";", 1)[0].strip()
    return raw if "=" in raw else ""


def check_2fa_simple_bypass(finding: dict, inputs: dict,
                            project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        base = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    username = (inputs.get("username") or "").strip()
    password = inputs.get("password") or ""
    if not username or not password:
        return _result("error", "username and password are required", "", target)
    login_url = _endpoint(base, (inputs.get("login_path") or "/login").strip())
    account_url = _endpoint(
        base, (inputs.get("account_path") or "/my-account").strip())
    login_body = urllib.parse.urlencode(
        {"username": username, "password": password}).encode()
    try:
        login_code, login_headers, _login_body = checks._http(
            "POST", login_url, headers={
                "Content-Type": "application/x-www-form-urlencoded"},
            body=login_body, follow_redirects=False)
        cookie = _cookie_pair(login_headers.get("set-cookie"))
        location = (login_headers.get("location") or "").strip()
        account_code, _headers, account = checks._http(
            "GET", account_url, headers={"Cookie": cookie} if cookie else {},
            follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)

    second_factor = any(part in location.lower() for part in
                        ("login2", "2fa", "mfa", "verify", "challenge"))
    low = account.lower()
    account_marker = any(marker in low for marker in
                         ("my account", "log out", "logout"))
    evidence = (f"login={login_code}; cookie-set={bool(cookie)}; "
                f"second-factor-redirect={second_factor}; "
                f"account={account_code}; account-marker={account_marker}; "
                f"no-2fa-code-submitted=True")
    excerpt = (f"POST /login -> {login_code}, 2FA redirect={second_factor}\n"
               f"GET /my-account -> {account_code}, "
               f"account-marker={account_marker}")
    if (login_code in (301, 302, 303) and cookie and second_factor
            and account_code == 200 and account_marker):
        return _result(
            "confirmed",
            "the first-factor session reaches the account page without a 2FA "
            "code; no code was guessed or submitted and no account data was "
            "recorded",
            evidence, target, f"GET {account_url}", excerpt,
        )
    return _result(
        "not_found",
        "the first-factor session was not shown to reach the account page "
        "without 2FA",
        evidence, target, f"GET {account_url}", excerpt,
    )
