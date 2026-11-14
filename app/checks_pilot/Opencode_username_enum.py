"""Pilot confirmation-only check: username enumeration via different responses.

Staging area: not wired into CHECK_FUNCS or any live route.
Two login POSTs with a fixed dummy password; no brute force, no login.
"""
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


_VALID_MARKERS = ("incorrect password", "wrong password", "password incorrect",
                  "invalid password")
_INVALID_MARKERS = ("invalid username", "unknown user", "user not found",
                    "no account", "username not found")


def _has(body: str, markers: tuple[str, ...]) -> str:
    low = (body or "").lower()
    return next((marker for marker in markers if marker in low), "")


def check_username_enumeration(finding: dict, inputs: dict,
                               project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    username = (inputs.get("username") or "").strip()
    invalid = (inputs.get("invalid_username") or "udjat-invalid-user").strip()
    if not username:
        return _result("error", "a known-valid username candidate is required",
                       "", target)
    user_field = (inputs.get("param") or "username").strip()
    pass_field = (inputs.get("password_field") or "password").strip()
    password = (inputs.get("password") or "Udjat-NotARealPassword-1")
    if username == invalid:
        return _result("error", "the valid and invalid candidates must differ",
                       "", target)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    body_valid = urllib.parse.urlencode(
        {user_field: username, pass_field: password}).encode()
    body_invalid = urllib.parse.urlencode(
        {user_field: invalid, pass_field: password}).encode()
    try:
        valid_code, _, valid_body = checks._http(
            "POST", url, headers=headers, body=body_valid,
            follow_redirects=False)
        invalid_code, _, invalid_body = checks._http(
            "POST", url, headers=headers, body=body_invalid,
            follow_redirects=False)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}", "", target)
    valid_marker = _has(valid_body, _VALID_MARKERS)
    invalid_marker = _has(invalid_body, _INVALID_MARKERS)
    valid_len = len(valid_body or "")
    invalid_len = len(invalid_body or "")
    evidence = (f"candidate={username!r} -> {valid_code}/{valid_len} "
                f"marker={valid_marker or 'none'}; invalid={invalid!r} -> "
                f"{invalid_code}/{invalid_len} marker={invalid_marker or 'none'}")
    excerpt = (f"HTTP {valid_code}\nmarker: {valid_marker[:80]}\nlength: {valid_len}"
               f"\n\nHTTP {invalid_code}\nmarker: {invalid_marker[:80]}"
               f"\nlength: {invalid_len}")
    confirmed = (
        valid_code == invalid_code == 200
        and bool(valid_marker) and bool(invalid_marker)
        and valid_marker != invalid_marker
    )
    if confirmed:
        return _result(
            "confirmed",
            "username enumeration: the known-valid candidate and the invalid name "
            "produce a stable response difference (dummy password only)",
            evidence, target, f"POST {url}", excerpt,
        )
    return _result(
        "not_found",
        "no stable valid-vs-invalid response difference",
        evidence, target, f"POST {url}", excerpt,
    )
