"""CVE-2023-27524 Superset default SECRET_KEY — confirmation only.

Pilot module: NOT wired into CHECK_FUNCS or any route.

Proves: the session cookie the server itself issued is signed with one of the
documented default SECRET_KEY values, so sessions are forgeable by anyone who
knows that key.

Deliberately does NOT: forge, modify or replay a cookie, log in, or request any
authenticated page. The verification is a local HMAC comparison over the
server-issued cookie and nothing is sent back.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re

from dataclasses import replace

LOGIN_PATH = "/login/"
_SESSION_RE = re.compile(r"(?:^|[;,]\s*)session=([^;,\s]+)")
# Published defaults, in the order Superset shipped them. Labels only are ever
# reported; the key material never reaches the evidence text.
DEFAULT_KEYS: tuple[tuple[str, bytes], ...] = (
    ("superset<=2.0.1 built-in default",
     b"\x02\x01thisismyscretkey\x01\x02\\e\\y\\y\\h"),
    ("post-2022 placeholder default", b"CHANGE_ME_TO_A_COMPLEX_RANDOM_SECRET"),
    ("documented example key", b"thisISaSECRET_1234"),
    ("configuration-guide placeholder", b"YOUR_OWN_RANDOM_GENERATED_SECRET_KEY"),
)


def _checks():
    from app import checks
    return checks


def _result(finding: dict, verdict: str, summary: str, exchanges, evidence: str = ""):
    c = _checks()
    tail = exchanges[-1] if exchanges else None
    return replace(
        c.CheckResult(verdict, summary, evidence, finding["hostname"], c._now()),
        request_line=tail.request_line if tail else "",
        response_excerpt=tail.response_excerpt if tail else "")


def _b64url(raw: bytes) -> bytes:
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def _signing_key(cookie: str, keys=DEFAULT_KEYS) -> str | None:
    """Label of the key that verifies this cookie, else None."""
    parts = cookie.split(".")
    if len(parts) != 3:
        return None
    payload, timestamp, signature = parts
    if not signature:
        return None
    signed = f"{payload}.{timestamp}".encode()
    expected = signature.encode()
    for label, key in keys:
        digest = hmac.new(key, signed, hashlib.sha1).digest()
        if hmac.compare_digest(_b64url(digest), expected):
            return label
    return None


def check_superset_default_key(finding: dict, inputs: dict, project):
    c = _checks()
    base = (inputs.get("url") or f"https://{finding['hostname']}/").strip()
    try:
        c._checked_host(base, project, finding["hostname"])
    except PermissionError as exc:
        return c.CheckResult("error", f"scope refusal: {exc}", "",
                             finding["hostname"], c._now())
    except ValueError as exc:
        return c.CheckResult("error", f"bad URL: {exc}", "",
                             finding["hostname"], c._now())

    target = base.rstrip("/") + LOGIN_PATH
    exchanges: list = []
    try:
        code, headers, _ = c._http("GET", target, follow_redirects=False,
                                   capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result(finding, "error", f"request failed: {exc}", exchanges)

    raw = headers.get("set-cookie", "") or ""
    match = _SESSION_RE.search(raw)
    cookie = match.group(1) if match else ""
    if not cookie:
        return _result(finding, "inconclusive",
                       f"login page answered {code} without a flask session "
                       "cookie — cannot evaluate the signing key",
                       exchanges, f"GET {LOGIN_PATH} -> {code}; no Set-Cookie session")

    segments = cookie.split(".")
    evidence = (f"GET {LOGIN_PATH} -> {code}; session cookie has "
                f"{len(segments)} segments; verified against "
                f"{len(DEFAULT_KEYS)} documented defaults")
    if len(segments) != 3 or not segments[2]:
        return _result(finding, "inconclusive",
                       "the session cookie is not an itsdangerous-signed value "
                       "(payload.timestamp.signature) — cannot evaluate the "
                       "signing key", exchanges, evidence)
    label = _signing_key(cookie)
    if label:
        return _result(finding, "confirmed",
                       f"server-issued session cookie verifies with the {label} "
                       "SECRET_KEY — sessions are forgeable",
                       exchanges, evidence)
    return _result(finding, "not_found",
                   "session cookie does not verify with any documented default "
                   "key — a custom SECRET_KEY is in use",
                   exchanges, evidence)
