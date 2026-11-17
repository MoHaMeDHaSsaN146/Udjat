"""Operator-authorized account provisioning: exactly one signup POST.

WHY THIS EXISTS
---------------
Some authorized engagements need a disposable account before an authenticated
crawl can start. Udjat could already log in, but it deliberately had no way to
create the account, so the operator had to leave the tool and hand-craft a
request. That is exactly the kind of out-of-band step this project avoids.

WHAT THIS MODULE WILL NEVER DO
------------------------------
- generate, guess or spray a username/password
- retry, enumerate or vary fields
- follow a redirect after the signup POST (the POST must happen once)
- store the password in the project DB, a log line, or a result
- send anything except the one explicit operator-authorized POST

The caller supplies every field, including the password (through an env var or
file at the CLI boundary). The module only performs that decision once and
reports what the server answered. A 2xx is reported as ``accepted``, not
``created``: the only proof of an account is a later successful login.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

from app import scope

MAX_BODY = 64 * 1024
DEFAULT_TIMEOUT = 20
_SUCCESS = range(200, 300)


class RegistrationError(ValueError):
    """The signup request could not be attempted at all."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect so the credential-bearing POST is sent exactly once."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read(response) -> str:
    raw = response.read(MAX_BODY)
    return raw.decode("utf-8", "replace")


def _redact(text: str, password: str) -> str:
    if password:
        text = text.replace(password, "***")
    return text


def _message(body: str, password: str) -> str:
    """A short, redacted server message for the operator."""
    if not body:
        return ""
    try:
        payload = json.loads(body)
    except (TypeError, ValueError):
        payload = None
    if isinstance(payload, dict):
        for key in ("message", "error", "detail", "reason"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return _redact(value.strip(), password)[:200]
    return ""


def _body_failed(payload) -> bool:
    """Recognise the common explicit failure shapes a 2xx can still carry."""
    if not isinstance(payload, dict):
        return False
    if payload.get("success") is False:
        return True
    for key in ("error", "errors"):
        value = payload.get(key)
        if value:
            return True
    status = payload.get("status")
    try:
        return int(status) >= 400
    except (TypeError, ValueError):
        return False


def register(project, signup_url: str, fields: dict[str, str], password: str, *,
             format: str = "json", password_field: str = "password",
             timeout: int = DEFAULT_TIMEOUT, insecure: bool = False) -> dict:
    """Perform exactly one operator-authorized signup POST.

    ``fields`` contains the non-secret registration fields. ``password`` is
    inserted under the caller's chosen password field name; it is never part of
    ``fields`` and never appears in the returned dict.
    """
    if not password:
        raise RegistrationError("a password is required")
    if not signup_url.startswith(("http://", "https://")):
        raise RegistrationError("signup URL must be http(s)")
    if format not in ("json", "form"):
        raise RegistrationError("signup format must be json or form")
    if not isinstance(fields, dict) or not fields:
        raise RegistrationError("at least one non-secret signup field is required")
    if any(not isinstance(name, str) or not name.strip() for name in fields):
        raise RegistrationError("signup field names must be non-empty strings")

    # An account-creating POST must target a host the engagement already
    # authorizes. Scope is checked before any request is built.
    try:
        scope.check_or_raise(signup_url, project.project_dir)
    except PermissionError as exc:
        raise RegistrationError(str(exc)) from None

    password_field = (password_field or "password").strip()
    if not password_field:
        raise RegistrationError("the password field name must be non-empty")
    data = dict(fields)
    if password_field in data:
        raise RegistrationError(
            f"the password field {password_field!r} must be supplied as a secret")
    data[password_field] = password

    if format == "json":
        payload = json.dumps(data).encode("utf-8")
        content_type = "application/json"
        accept = "application/json"
    else:
        payload = urllib.parse.urlencode(data).encode("utf-8")
        content_type = "application/x-www-form-urlencoded"
        accept = "*/*"

    request = urllib.request.Request(
        signup_url, data=payload, method="POST",
        headers={"Content-Type": content_type, "Accept": accept})
    context = ssl._create_unverified_context() if insecure else None
    opener = urllib.request.build_opener(
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=context) if context else
        urllib.request.HTTPSHandler(),
    )

    status = None
    body = ""
    location = None
    try:
        response = opener.open(request, timeout=timeout)
        status = getattr(response, "status", None) or response.getcode()
        body = _read(response)
        location = response.headers.get("Location")
    except urllib.error.HTTPError as exc:
        status = exc.code
        body = _read(exc)
        location = exc.headers.get("Location") if exc.headers else None
    except (OSError, ValueError) as exc:
        return {
            "verdict": "ambiguous",
            "status": None,
            "reason": _redact(f"signup POST failed: {type(exc).__name__}", password),
            "mode": format,
            "action": signup_url,
            "location": None,
            "fields": sorted(name for name in data if name != password_field),
        }

    parsed = None
    try:
        parsed = json.loads(body) if body else None
    except (TypeError, ValueError):
        parsed = None
    message = _message(body, password)
    if status in _SUCCESS and _body_failed(parsed):
        verdict = "rejected"
        reason = f"signup answered {status} with an explicit failure"
    elif status in _SUCCESS:
        verdict = "accepted"
        reason = f"signup answered {status}; verify with a login before use"
    elif status in (301, 302, 303, 307, 308):
        verdict = "accepted"
        reason = f"signup answered {status} and was not followed; verify with a login"
    elif status in (401, 403, 409):
        verdict = "rejected"
        reason = f"signup answered {status}"
    elif status is not None and 400 <= status < 500:
        verdict = "rejected"
        reason = f"signup answered {status}"
    else:
        verdict = "ambiguous"
        reason = f"signup answered {status}; no account claim is made"
    if message:
        reason = f"{reason} ({message})"
    return {
        "verdict": verdict,
        "status": status,
        "reason": _redact(reason, password),
        "mode": format,
        "action": signup_url,
        "location": location,
        "fields": sorted(name for name in data if name != password_field),
    }
