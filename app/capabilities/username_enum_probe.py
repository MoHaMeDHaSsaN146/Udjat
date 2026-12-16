"""Username enumeration by response differential.

The existing timing check answers "does the response take longer for a real
account?".  Many applications leak the same fact in the body or the status
code while keeping the timing identical: "wrong password" for a real account
and "no such account" for an unknown one.

The probe sends exactly two failed logins — the operator's known account and a
same-shaped unknown one — with a deliberately wrong password.  It never tries a
real password and never retries, so it cannot lock an account through volume.
The two bodies are compared after tags, scripts and the submitted username are
removed; a status difference or a message difference is the signal.

Opt-in: ``settings.username_enum`` must name the route, the two fields and the
two accounts.  Without it the module returns no result, because guessing a
login route and a valid account is a scan, not a test.
"""
from __future__ import annotations

import difflib
import re
import urllib.parse

from app.capabilities.base import Context, STATE_CHANGING, Result

NAME = "username_enum_probe"
CATEGORY = "INFO"
MODE = "probe"
# Two failed logins can advance a lockout counter; this stays state-changing
# even though the probe itself never sends a valid password.
INTENT = STATE_CHANGING

_TAGS = re.compile(r"<(script|style)\b.*?</\1>", re.I | re.S)
_MARKUP = re.compile(r"<[^>]+>")
_SPACE = re.compile(r"\s+")


def _visible(body: bytes, user: str) -> str:
    raw = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    raw = _TAGS.sub(" ", raw)
    raw = _MARKUP.sub(" ", raw)
    raw = raw.replace(user, "{user}")
    return _SPACE.sub(" ", raw).strip().lower()[:2000]


def _attempt(ctx: Context, url: str, cfg: dict, user: str) -> dict:
    field = str(cfg.get("user_field") or "username")
    password_field = str(cfg.get("pass_field") or "password")
    wrong = str(cfg.get("wrong_password") or "udjat-not-a-password-9f2c")
    extra = cfg.get("extra") if isinstance(cfg.get("extra"), dict) else {}
    values = {field: user, password_field: wrong, **extra}
    # A login enumeration request must be anonymous.  Sending the owner session
    # would measure "already logged in" for both accounts instead of the login
    # branch; a CSRF header, when the route needs one, is supplied explicitly.
    headers = {str(k): str(v)
               for k, v in (cfg.get("headers") or {}).items()}
    if str(cfg.get("content_type") or "json").lower() == "form":
        body = urllib.parse.urlencode(values).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        return ctx.request("POST", url, headers=headers, intent=INTENT,
                           body=body)
    return ctx.request("POST", url, headers=headers, intent=INTENT,
                       json_body=values)


def run(ctx: Context) -> list[Result]:
    cfg = ctx.setting("username_enum")
    if not isinstance(cfg, dict) or not cfg:
        return []

    path = str(cfg.get("path") or "")
    known = str(cfg.get("known") or "")
    unknown = str(cfg.get("unknown") or "")
    if not path or not known or not unknown:
        return [Result(
            NAME, CATEGORY, "blocked",
            "settings.username_enum needs path, known and unknown",
            "the known account is what makes a differential meaningful; an "
            "unknown-only pair measures input echo, not account validity")]

    url = ctx.url(path)
    first = _attempt(ctx, url, cfg, known)
    second = _attempt(ctx, url, cfg, unknown)
    if int(first.get("status") or 0) == 0 or int(second.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "One of the two login attempts did not produce a response",
            f"known: status={first.get('status')} error={first.get('error', '-')}; "
            f"unknown: status={second.get('status')} error={second.get('error', '-')}",
            url=url)]

    a = _visible(first.get("body") or b"", known)
    b = _visible(second.get("body") or b"", unknown)
    ratio = difflib.SequenceMatcher(None, a, b).ratio() if a or b else 1.0
    status_a = int(first.get("status") or 0)
    status_b = int(second.get("status") or 0)
    len_a, len_b = len(a), len(b)
    evidence = (
        f"known: status={status_a} text={len_a} chars; "
        f"unknown: status={status_b} text={len_b} chars; "
        f"similarity={ratio:.3f}; "
        f"known_message={a[:120]!r}; unknown_message={b[:120]!r}")

    if status_a != status_b:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "The login response separates a real account from an unknown one",
            evidence + "; the status code alone tells an attacker which accounts exist",
            url=url, status=status_a,
            raw={"known_status": status_a, "unknown_status": status_b,
                 "similarity": ratio})]

    if a and b and ratio < 0.95:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "The login message differs for a real account and an unknown one",
            evidence + "; the wording distinguishes the two cases",
            url=url, status=status_a,
            raw={"known_status": status_a, "unknown_status": status_b,
                 "similarity": ratio})]

    if abs(len_a - len_b) > max(16, int(0.10 * max(len_a, len_b, 1))):
        return [Result(
            NAME, CATEGORY, "candidate",
            "The login responses differ in length without a clear message change",
            evidence + "; a length delta can be a template branch, but it can "
            "also be a per-request nonce, so this is not confirmed",
            url=url, status=status_a,
            raw={"known_status": status_a, "unknown_status": status_b,
                 "similarity": ratio})]

    return [Result(
        NAME, CATEGORY, "negative",
        "The login response is the same for a real account and an unknown one",
        evidence, url=url, status=status_a,
        raw={"known_status": status_a, "unknown_status": status_b,
             "similarity": ratio})]
