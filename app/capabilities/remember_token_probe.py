"""A "remember me" token that can be read back into an identity.

A persistent-login cookie should be an opaque handle the server maps to a
session.  When it is a reversible encoding of the account — base64 of
``user:password``, base64 of the username, hex of the same, or a JWT whose
payload carries the identity — anyone who reads the cookie has the account, and
a stolen cookie survives a password change.

This module sends nothing.  It reads a token the operator already holds (a
cookie value or a declared field) and answers one question: does the value
decode into identity material?

* decodes to ``user:something`` or to a declared username -> ``candidate``;
* a JWT payload that names the user or a password -> ``candidate``;
* decodes to bytes that are not identity -> ``negative``;
* does not decode at all -> ``negative`` (opaque is the good case);
* no token supplied -> ``blocked``.
"""
from __future__ import annotations

import base64
import binascii
import json
import re

from app.capabilities.base import Context, Result

NAME = "remember_token_probe"
CATEGORY = "AUTHN"
MODE = "probe"

_COOKIE_HINT = re.compile(r"(remember|persistent|stay|autologin|auto_login)", re.I)
_PRINTABLE = re.compile(rb"^[\x20-\x7e]{4,200}$")
_IDENTITY_KEYS = ("user", "username", "login", "email", "sub", "password", "pass")


def _token(ctx: Context) -> str:
    for key in ("remember_token", "persistent_token"):
        value = str((ctx.profile.get("objects") or {}).get(key) or
                    (ctx.profile.get("fields") or {}).get(key) or "")
        if value:
            return value
    for pair in str((ctx.headers or {}).get("Cookie") or "").split(";"):
        name, _, value = pair.strip().partition("=")
        if value and _COOKIE_HINT.search(name):
            return value.strip()
    return ""


def _decoded_candidates(token: str) -> list[bytes]:
    out: list[bytes] = []
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        padded = token + "=" * (-len(token) % 4)
        try:
            out.append(decoder(padded))
        except (binascii.Error, ValueError):
            continue
    try:
        out.append(bytes.fromhex(token))
    except ValueError:
        pass
    return [raw for raw in out if _PRINTABLE.match(raw)]


def _jwt_payload(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        node = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, binascii.Error, UnicodeError):
        return None
    return node if isinstance(node, dict) else None


def run(ctx: Context) -> list[Result]:
    token = _token(ctx)
    if not token:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No remember-me token supplied",
            "profile.objects.remember_token or a remember/persistent cookie in "
            "the operator headers is required; nothing is sent")]
    payload = _jwt_payload(token)
    if payload is not None:
        named = [k for k in payload if str(k).lower() in _IDENTITY_KEYS]
        evidence = f"jwt payload keys={sorted(payload)[:8]}"
        if named:
            return [Result(
                NAME, CATEGORY, "candidate",
                "The persistent token is a readable JWT that carries identity",
                evidence + f"; identity keys={named[:4]}", raw={"keys": named})]
        return [Result(
            NAME, CATEGORY, "negative",
            "The persistent token is a JWT without identity claims",
            evidence)]
    username = str((ctx.profile.get("fields") or {}).get("username") or "")
    for raw in _decoded_candidates(token):
        text = raw.decode("ascii", "replace")
        lowered = text.lower()
        if ":" in text and 3 <= text.index(":") <= 64:
            subject = text.split(":", 1)[0][:40]
            return [Result(
                NAME, CATEGORY, "candidate",
                "The persistent token decodes to a user:value pair",
                f"decoded subject={subject!r}; the value after the separator is "
                f"not stored. The token is reversible, so reading the cookie is "
                f"reading the account",
                raw={"decoded_prefix": subject})]
        if username and username.lower() in lowered:
            return [Result(
                NAME, CATEGORY, "candidate",
                "The persistent token decodes to the account username",
                f"decoded contains the declared username ({username!r}); the "
                f"token is reversible",
                raw={"contains_username": True})]
        if any(key in lowered for key in _IDENTITY_KEYS):
            return [Result(
                NAME, CATEGORY, "candidate",
                "The persistent token decodes to identity-shaped text",
                f"decoded={text[:60]!r}", raw={"decoded": text[:60]})]
        return [Result(
            NAME, CATEGORY, "negative",
            "The token decodes, but not into identity material",
            f"decoded={text[:40]!r}")]
    return [Result(
        NAME, CATEGORY, "negative",
        "The token does not decode; it is an opaque handle",
        f"length={len(token)}; no base64/hex form is printable ASCII")]
