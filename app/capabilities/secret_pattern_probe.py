"""Does a served page carry a credential-shaped string?

Read-only. One GET, then a fixed set of documented key shapes (cloud access
key, private-key header, payment secret, Google API key, JWT) is matched
against the body. Every value is redacted to four characters plus its length
before it is reported — the detector never stores or prints a secret. A match
is a ``candidate``: the shapes are what public documentation publishes, so a
documented example value must be excluded by the placeholder list.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "secret_pattern_probe"
CATEGORY = "CRYPST"
MODE = "probe"

PATTERNS = {
    "aws-access-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private-key": re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "stripe-secret": re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    "google-api-key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "slack-token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
                      r"[A-Za-z0-9_-]{10,}\b"),
}

# Values vendors publish in their own documentation as non-working examples.
PLACEHOLDERS = {
    "AKIAIOSFODNN7EXAMPLE",
    "AKIAI44QH8DHBEXAMPLE",
}


def redact(value: str) -> str:
    return f"{value[:4]}…({len(value)} chars)"


def scan(body: str) -> dict[str, str]:
    """Pattern name -> redacted first match, placeholders excluded."""
    found: dict[str, str] = {}
    for name, pattern in PATTERNS.items():
        for match in pattern.finditer(body):
            value = match.group(0)
            if value in PLACEHOLDERS:
                continue
            found[name] = redact(value)
            break
    return found


def run(ctx: Context) -> list[Result]:
    route = ctx.route("secrets", (r"static|assets|app\.js|\.js$|main",))
    url = ctx.url(route or "/")
    response = ctx.get(url, headers=ctx.headers)
    if int(response.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page could not be read",
            f"GET {url}: {response.get('error') or 'no response'}", url=url)]
    if int(response.get("status") or 0) >= 400:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page answered an error",
            f"GET {url} -> {response.get('status')}", url=url,
            status=int(response.get("status") or 0))]
    found = scan(text(response))
    if found:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A served page carries a credential-shaped string",
            "matched " + ", ".join(
                f"{name}={redacted}" for name, redacted in found.items())
            + "; values are redacted and were not validated against any "
              "provider", url=url, status=int(response.get("status") or 0),
            raw={"patterns": found})]
    return [Result(
        NAME, CATEGORY, "negative",
        "No documented credential shape was found",
        f"GET {url} -> {response.get('status')}; "
        f"{len(PATTERNS)} shapes checked, none matched", url=url,
        status=int(response.get("status") or 0))]


__all__ = ["run", "scan", "redact", "PATTERNS", "NAME", "CATEGORY", "MODE"]
