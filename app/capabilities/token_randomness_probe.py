"""Are the tokens the application hands out distinguishable from a counter?

Read-only. Repeats one declared GET a bounded number of times and reads the
token the response carries (a JSON token field or a ``Set-Cookie`` value). Two
identical tokens, or a run that only increments a hex/decimal counter, is a
``candidate``: the next value is predictable. Fewer than four samples is
``inconclusive`` — randomness is not judged from one pair. The token values are
not stored; only their shape is reported.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, payload, text

NAME = "token_randomness_probe"
CATEGORY = "CRYPST"
MODE = "probe"

SAMPLES = 6
_TOKEN_KEY = re.compile(r"(?i)^(token|csrf|csrf_token|nonce|authenticity_token)$")
_COOKIE_VALUE = re.compile(r"=([^;,\s]{8,})")


def _token(resp: dict) -> str:
    node = payload(resp)
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and _TOKEN_KEY.match(key) and isinstance(
                    value, str) and len(value) >= 6:
                return value
    cookie = str((resp.get("headers") or {}).get("set-cookie") or "")
    match = _COOKIE_VALUE.search(cookie)
    return match.group(1) if match else ""


def _numeric(value: str) -> int | None:
    if value.isdigit():
        return int(value)
    if re.fullmatch(r"[0-9a-fA-F]{4,16}", value):
        try:
            return int(value, 16)
        except ValueError:
            return None
    return None


def _sequential(values: list[str]) -> bool:
    numbers = [_numeric(value) for value in values]
    if any(number is None for number in numbers):
        return False
    steps = {b - a for a, b in zip(numbers, numbers[1:])}
    return len(steps) == 1 and steps.pop() in (1, 2)


def run(ctx: Context) -> list[Result]:
    route = ctx.route("token", (r"csrf|token|nonce|session",))
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No token-issuing route in the inventory",
            "profile.routes.token is required; the probe does not scrape "
            "tokens out of unrelated pages")]
    url = ctx.url(route)
    tokens: list[str] = []
    statuses: list[int] = []
    for _ in range(SAMPLES):
        response = ctx.get(url, headers=ctx.headers)
        status = int(response.get("status") or 0)
        if status == 0:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The token route could not be reached",
                f"GET {route}: {response.get('error') or 'no response'}",
                url=url)]
        statuses.append(status)
        token = _token(response)
        if token:
            tokens.append(token)

    if len(tokens) < 4:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The route did not carry a token often enough",
            f"GET {route} x{SAMPLES}: {len(tokens)} token(s) found, "
            f"statuses={sorted(set(statuses))}", url=url)]
    if len(set(tokens)) < len(tokens):
        return [Result(
            NAME, CATEGORY, "candidate",
            "The token route repeats a value",
            f"GET {route} x{SAMPLES}: {len(set(tokens))} distinct values; a "
            "repeated token is predictable without guessing", url=url,
            raw={"distinct": len(set(tokens)), "samples": len(tokens)})]
    if _sequential(tokens):
        return [Result(
            NAME, CATEGORY, "candidate",
            "The token values only increment",
            f"GET {route} x{SAMPLES}: every value is a counter step apart",
            url=url, raw={"distinct": len(tokens), "shape": "counter"})]
    lengths = {len(token) for token in tokens}
    return [Result(
        NAME, CATEGORY, "negative",
        "The sampled tokens do not repeat and do not run in sequence",
        f"GET {route} x{SAMPLES}: {len(tokens)} distinct values, lengths "
        f"{sorted(lengths)}; no counter pattern", url=url,
        raw={"distinct": len(tokens), "lengths": sorted(lengths)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
