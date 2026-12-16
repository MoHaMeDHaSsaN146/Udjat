"""Are the tokens the application hands out distinguishable from a counter?

Read-only. Repeats one declared token route a bounded number of times and reads the
token the response carries (a JSON token field or a ``Set-Cookie`` value). Two
identical tokens, a run that only increments a hex/decimal counter, or a run of
Unix timestamps is a ``candidate``: the next value is predictable. Fewer than
four samples is ``inconclusive`` — randomness is not judged from one pair. A
short cookie value is sampled too: PracticeA's low level hands out ``1``, ``2``, …,
and dropping values under eight characters read that counter as "no token".
A profile may declare ``settings.token_method: POST`` with a body in
``settings.token_extra`` when the token is issued by a button, as PracticeA's
Weak Session IDs page is.  The token values are not stored; only their shape
is reported.

When a shape is found, the probe issues one more token and compares it with
the value computed from that shape *before* the request.  An exact match is
``confirmed`` — the next value was predicted, not guessed.  A miss keeps the
``candidate`` verdict and says so; a failed extra request never turns the
finding into a negative.
"""
from __future__ import annotations

import hashlib
import re
import time
import urllib.parse

from app.capabilities.base import READ_ONLY, Context, Result, payload, text

NAME = "token_randomness_probe"
CATEGORY = "CRYPST"
MODE = "probe"

SAMPLES = 6
_DERIVED_LIMIT = 10_000
_DERIVED_TABLES: dict[str, dict[str, int]] = {}
_TOKEN_KEY = re.compile(r"(?i)^(token|csrf|csrf_token|nonce|authenticity_token)$")
_COOKIE_VALUE = re.compile(r"=([^;,\s]+)")
_EMPTY_COOKIE = {"deleted", "null", "undefined"}


def _token(resp: dict) -> str:
    node = payload(resp)
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and _TOKEN_KEY.match(key) and isinstance(
                    value, str) and len(value) >= 6:
                return value
    cookie = str((resp.get("headers") or {}).get("set-cookie") or "")
    match = _COOKIE_VALUE.search(cookie)
    value = match.group(1) if match else ""
    return "" if value.strip().lower() in _EMPTY_COOKIE else value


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


def _time_based(values: list[str]) -> bool:
    """All ten-digit decimal values close to now: a clock, not a nonce."""
    if not all(value.isdigit() and len(value) == 10 for value in values):
        return False
    now = int(time.time())
    return all(abs(int(value) - now) < 86_400 for value in values)


def _derived_counter(values: list[str]) -> tuple[str, list[int]] | None:
    """Every value is a hash of a small, consecutive counter.

    PracticeA's High level issues ``md5($counter)``: each token has 32 hex
    characters and no visible numeric order, so the plain counter shape above
    cannot see it.  Hashing the candidate integers is the missing inverse:
    a table of ``md5(0..n)`` (and the two other common digests) turns the run
    back into ``1, 2, 3, ...`` and makes the next value predictable.  Only a
    run whose decoded integers move by one or two is reported; a random
    32-hex token has no reason to appear in the table at all.
    """
    for algorithm in ("md5", "sha1", "sha256"):
        table = _DERIVED_TABLES.get(algorithm)
        if table is None:
            digest = getattr(hashlib, algorithm)
            table = {digest(str(number).encode()).hexdigest(): number
                     for number in range(_DERIVED_LIMIT)}
            _DERIVED_TABLES[algorithm] = table
        numbers = [table.get(value.lower()) for value in values]
        if any(number is None for number in numbers):
            continue
        steps = {b - a for a, b in zip(numbers, numbers[1:])}
        if len(steps) == 1 and steps.pop() in (1, 2):
            return algorithm, numbers  # type: ignore[return-value]
    return None


def _format_like(value: str, number: int) -> str:
    """Render the predicted counter in the same base and width as the sample."""
    if value.isdigit():
        rendered = str(number)
        return (rendered.zfill(len(value))
                if len(value) > len(rendered) else rendered)
    rendered = format(number, "x")
    if value.isupper():
        rendered = rendered.upper()
    return rendered.zfill(len(value)) if len(value) > len(rendered) else rendered


def _request(ctx: Context, url: str, method: str, extra: dict) -> dict:
    if method == "POST":
        return ctx.send(
            "POST", url,
            body=urllib.parse.urlencode(
                {str(k): str(v) for k, v in extra.items()}).encode(),
            headers={**ctx.headers,
                     "Content-Type": "application/x-www-form-urlencoded"},
            intent=READ_ONLY)
    return ctx.get(url, headers=ctx.headers)


def _prediction(values: list[str], shape: str, algorithm: str = "") -> str:
    """Compute the next value before the extra sample is requested."""
    if shape == "repeated":
        return values[-1]
    if shape == "timestamp":
        return str(int(time.time()))
    if shape == "derived-counter" and algorithm:
        derived = _derived_counter(values)
        if not derived:
            return ""
        decoded = derived[1]
        following = decoded[-1] + (decoded[-1] - decoded[-2])
        return hashlib.new(algorithm, str(following).encode()).hexdigest()
    numbers = [_numeric(value) for value in values]
    if any(number is None for number in numbers):
        return ""
    step = numbers[-1] - numbers[-2]
    following = numbers[-1] + step
    if shape == "counter":
        return _format_like(values[-1], following)
    return ""


def run(ctx: Context) -> list[Result]:
    route = ctx.route("token", (r"csrf|token|nonce|session",))
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No token-issuing route in the inventory",
            "profile.routes.token is required; the probe does not scrape "
            "tokens out of unrelated pages")]
    url = ctx.url(route)
    method = str(ctx.setting("token_method") or "GET").upper()
    extra = ctx.setting("token_extra") or {}
    if not isinstance(extra, dict):
        extra = {}
    tokens: list[str] = []
    statuses: list[int] = []

    def sample() -> dict | None:
        response = _request(ctx, url, method, extra)
        status = int(response.get("status") or 0)
        if status == 0:
            return response
        statuses.append(status)
        token = _token(response)
        if token:
            tokens.append(token)
        return None

    for _ in range(SAMPLES):
        failure = sample()
        if failure is not None:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The token route could not be reached",
                f"{method} {route}: {failure.get('error') or 'no response'}",
                url=url)]

    if len(tokens) < 4:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The route did not carry a token often enough",
            f"{method} {route} x{SAMPLES}: {len(tokens)} token(s) found, "
            f"statuses={sorted(set(statuses))}", url=url)]

    shape = ""
    algorithm = ""
    title = ""
    evidence = ""
    if len(set(tokens)) < len(tokens):
        shape = "repeated"
        title = "The token route repeats a value"
        evidence = (f"{method} {route} x{SAMPLES}: {len(set(tokens))} distinct "
                    "values; a repeated token is predictable without guessing")
    elif _sequential(tokens):
        shape = "counter"
        title = "The token values only increment"
        evidence = f"{method} {route} x{SAMPLES}: every value is a counter step apart"
    elif _time_based(tokens):
        shape = "timestamp"
        title = "The token values are Unix timestamps"
        evidence = (f"{method} {route} x{SAMPLES}: every value is a ten-digit Unix "
                    "time within a day of now; a clock is predictable to the "
                    "second")
    else:
        derived = _derived_counter(tokens)
        if derived:
            shape = "derived-counter"
            algorithm, numbers = derived
            title = "The token values are a hash of a counter"
            evidence = (f"{method} {route} x{SAMPLES}: every value is "
                        f"{algorithm}(n) for the consecutive integers "
                        f"{numbers[0]}..{numbers[-1]}; the hash hides a "
                        "counter, so the next value is predictable")

    if not shape:
        lengths = {len(token) for token in tokens}
        return [Result(
            NAME, CATEGORY, "negative",
            "The sampled tokens do not repeat and do not run in sequence",
            f"{method} {route} x{SAMPLES}: {len(tokens)} distinct values, lengths "
            f"{sorted(lengths)}; no counter pattern", url=url,
            raw={"distinct": len(tokens), "lengths": sorted(lengths)})]

    prediction = _prediction(tokens, shape, algorithm)
    expected = len(tokens)
    failure = sample()
    raw = {"distinct": len(set(tokens)), "shape": shape,
           "prediction_checked": False}
    if algorithm:
        raw["algorithm"] = algorithm
    if failure is not None:
        evidence += "; the extra issuance failed, so the prediction was not checked"
        return [Result(NAME, CATEGORY, "candidate", title, evidence,
                       url=url, raw=raw)]
    if len(tokens) == expected or not prediction:
        evidence += "; the next request did not carry a token, so the prediction was not checked"
        return [Result(NAME, CATEGORY, "candidate", title, evidence,
                       url=url, raw=raw)]
    raw["prediction_checked"] = True
    observed = tokens[-1]
    if observed == prediction:
        raw["predicted"] = True
        return [Result(
            NAME, CATEGORY, "confirmed",
            "The next token was predicted exactly",
            f"{evidence}; the probe computed the next {shape} value before "
            "requesting it and the route issued exactly that value",
            url=url, raw=raw)]
    raw["predicted"] = False
    return [Result(
        NAME, CATEGORY, "candidate", title,
        f"{evidence}; the next issued value did not match the computed "
        "prediction, so the shape is evidence but not proof",
        url=url, raw=raw)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
