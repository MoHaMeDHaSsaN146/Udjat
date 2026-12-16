"""Does an object endpoint answer "exists" and "does not exist" differently?

An authorisation check that answers 403 for a real object and 404 for an
invented one is an enumeration oracle: an unauthenticated caller learns which
ids exist without reading any of them.  The same is true of a public endpoint
that answers 200 and 404.  The pattern is not the object read — it is the
*difference* between two ids on the same route.

The probe never uses a guessed id as an object read: it compares the id the
profile already carries with two random ids, and reports only the status
difference.  If the two random ids disagree with each other the route is
unstable and the verdict is inconclusive, not a finding.

GET only, three requests, no body is stored.
"""
from __future__ import annotations

import random
import re

from app.capabilities.base import Context, Result, text

NAME = "object_existence_oracle_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

_PLACEHOLDER = re.compile(r"\{[^}/]+\}")


def _route(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("object")
    if isinstance(explicit, str) and explicit:
        return explicit
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and ("{" in path or re.search(r"/\d+(/|$)", path)):
            return path
    return ""


def _valid_id(ctx: Context) -> str:
    for kind in ("object", "id", "user", "account", "order"):
        value = ctx.object_id(kind)
        if value:
            return value
    return ctx.value("id")


def _url(ctx: Context, path: str, value: str) -> str:
    if "{" in path:
        return ctx.url(_PLACEHOLDER.sub(value, path))
    if re.search(r"/\d+(/|$)", path):
        return ctx.url(re.sub(r"/\d+(/|$)", f"/{value}\\1", path, count=1))
    return ctx.url(path)


def _shape(response: dict) -> tuple[int, int]:
    body = text(response)
    return int(response.get("status") or 0), len(body)


def run(ctx: Context) -> list[Result]:
    path = _route(ctx)
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No object-shaped route is available",
            "profile.routes.object or a discovered GET route with {id} or a "
            "numeric segment is required; the probe never invents a route")]
    valid = _valid_id(ctx)
    if not valid:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No known object id is available to compare against",
            f"{path}: the profile carries no object value, so 'exists' has "
            "no reference")]
    random_a = str(random.randint(10**8, 10**9 - 1))
    random_b = str(random.randint(10**8, 10**9 - 1))
    while random_b == random_a:
        random_b = str(random.randint(10**8, 10**9 - 1))

    known = ctx.get(_url(ctx, path, valid))
    unknown_a = ctx.get(_url(ctx, path, random_a))
    unknown_b = ctx.get(_url(ctx, path, random_b))
    known_status, known_len = _shape(known)
    a_status, a_len = _shape(unknown_a)
    b_status, b_len = _shape(unknown_b)
    if 0 in (known_status, a_status, b_status):
        return [Result(
            NAME, CATEGORY, "blocked",
            "A comparison request failed at the transport level",
            f"{path}: known={known_status}, random_a={a_status}, "
            f"random_b={b_status}; rerun")]
    evidence = (f"{path}: known id {valid} -> {known_status} ({known_len} bytes); "
                f"random {random_a} -> {a_status} ({a_len} bytes); "
                f"random {random_b} -> {b_status} ({b_len} bytes)")
    if a_status != b_status:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The two random ids answered differently, so the route is unstable",
            evidence + "; a finding needs both random ids to agree",
            url=_url(ctx, path, random_a), status=a_status)]
    if known_status == a_status:
        return [Result(
            NAME, CATEGORY, "negative",
            "The route answers a known and an unknown id the same way",
            evidence + "; there is no existence oracle to read",
            url=_url(ctx, path, valid), status=known_status)]
    auth = known_status in (401, 403)
    return [Result(
        NAME, CATEGORY, "candidate",
        ("An authorisation response distinguishes existing from invented ids"
         if auth else "An object route distinguishes existing from invented ids"),
        evidence + "; the difference is an enumeration oracle: an unauthenticated "
        "caller learns which ids exist without reading them"
        + (" (the known id is refused, so this is not an object read)"
           if auth else ""),
        url=_url(ctx, path, random_a), status=a_status,
        raw={"known_status": known_status, "unknown_status": a_status,
             "path": path})]
