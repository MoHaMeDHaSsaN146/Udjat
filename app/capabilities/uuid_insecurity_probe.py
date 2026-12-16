"""Identifiers that carry a timestamp, so the next one can be guessed.

A version-1 UUID embeds the clock and the node, and a version-7 UUID embeds a
millisecond timestamp in its high bits.  Both are ordered: from two identifiers
a caller can estimate the creation time of every other object and, for v1, the
sequence.  Version 4 is random and version 3/5 is a hash of a namespace, so
neither leaks the next value.

The probe reads identifiers out of a response and reports the versions it sees.
It sends one GET and stores no identifier in full.

* any v1 or v7 -> ``candidate`` (time-ordered identifiers);
* only v4/v3/v5 -> ``negative``;
* no UUID in the response -> ``inconclusive``.

GET only, one request.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "uuid_insecurity_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_UUID = re.compile(
    r"\b([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f])[0-9a-f]{3}-"
    r"([0-9a-f])[0-9a-f]{3}-[0-9a-f]{12}\b", re.I)
_HINT = re.compile(r"(api|users|items|objects|records|orders|list)", re.I)


def _endpoint(ctx: Context) -> str:
    explicit = (ctx.profile.get("routes") or {}).get("uuid")
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path:
            return path
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and _HINT.search(path):
            return path
    return ""


def run(ctx: Context) -> list[Result]:
    path = _endpoint(ctx)
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No endpoint available for the identifier test",
            "profile.routes.uuid or a discovered GET route that lists objects is "
            "required")]
    url = ctx.url(path)
    response = ctx.get(url, headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The endpoint could not be reached",
            f"{path}: {response.get('error') or 'no response'}", url=url)]
    body = text(response)
    versions: dict[str, int] = {}
    for match in _UUID.finditer(body):
        version = match.group(3).lower()
        versions[version] = versions.get(version, 0) + 1
    total = sum(versions.values())
    evidence = (f"{path}: status={status}, uuids={total}, "
                f"versions={sorted(versions)}")
    if not total:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "No UUID appears in the response",
            evidence, url=url, status=status)]
    ordered = [v for v in versions if v in ("1", "7")]
    if ordered:
        return [Result(
            NAME, CATEGORY, "candidate",
            "Identifiers are time-ordered, so the next one is guessable",
            evidence + f"; version(s) {sorted(ordered)} embed a timestamp and a "
            f"node, which orders objects by creation time",
            url=url, status=status,
            raw={"versions": sorted(versions), "count": total})]
    return [Result(
        NAME, CATEGORY, "negative",
        "Identifiers are random or namespaced, not time-ordered",
        evidence, url=url, status=status)]
