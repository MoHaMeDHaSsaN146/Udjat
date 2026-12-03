"""Does the application truncate a Unicode codepoint into a single byte?

A store that writes a value into a byte column, or a JavaScript path that uses
``fromCharCode`` above the 0xFFFF range, keeps only the low eight bits of the
codepoint.  A character chosen for that remainder therefore arrives at the
later code as a plain ASCII character a filter never saw: ``U+4E3C`` becomes
``<``, ``U+4E3E`` becomes ``>``.

This is a different transformation from NFKC folding: nothing is normalized,
the codepoint is cut.  It is observable without an exploit — send a character
whose remainder is a printable ASCII byte, wrapped in a unique ASCII frame, and
read what comes back:

* the frame returns with the low byte inside it -> the value was truncated
  -> ``candidate`` (whether a filter ran before the store is not knowable from
  outside);
* the frame returns byte-identical -> ``negative``;
* the frame does not come back -> ``inconclusive``.

The response may HTML-escape the resulting character, so an escaped frame
counts as the same observation and is recorded as escaped.  GET only, three
requests, no body stored.
"""
from __future__ import annotations

import html
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "unicode_overflow_probe"
CATEGORY = "INPVAL"
MODE = "probe"

# (codepoint, what its low byte is, label)
PROBES = (
    ("\u4e3c", "<", "U+4E3C low byte 0x3C"),
    ("\u4e3e", ">", "U+4E3E low byte 0x3E"),
    ("\u4e26", "&", "U+4E26 low byte 0x26"),
)


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "unicode_overflow")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No query parameter available for the codepoint-truncation test",
            "profile.routes.unicode_overflow (path + param) or a discovered "
            "GET route with a query string is required")]
    url = ctx.url(path)
    seen = 0
    truncated: list[tuple[str, str, str, bool]] = []
    attempts: list[str] = []
    last_status = 0
    for char, low, label in PROBES:
        suffix = uuid.uuid4().hex[:6]
        framed = f"udjat{char}mark{suffix}"
        expected = f"udjat{low}mark{suffix}"
        escaped = f"udjat{html.escape(low)}mark{suffix}"
        response = ctx.get(with_value(url, param, framed), headers=ctx.headers)
        last_status = int(response.get("status") or 0)
        if last_status == 0:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The parameter could not be reached",
                f"{param}: {response.get('error') or 'no response'}", url=url)]
        body = text(response)
        if expected in body or escaped in body:
            seen += 1
            truncated.append((char, low, label, expected not in body))
            attempts.append(f"{label}: truncated to {low!r}"
                            + (" (escaped)" if expected not in body else ""))
        elif framed in body:
            seen += 1
            attempts.append(f"{label}: unchanged")
        else:
            attempts.append(f"{label}: not reflected")
    evidence = f"{param}: " + "; ".join(attempts)
    if truncated:
        char, low, label, escaped_only = truncated[0]
        return [Result(
            NAME, CATEGORY, "candidate",
            "A Unicode codepoint is truncated to its low byte",
            evidence + f"; U+{ord(char):04X} came back as {low!r} "
            f"({label}); whether a filter ran before the store is unproven",
            url=with_value(url, param, f"udjat{char}mark"),
            status=last_status,
            raw={"param": param, "truncated": [c for c, _, _, _ in truncated],
                 "escaped": [e for _, _, _, e in truncated],
                 "forms": [f"{c}->{l}" for c, l, _, _ in truncated]})]
    if seen:
        return [Result(
            NAME, CATEGORY, "negative",
            "The value comes back byte-identical; no codepoint truncation observed",
            evidence, url=url, status=last_status)]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The parameter is not reflected, so truncation cannot be read",
        evidence, url=url)]
