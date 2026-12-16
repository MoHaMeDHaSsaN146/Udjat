"""Does the application fold a value into a different form after reading it?

A filter that blocks ``<`` or ``..`` sees only a harmless-looking equivalent
when the value arrives as a fullwidth or ligature character, and the code that
runs after normalization receives the character the filter meant to block
(validate-before-canonicalize).  The first half of that problem is observable
without any exploit: send a character that has a plain equivalent and see what
comes back.

Each probe is wrapped in a unique ASCII frame (``udjat`` + character + ``mark``)
so the check never matches a stray letter in the page.  Three outcomes:

* the frame comes back with the plain equivalent -> the application normalizes
  -> ``candidate`` (whether a filter sits in front of it is not knowable from
  outside);
* the frame comes back byte-identical -> ``negative``;
* the frame does not come back at all -> ``inconclusive`` (nothing to read).

GET only, three requests, no body stored.
"""
from __future__ import annotations

import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "unicode_normalization_probe"
CATEGORY = "INPVAL"
MODE = "probe"

# (probe character, its plain equivalent, what the transformation is called)
PROBES = (
    ("\ufb01", "fi", "NFKC/NFKD ligature folding"),
    ("\uff1c", "<", "NFKC fullwidth folding"),
    ("\u00b2", "2", "NFKC superscript folding"),
)


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "unicode_normalization")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No query parameter available for the normalization test",
            "profile.routes.unicode_normalization (path + param) or a "
            "discovered GET route with a query string is required")]
    url = ctx.url(path)
    seen = 0
    folded: list[tuple[str, str, str]] = []
    attempts: list[str] = []
    last_status = 0
    for char, plain, label in PROBES:
        suffix = uuid.uuid4().hex[:6]
        framed = f"udjat{char}mark{suffix}"
        expected = f"udjat{plain}mark{suffix}"
        response = ctx.get(with_value(url, param, framed), headers=ctx.headers)
        last_status = int(response.get("status") or 0)
        if last_status == 0:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The parameter could not be reached",
                f"{param}: {response.get('error') or 'no response'}", url=url)]
        body = text(response)
        if expected in body:
            seen += 1
            folded.append((char, plain, label))
            attempts.append(f"{label}: folded")
        elif framed in body:
            seen += 1
            attempts.append(f"{label}: unchanged")
        else:
            attempts.append(f"{label}: not reflected")
    evidence = f"{param}: " + "; ".join(attempts)
    if folded:
        char, plain, label = folded[0]
        return [Result(
            NAME, CATEGORY, "candidate",
            "The application rewrites a value into its plain equivalent",
            evidence + f"; U+{ord(char):04X} came back as {plain!r} "
            f"({label}); whether a filter ran before this is unproven",
            url=with_value(url, param, f"udjat{char}mark"),
            status=last_status,
            raw={"param": param, "folded": [c for c, _, _ in folded],
                 "forms": [f"{c}->{p}" for c, p, _ in folded]})]
    if seen:
        return [Result(
            NAME, CATEGORY, "negative",
            "The value comes back byte-identical; no normalization observed",
            evidence, url=url, status=last_status)]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The parameter is not reflected, so normalization cannot be read",
        evidence, url=url)]
