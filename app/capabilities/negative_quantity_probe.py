"""A negative quantity accepted by a quote, lowering the total.

A cart that accepts ``quantity=-1`` subtracts the item's price instead of adding
it, and the order total falls below what the items are worth.  The dangerous
half — sending that cart to checkout — is a purchase and stays manual.  The
safe half is the *quote*: a preview endpoint that prices a basket without
committing it.

This probe therefore refuses to guess.  It runs only when the profile names a
quote/preview endpoint explicitly, sends two requests (``quantity=1`` and
``quantity=-1``), and compares the totals the server computes itself.  It never
calls a checkout, order or payment path.

* negative total below the baseline -> ``candidate``;
* the same total, or a rejection -> ``negative``;
* no total in the response -> ``inconclusive``;
* no declared quote endpoint -> ``blocked`` (the probe does not guess one).
"""
from __future__ import annotations

import json
import re

from app.capabilities.base import (Context, READ_ONLY, Result, payload,
                                   text)

NAME = "negative_quantity_probe"
CATEGORY = "BUSLOGIC"
MODE = "probe"
INTENT = READ_ONLY

_TOTAL_KEYS = ("grand_total", "grandtotal", "total", "amount", "subtotal",
               "price", "total_price")
_NUMBER = re.compile(r"-?\d+(?:[.,]\d+)?")


def _spec(ctx: Context) -> dict:
    spec = (ctx.profile.get("routes") or {}).get("quote")
    if isinstance(spec, dict) and spec.get("path") and spec.get("param"):
        return spec
    return {}


def _total(response: dict) -> float | None:
    node = payload(response)
    if isinstance(node, dict):
        stack = [node]
        while stack:
            current = stack.pop()
            if isinstance(current, dict):
                for key, value in current.items():
                    if str(key).lower() in _TOTAL_KEYS:
                        try:
                            return float(str(value).replace(",", "."))
                        except (TypeError, ValueError):
                            pass
                    if isinstance(value, (dict, list)):
                        stack.append(value)
            elif isinstance(current, list):
                stack.extend(current[:20])
    match = _NUMBER.search(text(response))
    return float(match.group(0).replace(",", ".")) if match else None


def _ask(ctx: Context, spec: dict, quantity: str) -> dict:
    path = str(spec["path"])
    param = str(spec["param"])
    method = str(spec.get("method") or "GET").upper()
    if method == "POST":
        return ctx.send("POST", ctx.url(path), headers=ctx.headers,
                        intent=INTENT, json_body={param: quantity})
    separator = "&" if "?" in path else "?"
    return ctx.get(ctx.url(path + separator + param + "=" + quantity),
                   headers=ctx.headers)


def run(ctx: Context) -> list[Result]:
    spec = _spec(ctx)
    if not spec:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No quote endpoint declared, and this probe does not guess one",
            "profile.routes.quote = {path, param, method?} pointing at a "
            "preview/quote that prices a basket without committing it; a cart "
            "or checkout path is deliberately not used")]
    baseline = _ask(ctx, spec, "1")
    if int(baseline.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The quote endpoint could not be reached",
            f"{spec['param']}: {baseline.get('error') or 'no response'}",
            url=ctx.url(str(spec["path"])))]
    negative = _ask(ctx, spec, "-1")
    base_total = _total(baseline)
    neg_total = _total(negative)
    evidence = (f"{spec['param']}: quantity=1 -> status="
                f"{baseline.get('status')}, total={base_total}; "
                f"quantity=-1 -> status={negative.get('status')}, "
                f"total={neg_total}")
    if int(negative.get("status") or 0) >= 400:
        return [Result(
            NAME, CATEGORY, "negative",
            "The negative quantity is rejected",
            evidence, url=ctx.url(str(spec["path"])),
            status=int(negative.get("status") or 0))]
    if base_total is None or neg_total is None:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "No total could be read from the quote",
            evidence, url=ctx.url(str(spec["path"])))]
    if neg_total < base_total:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A negative quantity lowers the quoted total",
            evidence + f"; delta={round(neg_total - base_total, 2)}. The quote "
            f"is not the order: sending this to checkout is a manual step and "
            f"is not attempted here",
            url=ctx.url(str(spec["path"])),
            status=int(negative.get("status") or 0),
            raw={"baseline_total": base_total, "negative_total": neg_total})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The quoted total does not fall with a negative quantity",
        evidence, url=ctx.url(str(spec["path"])),
        status=int(negative.get("status") or 0))]
