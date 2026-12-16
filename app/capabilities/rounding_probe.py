"""Rounding: does a fractional quantity truncate the total in the buyer's favour?

A cart that multiplies a unit price by a fractional quantity and then truncates
the result loses a fraction of a cent per line.  At scale, or with a quantity
chosen to maximise the discarded fraction, that is a real discount the seller
did not offer.

The probe is read-only and needs a quote/pricing endpoint: it asks for the
total at quantity 1 and at a fractional quantity, then compares the second
total with the linear expectation from the first.  It sends no order, no
coupon and no payment.  A server that rejects fractional quantities is a
negative, not a failure; a server that rounds *up* is also a negative.
"""
from __future__ import annotations

import json
import urllib.parse
from decimal import Decimal, InvalidOperation

from app.capabilities.base import Context, READ_ONLY, Result

NAME = "rounding_probe"
CATEGORY = "BUSINESS"
MODE = "probe"
INTENT = READ_ONLY


def _dig(node, path: str):
    current = node
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            current = current[index] if index < len(current) else None
        else:
            return None
    return current


def _number(value) -> Decimal | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None


def _attempt(ctx: Context, url: str, cfg: dict, quantity: str) -> dict:
    field = str(cfg.get("quantity_field") or "quantity")
    extra = cfg.get("extra") if isinstance(cfg.get("extra"), dict) else {}
    values = {field: quantity, **extra}
    headers = dict(ctx.headers)
    if str(cfg.get("content_type") or "json").lower() == "form":
        body = urllib.parse.urlencode(values).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        return ctx.request("POST", url, headers=headers, intent=INTENT,
                           body=body)
    return ctx.request("POST", url, headers=headers, intent=INTENT,
                       json_body=values)


def run(ctx: Context) -> list[Result]:
    cfg = ctx.setting("rounding")
    if not isinstance(cfg, dict) or not cfg:
        return []

    path = str(cfg.get("path") or "")
    total_field = str(cfg.get("total_field") or "total")
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "settings.rounding needs a quote endpoint path",
            "a read-only pricing endpoint is required; the probe never sends "
            "an order")]

    url = ctx.url(path)
    base_qty = str(cfg.get("base_quantity") or "1")
    probe_qty = str(cfg.get("probe_quantity") or "1.005")
    first = _attempt(ctx, url, cfg, base_qty)
    second = _attempt(ctx, url, cfg, probe_qty)

    if int(first.get("status") or 0) == 0 or int(second.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "One of the two quote requests did not answer",
            f"base: status={first.get('status')} error={first.get('error', '-')}; "
            f"probe: status={second.get('status')} error={second.get('error', '-')}",
            url=url)]

    status = int(second.get("status") or 0)
    if 400 <= status < 500:
        return [Result(
            NAME, CATEGORY, "negative",
            "The quote endpoint rejected a fractional quantity",
            f"status={status}; fractional quantities are not accepted, so the "
            "truncation path is not reachable here", url=url, status=status)]

    try:
        first_body = json.loads((first.get("body") or b"{}").decode("utf-8", "replace"))
        second_body = json.loads((second.get("body") or b"{}").decode("utf-8", "replace"))
    except ValueError:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The quote response is not JSON, so the total cannot be read",
            f"content-type={(second.get('headers') or {}).get('content-type', '-')}",
            url=url, status=status)]

    total_one = _number(_dig(first_body, total_field))
    total_probe = _number(_dig(second_body, total_field))
    if total_one is None or total_probe is None:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            f"The response has no numeric {total_field!r}",
            f"base_total={_dig(first_body, total_field)!r}; "
            f"probe_total={_dig(second_body, total_field)!r}", url=url,
            status=status)]
    if total_one <= 0:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The base total is zero, so the linear expectation is undefined",
            f"{total_field}={total_one}", url=url, status=status)]

    try:
        ratio = Decimal(probe_qty) / Decimal(base_qty)
    except (InvalidOperation, ZeroDivisionError):
        return [Result(
            NAME, CATEGORY, "blocked",
            "base_quantity/probe_quantity are not valid decimals",
            f"base={base_qty!r} probe={probe_qty!r}")]

    expected = total_one * ratio
    difference = total_probe - expected
    tolerance = max(Decimal("0.001"), abs(expected) * Decimal("0.0001"))
    evidence = (
        f"quantity {base_qty} -> {total_field}={total_one}; "
        f"quantity {probe_qty} -> {total_field}={total_probe}; "
        f"linear_expected={expected.normalize()}; "
        f"difference={difference.normalize()}; tolerance={tolerance.normalize()}")

    if difference < -tolerance:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A fractional quantity produced a total below the linear price",
            evidence + "; the shortfall is consistent with truncation in the "
            "buyer's favour — a manual order at the same quantity is needed to "
            "confirm the payable amount", url=url, status=status,
            raw={"base_total": str(total_one), "probe_total": str(total_probe),
                 "expected": str(expected), "difference": str(difference)})]
    if difference > tolerance:
        return [Result(
            NAME, CATEGORY, "negative",
            "The fractional total is above the linear price",
            evidence + "; rounding is in the seller's favour, not the buyer's",
            url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "The fractional total matches the linear price within tolerance",
        evidence, url=url, status=status)]
