"""Coupon SQL injection: does one quote turn a clean rejection into a DB error?

Generic error-based detection for a coupon/voucher-style parameter. It sends
one benign value and one value with a single quote, then compares the status
and the body for database error markers. It never stacks statements, never
extracts data and never changes a record: a rejected coupon is read-only.
"""
from __future__ import annotations

import re

from app.capabilities.base import (Context, READ_ONLY, Result, nest_body,
                                   text)

NAME = "coupon_sqli"
CATEGORY = "INPVAL"
MODE = "probe"
INTENT = READ_ONLY

_ERROR_RE = re.compile(
    r"(?i)(sqlstate|syntax error|unterminated quoted|psycopg|pg_query|"
    r"sqlite3\.|mysql_fetch|mysqli|ORA-\d{4,5}|microsoft ole db|"
    r"odbc sql server|unclosed quotation|quoted string not properly)")


def run(ctx: Context) -> list[Result]:
    route = ctx.route("coupon",
                      (r"coupon|voucher|promo|discount|redeem|gift",),
                      methods=("POST",))
    field = ctx.field("coupon_field", "coupon_code")
    if not route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No coupon-like parameter in the inventory",
                       "profile.routes.coupon is required")]
    benign = str(ctx.setting("benign_value", "udjat-no-such-coupon"))
    quoted = str(ctx.setting("quote_value", benign + "'"))
    base = ctx.send("POST", ctx.url(route), headers=ctx.headers,
                    intent=INTENT, json_body=nest_body(field, benign))
    if base.get("error"):
        return [Result(NAME, CATEGORY, "blocked",
                       "Coupon baseline could not be sent",
                       str(base.get("error")), url=ctx.url(route))]
    probe = ctx.send("POST", ctx.url(route), headers=ctx.headers,
                     intent=INTENT, json_body=nest_body(field, quoted))
    if probe.get("error") or not int(probe.get("status") or 0):
        # A transport failure or an exhausted request budget is not an answer.
        # Without this guard the probe fell through to `negative`, so an
        # untested route was reported as clean (P4).
        return [Result(NAME, CATEGORY, "blocked",
                       "Coupon probe could not be sent",
                       str(probe.get("error") or "no response (status 0)"),
                       url=ctx.url(route))]
    base_body, probe_body = text(base), text(probe)
    base_error = bool(_ERROR_RE.search(base_body))
    probe_error = bool(_ERROR_RE.search(probe_body))
    if probe_error and not base_error:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "Coupon parameter reflects a database error on one quote",
            f"benign -> {base.get('status')}; quoted -> "
            f"{probe.get('status')} with a database error marker; no stacked "
            "statement was sent and no data was extracted",
            url=ctx.url(route), status=int(probe.get("status") or 0),
            raw={"benign_status": int(base.get("status") or 0),
                 "probe_status": int(probe.get("status") or 0),
                 "field": field})]
    if (int(probe.get("status") or 0) >= 500
            and int(base.get("status") or 0) < 500):
        return [Result(
            NAME, CATEGORY, "candidate",
            "One quote turned a clean rejection into a server error",
            f"benign -> {base.get('status')}; quoted -> "
            f"{probe.get('status')} without a named SQL marker; review the "
            "handler before calling this injection",
            url=ctx.url(route), status=int(probe.get("status") or 0),
            raw={"benign_status": int(base.get("status") or 0),
                 "probe_status": int(probe.get("status") or 0)})]
    return [Result(NAME, CATEGORY, "negative",
                   "One quote did not produce a database error",
                   f"benign -> {base.get('status')}, quoted -> "
                   f"{probe.get('status')}; no SQL marker",
                   url=ctx.url(route), status=int(probe.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
