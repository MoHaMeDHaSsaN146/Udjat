"""A payment link that authorizes by possession alone.

Payment providers hand the merchant a URL the buyer is redirected to.  If that
URL renders the order — items, amount, address — to anyone who holds it, then
the link is a bearer token: forwarded, logged or guessed, it exposes the order,
and sometimes lets the holder pay or cancel it.

The probe fetches the link twice: once with no session at all, once with the
operator's session.  It never pays, never cancels, never posts.

* anonymous 2xx with order-shaped content -> ``candidate`` (possession is the
  only credential);
* anonymous denied, session allowed -> ``negative`` (the link is bound);
* both denied -> ``blocked`` (the link is expired or single-use, which is good).

GET only, two requests, no body stored.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "payment_link_probe"
CATEGORY = "BUSLOGIC"
MODE = "probe"

_ORDER_SHAPE = re.compile(
    r"(order|invoice|amount|total|price|currency|checkout|payment)", re.I)


def _link(ctx: Context) -> str:
    spec = (ctx.profile.get("routes") or {}).get("payment_link")
    if isinstance(spec, str):
        return spec.strip()
    if isinstance(spec, dict):
        return str(spec.get("url") or spec.get("path") or "").strip()
    return str((ctx.profile.get("objects") or {}).get("payment_link") or "").strip()


def run(ctx: Context) -> list[Result]:
    link = _link(ctx)
    if not link:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No payment link supplied",
            "profile.routes.payment_link (a URL the operator captured from "
            "their own test order); nothing is guessed")]
    url = link if link.lower().startswith(("http://", "https://")) else ctx.url(link)
    anonymous = ctx.get(url, headers={})
    if int(anonymous.get("status") or 0) == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The payment link could not be reached",
            f"{url}: {anonymous.get('error') or 'no response'}", url=url)]
    session = ctx.get(url, headers=ctx.headers)
    anon_status = int(anonymous.get("status") or 0)
    sess_status = int(session.get("status") or 0)
    anon_body = text(anonymous)
    evidence = (f"anonymous={anon_status}/{len(anon_body)}b; "
                f"session={sess_status}/{len(text(session))}b; "
                f"order_shape={bool(_ORDER_SHAPE.search(anon_body))}")
    if not (200 <= anon_status < 300):
        if 200 <= sess_status < 300:
            return [Result(
                NAME, CATEGORY, "negative",
                "The link needs a session; possession alone is not enough",
                evidence, url=url, status=anon_status)]
        return [Result(
            NAME, CATEGORY, "blocked",
            "The link answers neither anonymously nor with the session",
            evidence + "; expired or single-use, which is the safe outcome",
            url=url, status=anon_status)]
    if _ORDER_SHAPE.search(anon_body):
        return [Result(
            NAME, CATEGORY, "candidate",
            "The payment link renders order data without a session",
            evidence + "; anyone holding the URL sees the order. Paying or "
            "cancelling through it is a manual step and is not attempted here",
            url=url, status=anon_status,
            raw={"anonymous_bytes": len(anon_body)})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The link is anonymous but carries no order data",
        evidence, url=url, status=anon_status)]
