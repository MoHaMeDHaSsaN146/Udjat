"""Refund without return: can an order be marked returned and refunded directly?

Generic business-logic surface: create one cheapest order, then update its
status to the configured returned value and watch the credit balance. A credit
increase equal to the product price confirms the refund path without the
return step. State-changing, so gated behind ``allow_state_change``.
"""
from __future__ import annotations

from app.capabilities._pricing import resolve_price
from app.capabilities.base import (Context, ReadyRequest, Result, dossier, ok,
                                   payload)

NAME = "refund_without_return"
CATEGORY = "BUSLOGIC"
MODE = "gated"


def _credit(ctx: Context, route: str, field: str):
    if not route:
        return None
    resp = ctx.get(ctx.url(route), headers=ctx.headers)
    if not ok(resp):
        return None
    body = payload(resp)
    if isinstance(body, dict):
        try:
            return float(body.get(field))
        except (TypeError, ValueError):
            return None
    return None


def run(ctx: Context) -> list[Result]:
    create = ctx.route("order_create", (r"orders?$|checkout|cart",),
                       methods=("POST",))
    update = ctx.route("order_update", (r"orders?|order",), methods=("PUT",))
    credit_route = str((ctx.profile.get("routes") or {}).get("credit_read") or "")
    product = ctx.value("product_id")
    fallback_price = float(ctx.setting("price", 0) or 0)
    status_field = ctx.field("status", "status")
    returned = str(ctx.setting("returned_value", "returned"))
    credit_field = ctx.field("credit", "available_credit")
    if not create or not update or not credit_route or not product:
        return [Result(NAME, CATEGORY, "blocked",
                       "Refund surface is incomplete",
                       "profile needs order_create, order_update, credit_read "
                       "and objects.product_id")]
    steps = [
        f"POST {ctx.url(create)} product_id={product} quantity=1",
        f"PUT {ctx.url(update).replace('{order_id}', '<id>')} "
        f"{status_field}={returned}",
        "read the credit balance before and after",
    ]
    update_url = ctx.url(update)
    for token in ("{order_id}", "<order_id>", "{id}", "<id>"):
        update_url = update_url.replace(token, "<order-id>")
    manual = [
        ReadyRequest("POST", ctx.url(create),
                     headers={**ctx.headers,
                              "Content-Type": "application/json"},
                     body={"product_id": product, "quantity": 1}),
        ReadyRequest("PUT", update_url,
                     headers={**ctx.headers,
                              "Content-Type": "application/json"},
                     body={status_field: returned}),
    ]
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Refund without return needs order creation", steps,
            "state-changing order flow withheld", requests=manual,
            expected=(f"After the PUT, GET {credit_route} shows the balance "
                      f"raised by exactly one product price ({fallback_price} "
                      "in this profile) without any return/shipment proof."),
            false_positive=("A 2xx on the status update without a matching "
                            "credit change is not a refund; a 409/422 asking "
                            "for return proof is a negative."),
            limits=["The POST creates a real order on the target; cancel or "
                    "delete it afterwards.",
                    "Use the declared test account; balances may be "
                    "persistent."])]
    before = _credit(ctx, credit_route, credit_field)
    created = ctx.send("POST", ctx.url(create), headers=ctx.headers,
                       json_body={"product_id": product, "quantity": 1})
    if not ok(created):
        return [Result(NAME, CATEGORY, "blocked",
                       "Test order was not created",
                       f"POST -> {created.get('status')}", url=ctx.url(create),
                       status=int(created.get("status") or 0))]
    # The refund restores the purchase price, so the baseline is the balance
    # AFTER the order was paid for -- not the pre-order balance (comparing
    # those two nets to zero and hides the refund).
    spent = _credit(ctx, credit_route, credit_field)
    price = resolve_price(ctx, product, created, before, fallback_price)
    body = payload(created) or {}
    order_id = str(body.get("id") or body.get("order_id") or "")
    template = update
    if "{" in template or "<" in template:
        if not order_id:
            return [Result(NAME, CATEGORY, "blocked",
                           "Order id was not returned by the create call",
                           "cannot address the update route")]
        import re
        template = re.sub(r"\{[^}]+\}|<[^>]+>", order_id, template, count=1)
    updated = ctx.send("PUT", ctx.url(template), headers=ctx.headers,
                       json_body={status_field: returned})
    if not ok(updated):
        return [Result(NAME, CATEGORY, "blocked",
                       "Order status update was rejected",
                       f"PUT -> {updated.get('status')}",
                       url=ctx.url(template),
                       status=int(updated.get("status") or 0))]
    after = _credit(ctx, credit_route, credit_field)
    if spent is None or after is None:
        return [Result(NAME, CATEGORY, "candidate",
                       "Status update succeeded but credit could not be read",
                       "the refund amount is unverified",
                       url=ctx.url(template),
                       status=int(updated.get("status") or 0))]
    refund = round(after - spent, 2)
    if price and abs(refund - price) < 0.01:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "Order was refunded without a return step",
            f"create -> 200, PUT {status_field}={returned} -> 200; credit "
            f"before {before}, after order {spent}, after update {after} "
            f"(refund {refund} = price {price}): the purchase was refunded "
            "without a return",
            url=ctx.url(template),
            status=int(updated.get("status") or 0), critical=True,
            raw={"credit_before": before, "credit_after_order": spent,
                 "credit_after": after, "refund": refund, "price": price})]
    return [Result(NAME, CATEGORY, "candidate",
                   "Status update changed the balance but not by one price",
                   f"credit after order {spent} -> {after} "
                   f"(refund {refund}, price {price})",
                   url=ctx.url(template),
                   status=int(updated.get("status") or 0),
                   raw={"credit_before": before, "credit_after_order": spent,
                        "credit_after": after, "refund": refund,
                        "price": price})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
