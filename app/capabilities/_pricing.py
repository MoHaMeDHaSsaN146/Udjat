"""Resolve a product price from the target before using the profile fallback.

The refund and balance-inflation capabilities must compare a refund against the
price the target actually charged. A profile price is only a fallback for
targets whose catalog or create-order response is unavailable. This module is
private (``_`` prefix) so capability auto-discovery does not treat it as a
capability.
"""
from __future__ import annotations

from app.capabilities.base import Context, ok, payload


def _as_price(value):
    try:
        price = float(value)
    except (TypeError, ValueError):
        return None
    return round(price, 2) if price > 0 else None


def _walk(node):
    """Yield every dict in a bounded JSON tree (catalog shapes vary)."""
    if isinstance(node, dict):
        yield node
        for value in node.values():
            if isinstance(value, (dict, list)):
                yield from _walk(value)
    elif isinstance(node, list):
        for item in node[:50]:
            yield from _walk(item)


def catalog_price(ctx: Context, product_id: str):
    """Read one product's price from ``routes.product_catalog`` when present."""
    route = str((ctx.profile.get("routes") or {}).get("product_catalog") or "")
    if not route or not product_id:
        return None
    response = ctx.get(ctx.url(route), headers=ctx.headers)
    if not ok(response):
        return None
    id_field = ctx.field("product_id_field", "id")
    price_field = ctx.field("price_field", "price")
    for item in _walk(payload(response)):
        if str(item.get(id_field)) == str(product_id):
            price = _as_price(item.get(price_field))
            if price:
                return price
    return None


def response_price(ctx: Context, created: dict | None, before):
    """Use a price field, nested product price, or the credit debited by the order."""
    body = payload(created)
    if not isinstance(body, dict):
        return None
    price_field = ctx.field("price", "price")
    direct = _as_price(body.get(price_field))
    if direct:
        return direct
    product = body.get("product")
    if isinstance(product, dict):
        nested = _as_price(product.get(price_field))
        if nested:
            return nested
    credit = body.get(ctx.field("credit", "available_credit"))
    if credit is None:
        credit = body.get("credit")
    if before is not None and credit is not None:
        try:
            paid = round(float(before) - float(credit), 2)
        except (TypeError, ValueError):
            paid = 0
        if paid > 0:
            return paid
    return None


def resolve_price(ctx: Context, product_id: str, created: dict | None = None,
                  before=None, fallback=0.0) -> float:
    """Catalog -> create-order response -> profile fallback; 0 when unknown."""
    for value in (catalog_price(ctx, product_id),
                  response_price(ctx, created, before) if created else None,
                  _as_price(fallback)):
        if value:
            return value
    return 0.0


__all__ = ["catalog_price", "response_price", "resolve_price"]
