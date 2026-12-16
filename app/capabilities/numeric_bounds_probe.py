"""Numbers outside the declared range, on a read-only endpoint.

Quantity and price fields are validated in the browser and re-checked — or not —
on the server.  A quote or preview endpoint is the safe place to ask: it
computes a total without committing an order.  The probe sends a baseline of
``1`` and then four out-of-range shapes; a value the server accepts where the
baseline was also accepted, and which changes the response, is a candidate.

The ceiling is deliberate: accepting ``-1`` is not proof of a negative-total
exploit, only proof that the bound is not enforced on this route.  Turning it
into ``confirmed`` needs an order, which is state-changing and therefore a
dossier.

GET only, five requests, no body written.
"""
from __future__ import annotations

from app.capabilities.base import Context, Result, text

NAME = "numeric_bounds_probe"
CATEGORY = "BUSLOGIC"
MODE = "probe"

SHAPES = ("0", "-1", "1e9", "2147483648")


def run(ctx: Context) -> list[Result]:
    routes = ctx.profile.get("routes") or {}
    spec = routes.get("numeric_bounds")
    if isinstance(spec, dict):
        path = str(spec.get("path") or "")
        param = str(spec.get("param") or ctx.field("param", "quantity"))
    elif isinstance(spec, str):
        path, param = spec, ctx.field("param", "quantity")
    else:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No quote or preview endpoint is declared",
            "profile.routes.numeric_bounds {path, param} is required: the probe "
            "never guesses a cart or checkout route")]
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The endpoint or the parameter is missing",
            f"path={path!r}, param={param!r}")]
    base = ctx.url(path)
    separator = "&" if "?" in base else "?"

    def ask(value: str):
        url = f"{base}{separator}{param}={value}"
        response = ctx.get(url)
        return url, int(response.get("status") or 0), text(response)

    baseline_url, baseline_status, baseline_body = ask("1")
    if baseline_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The quote endpoint could not be reached",
            f"{path}: no response", url=baseline_url)]
    if not (200 <= baseline_status < 300):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The baseline value was not accepted, so the range cannot be judged",
            f"{path}: status={baseline_status} for {param}=1", url=baseline_url)]
    seen: list[str] = []
    for value in SHAPES:
        url, status, body = ask(value)
        accepted = 200 <= status < 300
        changed = body != baseline_body
        seen.append(f"{param}={value}->{status}/{'changed' if changed else 'same'}")
        if accepted and changed:
            return [Result(
                NAME, CATEGORY, "candidate",
                f"The quote accepts an out-of-range value ({value})",
                f"{path}: " + "; ".join(seen) + f"; baseline={baseline_status}/"
                f"{len(baseline_body)}b — the bound is not enforced on this route; "
                f"whether it becomes a negative total needs an order (dossier)",
                url=url, status=status,
                raw={"value": value, "shapes": seen})]
    return [Result(
        NAME, CATEGORY, "negative",
        "Every out-of-range value was rejected or ignored",
        f"{path}: " + "; ".join(seen), url=baseline_url)]
