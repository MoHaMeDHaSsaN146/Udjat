"""Shared two-request confirmation for read-only access-control bypasses.

Not a capability (leading underscore), so it is never discovered as one.  A
module supplies the baseline URL and a list of attempts; this helper owns the
part that stops false positives: a real denial first, different content on the
attempt, unrelated-header and caller-supplied specificity controls that stay
denied, and a recheck.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, denied, ok, text

CONTROL_HEADER = "X-Udjat-Control"
_LOGIN_REDIRECT = re.compile(r"(login|signin|sign-in|auth)", re.I)


def looks_denied(resp: dict) -> bool:
    if denied(resp):
        return True
    status = int(resp.get("status") or 0)
    location = str((resp.get("headers") or {}).get("location") or "")
    return 300 <= status < 400 and bool(_LOGIN_REDIRECT.search(location))


def evaluate(ctx: Context, name: str, category: str, url: str,
             attempts: list[tuple[str, str, dict]],
             controls: list[tuple[str, str, dict]] | None = None) -> Result:
    """``attempts`` is ``(label, url, headers)`` in cheapest-first order.

    ``controls`` are additional requests that must stay denied before a hit is
    confirmed.  They exist for probes whose variant is ordinary input (a
    privilege flag, an older API version): an unrelated value of the same
    kind proves the route did not simply stop enforcing authorization.
    """
    baseline = ctx.get(url, headers=ctx.headers)
    if not looks_denied(baseline):
        return Result(name, category, "negative",
                      "Route does not deny the current session",
                      f"{url} -> {baseline.get('status')}; nothing to bypass",
                      url=url, status=int(baseline.get("status") or 0))
    hit = None
    for label, attempt_url, headers in attempts:
        resp = ctx.get(attempt_url, headers={**ctx.headers, **headers})
        if ok(resp) and text(resp).strip() != text(baseline).strip() \
                and text(resp).strip():
            hit = (label, attempt_url, resp)
            break
    if hit is None:
        return Result(name, category, "negative",
                      "No variant opened the protected route",
                      f"{url}: baseline {baseline.get('status')}, "
                      f"{len(attempts)} variants stayed denied",
                      url=url, status=int(baseline.get("status") or 0))
    label, attempt_url, resp = hit
    seen_controls: dict[str, int] = {}
    for control_label, control_url, headers in (controls or []):
        held = ctx.get(control_url, headers={**ctx.headers, **headers})
        seen_controls[control_label] = int(held.get("status") or 0)
        if not looks_denied(held):
            return Result(name, category, "candidate",
                          "Variant changed the response but a specificity "
                          "control answered",
                          f"{label}: {baseline.get('status')} -> "
                          f"{resp.get('status')}, {control_label} -> "
                          f"{held.get('status')}",
                          url=attempt_url, status=int(resp.get("status") or 0),
                          raw={"variant": label, "controls": seen_controls})
    control = ctx.get(url, headers={**ctx.headers, CONTROL_HEADER: "1"})
    again = ctx.get(url, headers=ctx.headers)
    if not looks_denied(control) or not looks_denied(again):
        return Result(name, category, "candidate",
                      "Variant changed the response but a control did not hold",
                      f"{label}: {baseline.get('status')} -> {resp.get('status')}, "
                      f"control {control.get('status')}, recheck {again.get('status')}",
                      url=attempt_url, status=int(resp.get("status") or 0),
                      raw={"variant": label, "controls": seen_controls})
    return Result(name, category, "confirmed",
                  "Protected route reached with a request variant",
                  f"{label}: {baseline.get('status')} without variant, "
                  f"{resp.get('status')} with it, control {control.get('status')}, "
                  f"recheck {again.get('status')}",
                  url=attempt_url, status=int(resp.get("status") or 0),
                  raw={"variant": label, "baseline": baseline.get("status"),
                       "bypass": resp.get("status"),
                       "control": control.get("status"),
                       "controls": seen_controls,
                       "recheck": again.get("status")})
