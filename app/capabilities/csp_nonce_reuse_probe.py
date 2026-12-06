"""Is the CSP nonce the same in two independent responses?

A nonce exists to make every response unique: a value an attacker can predict
cannot protect injected markup.  Read-only: the same declared page is fetched
twice with ``Cache-Control: no-cache`` and the nonce is taken from the policy
(``'nonce-…'``) and, when the policy does not carry it, from a ``nonce``
attribute in the document.

Two equal nonces are a ``candidate`` only when the two answers are not the same
cached object: an ``Age`` above zero or a cache ``HIT`` is ``inconclusive``,
because a replayed response says nothing about how the nonce is generated.
The nonce is never printed in full — a length and a short prefix are enough to
reproduce the finding without handing out a reusable value.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "csp_nonce_reuse_probe"
CATEGORY = "CONFIG"
MODE = "probe"

_NONCE_POLICY = re.compile(r"'nonce-([A-Za-z0-9+/=_-]{8,})'")
_NONCE_ATTR = re.compile(r"\bnonce\s*=\s*['\"]([A-Za-z0-9+/=_-]{8,})['\"]",
                         re.I)


def _headers(response: dict) -> dict[str, str]:
    return {str(key).lower(): str(value)
            for key, value in (response.get("headers") or {}).items()}


def _nonce(response: dict) -> tuple[str, str]:
    """``(nonce, source)`` — the policy wins over a document attribute."""
    policy = _headers(response).get("content-security-policy", "")
    match = _NONCE_POLICY.search(policy)
    if match:
        return match.group(1), "header"
    match = _NONCE_ATTR.search(text(response))
    if match:
        return match.group(1), "attribute"
    return "", ""


def _replay(headers: dict[str, str]) -> bool:
    age = headers.get("age", "").strip()
    if age.isdigit() and int(age) > 0:
        return True
    cache = (headers.get("x-cache", "") + " " +
             headers.get("cf-cache-status", "")).lower()
    return "hit" in cache


def _preview(value: str) -> str:
    return f"{value[:4]}…({len(value)} chars)"


def run(ctx: Context) -> list[Result]:
    route = ctx.route("csp_nonce") or "/"
    url = ctx.url(route)
    headers = {**ctx.headers, "Cache-Control": "no-cache, no-store",
               "Pragma": "no-cache"}
    first = ctx.get(url, headers=headers)
    first_status = int(first.get("status") or 0)
    if first_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page could not be fetched",
            f"GET {route}: status={first_status}; "
            f"{first.get('error') or 'no response'}",
            url=url)]
    if not 200 <= first_status < 300:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page answered without a document to compare",
            f"GET {route}: status={first_status}", url=url,
            status=first_status)]

    # A ``nonce`` attribute without a policy is inert: the browser does not
    # enforce it.  Comparing two inert attributes would report a "CSP nonce"
    # that no CSP exists to reuse, so the policy is the precondition, not the
    # attribute.
    policy = _headers(first).get("content-security-policy", "")
    if not _NONCE_POLICY.search(policy):
        return [Result(
            NAME, CATEGORY, "negative",
            "The response carries no CSP nonce to compare",
            f"GET {route}: status={first_status}; "
            f"policy={'present' if policy else 'absent'}; "
            "a nonce attribute without a policy is inert",
            url=url, status=first_status)]

    second = ctx.get(url, headers=headers)
    second_status = int(second.get("status") or 0)
    statuses = (first_status, second_status)
    if second_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page could not be fetched twice",
            f"GET {route}: statuses={statuses}; "
            f"{second.get('error') or 'no response'}",
            url=url)]
    if not 200 <= second_status < 300:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The page answered without a document to compare",
            f"GET {route}: statuses={statuses}", url=url,
            status=first_status)]

    first_nonce, first_source = _nonce(first)
    second_nonce, second_source = _nonce(second)
    evidence = (f"GET {route}: statuses={statuses}; "
                f"nonce_1={_preview(first_nonce) if first_nonce else '-'}"
                f"/{first_source or 'none'}; "
                f"nonce_2={_preview(second_nonce) if second_nonce else '-'}"
                f"/{second_source or 'none'}")
    if not first_nonce or not second_nonce:
        return [Result(
            NAME, CATEGORY, "negative",
            "There is no nonce to compare",
            evidence + "; a policy without a nonce is reported by "
            "csp_weakness_probe, not here", url=url, status=statuses[0])]
    if first_nonce != second_nonce:
        return [Result(
            NAME, CATEGORY, "negative",
            "Each response carries its own nonce",
            evidence + "; the two values differ, so the nonce is per response",
            url=url, status=statuses[0])]
    if _replay(_headers(second)) or _replay(_headers(first)):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The two answers may be the same cached object",
            evidence + "; an Age or a cache HIT means the equality does not "
            "prove a static nonce", url=url, status=statuses[0])]
    return [Result(
        NAME, CATEGORY, "candidate",
        "The CSP nonce is identical in two responses",
        evidence + "; two uncached answers share one nonce, so the value is "
        "predictable and cannot protect injected markup",
        url=url, status=statuses[0],
        raw={"source": first_source, "nonce_length": len(first_nonce)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
