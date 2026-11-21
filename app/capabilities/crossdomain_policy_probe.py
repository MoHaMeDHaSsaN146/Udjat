"""A cross-domain policy file that lets any origin read responses.

``/crossdomain.xml`` is fetched by Flash and Silverlight clients before a
cross-origin request.  A policy with ``<allow-access-from domain="*"/>`` lets
any site read the response of any request the client can make to this host,
which turns an otherwise same-origin API into a cross-origin one.

One GET for the policy file, one for the Silverlight equivalent when the first
is absent.  The verdict is about the file's content, not about whether a client
still exists that reads it: a wildcard policy is a standing permission, and the
operator decides whether the deployment still matters.

* no policy file -> ``negative`` (nothing to read);
* a policy with a wildcard domain -> ``candidate`` (any origin may read);
* a policy with only named domains -> ``negative``;
* a policy that cannot be parsed -> ``inconclusive``.

GET only, at most two requests, no body stored.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "crossdomain_policy_probe"
CATEGORY = "CONFIG"
MODE = "probe"

FILES = ("/crossdomain.xml", "/clientaccesspolicy.xml")
_WILDCARD = re.compile(
    r"""allow-access-from[^>]*domain\s*=\s*["']\s*\*\s*["']""", re.I)
_ANY_DOMAIN = re.compile(
    r"""<domain[^>]*uri\s*=\s*["']\s*\*\s*["']""", re.I)
_ALLOW = re.compile(r"allow-access-from|<domain", re.I)


def run(ctx: Context) -> list[Result]:
    results: list[Result] = []
    tried: list[str] = []
    for path in FILES:
        url = ctx.url(path)
        response = ctx.get(url, headers=ctx.headers)
        status = int(response.get("status") or 0)
        tried.append(f"{path}={status or 'error'}")
        if status == 0:
            return [Result(
                NAME, CATEGORY, "blocked",
                "The policy file could not be reached",
                f"{path}: {response.get('error') or 'no response'} "
                f"({'; '.join(tried)})", url=url)]
        if status == 404 or status == 403:
            continue
        body = text(response)
        if not (200 <= status < 300):
            results.append(Result(
                NAME, CATEGORY, "inconclusive",
                "The policy path answered with a status that is not a document",
                f"{path}: status={status}; {', '.join(tried)}", url=url,
                status=status))
            continue
        wildcard = bool(_WILDCARD.search(body) or _ANY_DOMAIN.search(body))
        evidence = (f"{path}: status={status}, bytes={len(body)}, "
                    f"wildcard={wildcard}, allow_rules={len(_ALLOW.findall(body))}")
        if wildcard:
            results.append(Result(
                NAME, CATEGORY, "candidate",
                "A cross-domain policy lets any origin read this host",
                evidence + "; a wildcard domain in the policy is a standing "
                "permission for every site, not only the intended one",
                url=url, status=status,
                raw={"path": path, "wildcard": True}))
            continue
        if _ALLOW.search(body):
            results.append(Result(
                NAME, CATEGORY, "negative",
                "The policy names its allowed origins",
                evidence, url=url, status=status))
            continue
        results.append(Result(
            NAME, CATEGORY, "inconclusive",
            "The file is served but carries no recognisable policy rule",
            evidence, url=url, status=status))
    if results:
        return results[:1]
    return [Result(
        NAME, CATEGORY, "negative",
        "No cross-domain policy file is served",
        "; ".join(tried) or "no policy path answered")]
