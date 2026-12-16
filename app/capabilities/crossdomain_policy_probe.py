"""Capability wrapper over the shared cross-domain policy probe.

The judgement and the two-path request order live in ``_crossdomain.probe``;
this module only supplies the capability transport and maps its vocabulary
(``confirmed`` -> ``candidate``, ``not_found`` -> ``negative``) so the
capability keeps reporting an observation, not a playbook confirmation.

``/crossdomain.xml`` is fetched by Flash and Silverlight clients before a
cross-origin request; ``/clientaccesspolicy.xml`` is the Silverlight name for
the same standing permission.  A policy naming ``*`` lets any site read any
response this host serves.  The verdict is about the file's content, not about
whether a client that reads it still exists.

GET only, at most two requests, no body stored.
"""
from __future__ import annotations

from app.capabilities import _crossdomain
from app.capabilities.base import Context, Result, text

NAME = "crossdomain_policy_probe"
CATEGORY = "CONFIG"
MODE = "probe"

FILES = _crossdomain.FILES
_VERDICT = {"confirmed": "candidate", "not_found": "negative",
            "inconclusive": "inconclusive", "blocked": "blocked"}


def run(ctx: Context) -> list[Result]:
    def fetch(url: str) -> dict:
        response = ctx.get(url, headers=ctx.headers)
        return {"status": int(response.get("status") or 0),
                "headers": response.get("headers") or {},
                "body": text(response),
                "error": response.get("error")}

    outcome = _crossdomain.probe(fetch, ctx.base_url)
    verdict = _VERDICT.get(outcome["verdict"], "inconclusive")
    return [Result(
        NAME, CATEGORY, verdict, outcome["title"], outcome["evidence"],
        url=outcome.get("url") or "", status=int(outcome.get("status") or 0),
        raw={"path": outcome.get("path") or "", "root": outcome.get("root") or "",
             "wildcard": bool(outcome.get("wildcard")),
             "allow_rules": int(outcome.get("allow_rules") or 0)})]
