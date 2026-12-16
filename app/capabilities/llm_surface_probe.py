"""LLM surface: is the model catalogue readable without credentials?

The first step of a web LLM attack is mapping the APIs the model can reach.
An OpenAI-compatible deployment exposes ``GET /v1/models``; when that answers
anonymously, the model names and the API shape are public before any prompt is
sent.  This probe reads only that catalogue: one GET, no prompt, no chat
completion, no tool call, no token spend.

A declared route is required (``profile.routes.llm``): the probe does not guess
an LLM path on an arbitrary host.  The route may be the models endpoint itself
or the API base; ``/models`` is appended in the second case.

Verdicts:
  * 200 with a model list -> ``confirmed`` (catalogue readable anonymously);
  * 401/403 -> ``blocked`` (the surface exists but is gated);
  * 404 or a non-catalogue JSON -> ``negative``;
  * no declared route -> ``blocked``.

Prompt injection, indirect injection, excessive agency and insecure output
handling need a live model and untrusted content; they stay dossiers, not
automatic probes.
"""
from __future__ import annotations

from app.capabilities.base import Context, Result, payload

NAME = "llm_surface_probe"
CATEGORY = "API"
MODE = "probe"


def _route(ctx: Context) -> str:
    spec = (ctx.profile.get("routes") or {}).get("llm")
    if isinstance(spec, str):
        return spec.strip()
    if isinstance(spec, dict):
        return str(spec.get("path") or "").strip()
    return ""


def _models_url(ctx: Context, route: str) -> str:
    url = ctx.url(route)
    if url.rstrip("/").lower().endswith("/models"):
        return url
    return url.rstrip("/") + "/models"


def _models(node) -> list[str]:
    if not isinstance(node, dict):
        return []
    rows = node.get("data")
    if not isinstance(rows, list):
        rows = node.get("models")
    out: list[str] = []
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and row.get("id"):
            out.append(str(row["id"]))
        elif isinstance(row, str) and row:
            out.append(row)
    return out


def run(ctx: Context) -> list[Result]:
    route = _route(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No LLM route declared in the profile",
            "profile.routes.llm is required (the models endpoint or the API "
            "base); the probe never guesses an LLM path on a host")]

    url = _models_url(ctx, route)
    response = ctx.get(url, headers={**ctx.headers,
                                     "Accept": "application/json"})
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The LLM catalogue endpoint could not be reached",
            f"{url}: {response.get('error') or 'no response'}", url=url)]
    if status in (401, 403, 429):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The LLM catalogue exists but is gated",
            f"{url}: status={status}; the surface is present, the catalogue "
            "is not readable anonymously", url=url, status=status)]
    if not 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "negative",
            "The endpoint did not serve an LLM catalogue",
            f"{url}: status={status}", url=url, status=status)]

    node = payload(response)
    names = _models(node)
    if not names:
        return [Result(
            NAME, CATEGORY, "negative",
            "The response is not an OpenAI-compatible model catalogue",
            f"{url}: status={status}, keys="
            f"{sorted(node) if isinstance(node, dict) else type(node).__name__}",
            url=url, status=status)]
    return [Result(
        NAME, CATEGORY, "confirmed",
        "The LLM model catalogue is readable without credentials",
        f"{url}: status={status}, models={len(names)}, "
        f"first={names[:3]}; no prompt was sent and no completion was "
        "requested", url=url, status=status,
        raw={"models": names[:20], "count": len(names)})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
