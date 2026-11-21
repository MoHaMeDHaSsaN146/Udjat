"""A filter operator that is evaluated by the query language, not by the app.

RSQL-style filters (``field==value``, ``field=in=(a,b)``, ``field==*``) are
parsed by a library and translated into a predicate.  When the value is passed
through untouched, the caller chooses the operator, and a wildcard that matches
every row returns more than the exact match the page intended.

The probe sends the declared exact filter and the wildcard form and compares how
many records come back.  It reads only; it never sends an update, delete or sort
that would change state.

* wildcard returns more records -> ``candidate`` (the operator is honoured);
* the same count, or a rejection -> ``negative``;
* no records either way -> ``inconclusive``.

GET only, two requests, no body stored.
"""
from __future__ import annotations

import json

from app.capabilities.base import Context, Result, payload, text

NAME = "rsql_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"


def _spec(ctx: Context) -> dict:
    spec = (ctx.profile.get("routes") or {}).get("rsql")
    if isinstance(spec, dict) and spec.get("path") and spec.get("param"):
        return spec
    return {}


def _count(response: dict) -> int:
    node = payload(response)
    if isinstance(node, list):
        return len(node)
    if isinstance(node, dict):
        for key in ("items", "data", "results", "records", "content"):
            value = node.get(key)
            if isinstance(value, list):
                return len(value)
    return len(text(response))


def _ask(ctx: Context, spec: dict, value: str) -> dict:
    path = str(spec["path"])
    param = str(spec["param"])
    separator = "&" if "?" in path else "?"
    return ctx.get(ctx.url(path + separator + param + "=" + value),
                   headers=ctx.headers)


def run(ctx: Context) -> list[Result]:
    spec = _spec(ctx)
    if not spec:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No filter endpoint declared",
            "profile.routes.rsql = {path, param, baseline?, probe?} for a "
            "read-only list endpoint that takes an RSQL-style filter")]
    baseline_value = str(spec.get("baseline") or "id==1")
    probe_value = str(spec.get("probe") or "id==*")
    baseline = _ask(ctx, spec, baseline_value)
    probe = _ask(ctx, spec, probe_value)
    base_status = int(baseline.get("status") or 0)
    probe_status = int(probe.get("status") or 0)
    if base_status == 0 or probe_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The filter endpoint could not be reached",
            f"{spec['param']}: baseline={base_status or 'error'}, "
            f"probe={probe_status or 'error'}")]
    base_count = _count(baseline)
    probe_count = _count(probe)
    evidence = (f"{spec['param']}: {baseline_value!r} -> {base_status}/"
                f"{base_count}; {probe_value!r} -> {probe_status}/{probe_count}")
    if probe_status >= 400:
        return [Result(
            NAME, CATEGORY, "negative",
            "The wildcard operator is rejected",
            evidence, status=probe_status)]
    if probe_count > base_count:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A wildcard filter returns more records than the exact match",
            evidence + "; the operator is evaluated, so a caller can widen the "
            "predicate beyond what the page offers",
            status=probe_status,
            raw={"baseline_count": base_count, "probe_count": probe_count})]
    if base_count == 0 and probe_count == 0:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "Neither filter returned records",
            evidence, status=probe_status)]
    return [Result(
        NAME, CATEGORY, "negative",
        "The wildcard does not widen the result set",
        evidence, status=probe_status)]
