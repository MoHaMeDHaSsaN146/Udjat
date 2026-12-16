"""Automatic technique-card stage after recon.

The scan already plans cards (``planner.plan``) and can run one on demand
(``run.execute``).  This module closes the gap the operator described: after
the collectors finish, the planned read-only cards run **inside the scan**
without a second click.

Safety is unchanged:

* the project policy still decides (``off`` sends nothing, ``gated`` stops at
  a card that needs a separate confirmation, ``auto`` runs executable cards);
* a critical/state-change card is never sent by the runner;
* every request goes through the normal scope, mutation gate and budget;
* only one route per card per host is used, with a per-host and a global cap,
  so a scan cannot turn into a fuzz run.

What this module adds on top of the runner is asset logic:

* a card is evaluated against the **host's** known context (WAF, DB engine);
* a WAF-blocked answer is recorded as blocked, not negative;
* two hosts stay separate — a confirmed result on one never stands in for the
  other, and host/IP context travels with the finding.

Results land in the project DB as ``technique:<card>`` findings (confirmed or
candidate only) and in ``technique-runs/scan-<id>-auto.json`` as the complete
decision log.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from app import db
from app.techniques import context, loader, planner, target_model
from app.techniques import run as run_module

log = logging.getLogger(__name__)

DEFAULT_MAX_CARDS = 80
DEFAULT_MAX_PER_HOST = 30
#: A WAF is not a reason to stop testing headers and cookies; it is a reason
#: not to send every payload family at full volume.
WAF_PER_HOST = 12
#: A browser card launches Chromium and is lab-only by contract; the scan
#: stage never opens a browser behind the operator's back.
_LAB_ONLY_PROBES = frozenset({"browser"})

_ARCHETYPE_SCORE = {
    "search_endpoint": 6,
    "parameterised_get": 5,
    "object_read": 5,
    "form_page": 4,
    "graphql_endpoint": 4,
    "login_endpoint": 3,
    "api_endpoint": 3,
    "api_document": 2,
    "redirect_endpoint": 2,
    "html_document": 1,
    "upload_endpoint": 1,
    "static_file": -10,
}


def _cap(name: str, default: int, *, low: int, high: int) -> int:
    raw = os.environ.get(name, "").strip()
    try:
        value = int(raw) if raw else default
    except ValueError:
        value = default
    return max(low, min(high, value))


def max_cards() -> int:
    return _cap("UDJAT_TECHNIQUE_MAX_CARDS", DEFAULT_MAX_CARDS, low=1,
                high=200)


def max_per_host() -> int:
    return _cap("UDJAT_TECHNIQUE_MAX_HOST", DEFAULT_MAX_PER_HOST, low=1,
                high=50)


def enabled() -> bool:
    """Whether a scan may run the stage.

    Disabled under unittest for the same reason the scheduler is: a test that
    happens to have endpoints in its fixture must not inherit live requests to
    ``example.test``.  ``UDJAT_SCAN_TECHNIQUES=off`` is the operator switch;
    a direct ``run_stage`` call (the focused tests, the CLI) still runs.
    """
    if "unittest" in sys.modules:
        return False
    value = os.environ.get("UDJAT_SCAN_TECHNIQUES", "1").strip().lower()
    return value not in ("0", "off", "no", "false")


def _host_of(url: str) -> str:
    text = str(url or "")
    _scheme, sep, rest = text.partition("://")
    if not sep:
        return ""
    return rest.split("/", 1)[0].split("?", 1)[0].lower()


def _endpoint_score(facts: target_model.EndpointFacts) -> int:
    score = _ARCHETYPE_SCORE.get(facts.archetype, 0)
    if facts.has_params:
        score += 5
    if facts.path in ("/", ""):
        score += 1
    return score


def _best_endpoints(plan: planner.Plan,
                    facts_by_url: dict[str, target_model.EndpointFacts]
                    ) -> list[tuple[str, str, target_model.EndpointFacts]]:
    """One best route per (card, host), never a route from another host."""
    best: dict[tuple[str, str], tuple[int, str, target_model.EndpointFacts]] = {}
    for hypothesis in plan.hypotheses:
        if not hypothesis.runnable_now:
            continue
        facts = facts_by_url.get(hypothesis.endpoint)
        if facts is None:
            continue
        host = (facts.host or _host_of(facts.url)).lower()
        if not host:
            continue
        score = _endpoint_score(facts)
        key = (hypothesis.pack_id, host)
        current = best.get(key)
        if current is None or score > current[0]:
            best[key] = (score, hypothesis.pack_id, facts)
    rows = [(pack_id, facts.host or _host_of(facts.url), facts)
            for _score, pack_id, facts in best.values()]
    rows.sort(key=lambda item: (-_endpoint_score(item[2]), item[2].host,
                                item[0]))
    return rows


def _inventory_index(project, scan_id: int | None) -> dict[str, dict]:
    try:
        rows = db.list_endpoint_inventory(project.db_path, scan_id)
    except (OSError, ValueError, sqlite3.Error):
        return {}
    out: dict[str, dict] = {}
    for row in rows:
        origin = str(row.get("origin") or "").rstrip("/")
        path = str(row.get("path") or "/")
        full = str(row.get("full_path") or path)
        for key in (origin + path, origin + full):
            if key:
                out.setdefault(key, row)
    return out


def _finding_payload(payload: dict, pack, facts: target_model.EndpointFacts,
                     endpoint_row: dict | None) -> str:
    data = {
        "pack_id": pack.id,
        "title": pack.title,
        "verdict": payload.get("verdict"),
        "status": payload.get("verdict"),
        "reason": str(payload.get("reason") or "")[:500],
        "category": pack.category,
        "severity": pack.severity,
        "endpoint": facts.url,
        "archetype": facts.archetype,
        "host": facts.host,
        "waf": (payload.get("host_context") or {}).get("waf") or [],
        "dbms": (payload.get("host_context") or {}).get("dbms") or [],
        "ips": (payload.get("host_context") or {}).get("ips") or [],
        "evidence_file": payload.get("file"),
        "policy": payload.get("policy"),
        "evidence_level": payload.get("evidence_level"),
        "waf_blocked": bool(payload.get("waf_blocked")),
    }
    if endpoint_row:
        data["endpoint_id"] = endpoint_row.get("id")
        data["service_id"] = endpoint_row.get("service_id")
    return json.dumps(data, ensure_ascii=False)[:4000]


def _persist_finding(project, scan_id: int, pack, facts,
                     endpoint_row: dict, payload: dict) -> int | None:
    if endpoint_row is None:
        return None
    host_id = endpoint_row.get("host_id")
    if not host_id:
        return None
    value = f"{facts.url}"[:500]
    kind = f"technique:{pack.id}"[:120]
    return db.add_finding(
        project.db_path, scan_id, int(host_id),
        int(endpoint_row["id"]) if endpoint_row.get("id") else None,
        pack.category, kind, value,
        _finding_payload(payload, pack, facts, endpoint_row),
        endpoint_row.get("service_id"),
    )


def _summary_path(project, scan_id: int) -> Path:
    return run_module.evidence_dir(project) / f"scan-{scan_id}-auto.json"


def _write_summary(project, scan_id: int, summary: dict) -> str:
    path = _summary_path(project, scan_id)
    path.write_text(json.dumps(summary, indent=2, ensure_ascii=False),
                    encoding="utf-8")
    return path.name


def run_stage(project, scan_id: int, *,
              packs: Iterable | None = None,
              executor: Callable[..., dict] | None = None,
              on_progress: Callable[[str, str, dict | None], None] | None = None
              ) -> dict[str, Any]:
    """Plan and run the executable cards for one scan.

    Returns a small JSON-safe summary for the scan event/log.  A single card's
    failure is recorded and the stage continues; the scan itself is not failed
    by a technique error.
    """
    active = run_module.policy(project)
    if active == "off":
        return {"policy": active, "skipped": "policy is off", "executed": 0}
    pack_result = loader.load_packs() if packs is None else None
    pack_list = list(packs) if packs is not None else list(pack_result.packs)
    by_id = {pack.id: pack for pack in pack_list}
    try:
        plan = planner.plan(project, packs=pack_list, scan_id=scan_id,
                            limit=600)
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("technique stage: plan failed for scan %s: %s", scan_id, exc)
        return {"policy": active, "error": f"plan failed: {exc}", "executed": 0}

    facts_list = target_model.endpoints(project, scan_id, limit=2000)
    facts_by_url: dict[str, target_model.EndpointFacts] = {}
    for facts in facts_list:
        previous = facts_by_url.get(facts.url)
        if previous is None or len(facts.params) > len(previous.params):
            facts_by_url[facts.url] = facts
    inventory = _inventory_index(project, scan_id)

    selected = _best_endpoints(plan, facts_by_url)
    limit = max_cards()
    per_host = max_per_host()
    profiles = context.profiles(project)
    decisions: list[dict] = []
    errors: list[dict] = []
    verdicts: Counter[str] = Counter()
    per_host_counts: Counter[str] = Counter()
    host_cap: dict[str, int] = {}
    sent = 0
    findings = 0
    executor = executor or run_module.execute

    for pack_id, host, facts in selected:
        if sent >= limit:
            decisions.append({"pack_id": pack_id, "host": host,
                              "endpoint": facts.url, "verdict": "skipped",
                              "reason": "global card cap reached"})
            break
        profile = profiles.get(host.lower(), context.HostProfile(host=host))
        cap = WAF_PER_HOST if profile.waf_present else per_host
        cap = min(cap, per_host)
        host_cap[host] = cap
        if per_host_counts[host] >= cap:
            decisions.append({"pack_id": pack_id, "host": host,
                              "endpoint": facts.url, "verdict": "skipped",
                              "reason": f"per-host card cap reached ({cap})"})
            continue
        pack = by_id.get(pack_id)
        if pack is None:
            errors.append({"pack_id": pack_id, "error": "card not loaded"})
            continue
        if pack.probe.get("type") in _LAB_ONLY_PROBES:
            decisions.append({"pack_id": pack_id, "host": host,
                              "endpoint": facts.url, "verdict": "skipped",
                              "reason": "browser card is lab-only"})
            continue
        if pack.requires_second_confirmation:
            # The runner asks for a separate operator confirmation on every
            # host and sends nothing from this stage.  Spending the per-host
            # card cap on it would crowd out the cards that can actually run.
            decisions.append({"pack_id": pack_id, "host": host,
                              "endpoint": facts.url, "verdict": "skipped",
                              "reason": "card needs the operator's separate "
                                        "confirmation; the stage sends "
                                        "nothing"})
            continue
        gate = context.decide(pack, profile)
        if not gate.allowed:
            decisions.append({"pack_id": pack_id, "host": host,
                              "endpoint": facts.url, "verdict": "skipped",
                              "reason": gate.reason})
            continue
        row = inventory.get(facts.url)
        if row is None:
            # The planner URL is origin+path; inventory also stores the query
            # form.  Try the query-bearing key once before giving up.
            row = next((candidate for key, candidate in inventory.items()
                        if key == facts.url or key.startswith(facts.url + "?")),
                       None)
        per_host_counts[host] += 1
        sent += 1
        try:
            result = executor(project, pack, facts, scan_id=scan_id,
                              profile=profile)
        except Exception as exc:  # one card must not stop the stage
            log.warning("technique stage: %s on %s failed: %s", pack_id,
                        facts.url, exc)
            errors.append({"pack_id": pack_id, "host": host,
                           "endpoint": facts.url,
                           "error": f"{type(exc).__name__}: {exc}"[:300]})
            continue
        if not isinstance(result, dict):
            errors.append({"pack_id": pack_id, "host": host,
                           "endpoint": facts.url,
                           "error": "executor returned no mapping"})
            continue
        payload = context.annotate(result, profile)
        verdict = str(payload.get("verdict") or "inconclusive")
        verdicts[verdict] += 1
        decisions.append({
            "pack_id": pack_id, "host": host, "endpoint": facts.url,
            "verdict": verdict, "reason": str(payload.get("reason") or "")[:400],
            "waf_blocked": bool(payload.get("waf_blocked")),
            "notes": list(gate.notes),
        })
        if verdict in ("confirmed", "candidate") and row is not None:
            try:
                if _persist_finding(project, scan_id, pack, facts, row, payload):
                    findings += 1
            except (OSError, ValueError, sqlite3.Error) as exc:
                log.warning("technique stage: could not persist %s on %s: %s",
                            pack_id, facts.url, exc)
                errors.append({"pack_id": pack_id, "host": host,
                               "endpoint": facts.url,
                               "error": f"persist: {exc}"[:300]})
        if on_progress is not None:
            try:
                on_progress("techniques", "item", {
                    "pack_id": pack_id, "host": host, "verdict": verdict})
            except Exception:  # progress must never break the stage
                pass

    summary = {
        "policy": active,
        "scan_id": scan_id,
        "generated_at": datetime.now(timezone.utc).isoformat(
            timespec="seconds"),
        "planned": len(plan.hypotheses),
        "runnable": sum(1 for h in plan.hypotheses if h.runnable_now),
        "selected": len(selected),
        "executed": sent,
        "findings": findings,
        "verdicts": dict(verdicts),
        "host_cap": host_cap,
        "cards": len(pack_list),
        "errors": errors[:40],
        "decisions": decisions[:400],
    }
    try:
        summary["file"] = _write_summary(project, scan_id, summary)
    except OSError as exc:
        log.warning("technique stage: summary not written: %s", exc)
    log.info(
        "technique stage: scan=%s policy=%s runnable=%s executed=%s "
        "findings=%s verdicts=%s errors=%s",
        scan_id, active, summary["runnable"], sent, findings,
        dict(verdicts), len(errors))
    return summary


__all__ = ["DEFAULT_MAX_CARDS", "DEFAULT_MAX_PER_HOST", "WAF_PER_HOST",
           "enabled", "max_cards", "max_per_host", "run_stage"]
