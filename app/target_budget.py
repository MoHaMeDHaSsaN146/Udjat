"""Per-project request-budget settings for a target.

The shared Budget store is keyed by host, but "2 req/s everywhere" is a
default, not a policy: a lab target and a production host do not deserve the
same limit, and an operator should be able to set the limit once for a
project instead of editing a global constant. This module stores that choice
in the project DB (``target_budget`` meta) and applies it to every host the
project can touch.

The setting is deliberately separate from the adaptive state: applying it
calls ``Budget.configure`` and therefore preserves an active cooldown. The
explicit ``reset=True`` path is only used when the operator asks to clear a
stale adaptive cooldown; it refuses while permits are active.
"""
from __future__ import annotations

import json
import logging
import math
import sqlite3

from app import db, scope

log = logging.getLogger(__name__)

META_KEY = "target_budget"
DEFAULTS = {"rate": 2.0, "burst": 2, "inflight": 2}


def _coerce(rate, burst, inflight) -> dict:
    rate = float(rate)
    if not math.isfinite(rate) or not .1 <= rate <= 1000:
        raise ValueError("budget rate must be finite and between 0.1 and 1000")
    if isinstance(burst, bool) or int(burst) != burst or not 1 <= int(burst) <= 1000:
        raise ValueError("budget burst must be an integer from 1 to 1000")
    if isinstance(inflight, bool) or int(inflight) != int(inflight) or not 1 <= int(inflight) <= 50:
        raise ValueError("budget inflight must be an integer from 1 to 50")
    return {"rate": rate, "burst": int(burst), "inflight": int(inflight)}


def get(project) -> dict:
    """The project's saved limits, or the safe defaults when unset/invalid."""
    try:
        raw = db.get_meta(project.db_path, META_KEY)
    except (OSError, ValueError, sqlite3.Error):
        raw = None
    if not raw:
        return dict(DEFAULTS)
    try:
        data = json.loads(raw)
        return _coerce(data.get("rate"), data.get("burst"), data.get("inflight"))
    except (TypeError, ValueError, json.JSONDecodeError, AttributeError) as exc:
        log.warning("ignoring invalid target budget for %s: %s", project.name, exc)
        return dict(DEFAULTS)


def save(project, rate, burst, inflight) -> dict:
    """Validate and persist this project's target limits."""
    data = _coerce(rate, burst, inflight)
    db.set_meta(project.db_path, META_KEY, json.dumps(data, sort_keys=True))
    return data


def hosts(project) -> list[str]:
    """Every host this project may request: root target, scope, known hosts."""
    import re

    candidates = [project.root_target]
    try:
        candidates.extend(scope.load_scope_lines(project.project_dir))
    except (OSError, ValueError):
        pass
    try:
        candidates.extend(db.list_hostnames(project.db_path))
    except (OSError, ValueError, sqlite3.Error):
        pass
    out: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        value = str(raw or "").strip()
        if not value or value.startswith("#") or value == "*":
            continue
        # An exclusion rule (`!host`) is a host that must NEVER be requested,
        # so it is not a budget bucket. It used to reach Budget.configure as a
        # literal `!blog.example.test`, raise "invalid target hostname" and
        # abort the whole apply — after which every request on every host
        # waited the full 125 s permit timeout (measured 2026-12-13 on
        # coindcx.com: one deny line froze the scan for ten minutes).
        if value.startswith("!"):
            continue
        # Scope lines may carry a leading exact-host marker or a CIDR; the
        # budget identity is a host, so ignore non-host entries rather than
        # inventing a bucket for a subnet.
        value = value.lstrip("=").strip()
        # Parse the host BEFORE looking for '/': a root target is a URL and
        # contains slashes, while a CIDR is not a host bucket at all.
        try:
            host = scope.target_host(value)
        except (ValueError, TypeError):
            match = re.search(r"^[a-z][a-z0-9+.-]*://([^/:]+)", value, re.I)
            host = match.group(1) if match else value.split(":", 1)[0]
        host = str(host or "").strip().lower()
        # A wildcard scope rule (*.example.com) is not a budget identity;
        # passing it to Budget.configure raised "invalid target hostname" and
        # aborted the whole apply. Skip it and keep the concrete hosts.
        if not host or "/" in host or "*" in host or "!" in host:
            continue
        if host and host not in seen:
            seen.add(host)
            out.append(host)
    return out


def apply(project, reset: bool = False) -> list[str]:
    """Apply the project's limits to each in-scope host.

    ``reset`` is an explicit operator action; it clears adaptive backoff only
    when no request is in flight. Without it, the existing cooldown survives
    and only the configured base limits change.
    """
    from app.budget import Budget

    data = get(project)
    budget = Budget()
    applied: list[str] = []
    for host in hosts(project):
        try:
            if reset:
                try:
                    budget.reset_adaptive(host, **data)
                except ValueError as exc:
                    # Active permits or a concurrent worker: never clear them
                    # silently. Configure the base limits and keep the cooldown.
                    log.warning("budget reset skipped for %s: %s", host, exc)
                    budget.configure(host, **data)
            else:
                budget.configure(host, **data)
        except ValueError as exc:
            # One identity the store refuses must not cancel the rest: the
            # measured failure was a single scope rule aborting every host
            # after it, leaving the run with no budget at all.
            log.warning("budget not applied for %s: %s", host, exc)
            continue
        applied.append(host)
    log.info("target budget %s applied to %s", data, applied)
    return applied


def cap_rate(project, requested) -> int:
    """Clamp a tool's requested rate to this target's configured ceiling.

    A fuzzer that asks for 20 req/s against a 2 req/s target only creates
    gateway waits and 429s; the ceiling is the project's declared limit, not
    a silent global constant.
    """
    data = get(project)
    ceiling = max(1, int(math.floor(float(data["rate"]))))
    try:
        wanted = int(requested)
    except (TypeError, ValueError):
        wanted = ceiling
    return max(1, min(wanted, ceiling))
