"""Per-check control for the bounded active_web detection families.

The catalog is defined in :mod:`app.active_web`; this module owns only the
project-local operator choices.  Safe GET checks are enabled by default and are
the only checks the default scan selects.  Gated checks remain enabled in the
catalog (so an explicit full ``active_web`` scan keeps its established
behaviour) but are unreachable from the default safe collector and still pass
through the shared mutation gate.
"""
from __future__ import annotations

import json
import logging

from app import active_web, db

log = logging.getLogger(__name__)

META_KEY = "active_web_checks"


def _disabled(project) -> set[str]:
    try:
        raw = db.get_meta(project.db_path, META_KEY)
    except (OSError, ValueError):
        return set()
    if not raw:
        return set()
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return set()
    values = data.get("disabled") if isinstance(data, dict) else data
    if not isinstance(values, list):
        return set()
    known = set(active_web.CHECK_BY_ID)
    return {str(value) for value in values if str(value) in known}


def disabled(project) -> list[str]:
    """Disabled check ids in catalog order."""
    off = _disabled(project)
    return [spec["id"] for spec in active_web.CHECK_SPECS if spec["id"] in off]


def _save_disabled(project, values: set[str]) -> None:
    ordered = [spec["id"] for spec in active_web.CHECK_SPECS
               if spec["id"] in values]
    db.set_meta(project.db_path, META_KEY,
                json.dumps({"disabled": ordered}, sort_keys=True))


def set_enabled(project, check_id: str, enabled: bool) -> list[str]:
    """Persist one toggle; returns the resulting disabled-id list."""
    if check_id not in active_web.CHECK_BY_ID:
        raise ValueError(f"unknown active_web check {check_id!r}")
    off = _disabled(project)
    if enabled:
        off.discard(check_id)
    else:
        off.add(check_id)
    _save_disabled(project, off)
    return disabled(project)


def selected_ids(project, profile: str = "full") -> list[str]:
    """Check ids to run for ``safe`` (default scan) or ``full`` (explicit)."""
    if profile not in ("safe", "full"):
        raise ValueError("profile must be 'safe' or 'full'")
    allowed = (active_web.SAFE_CHECK_IDS if profile == "safe"
               else tuple(spec["id"] for spec in active_web.CHECK_SPECS))
    off = _disabled(project)
    return [check_id for check_id in allowed if check_id not in off]


def overview(project) -> list[dict]:
    """Catalog + current state + the latest recorded run for each check."""
    off = _disabled(project)
    latest: dict[str, dict] = {}
    try:
        rows = db.list_active_web_runs(project.db_path, limit=200)
    except (OSError, ValueError):
        rows = []
    for row in rows:
        latest.setdefault(row["check_id"], row)
    out: list[dict] = []
    for item in active_web.catalog():
        check_id = item["id"]
        enabled = check_id not in off
        out.append({
            **item,
            "enabled": enabled,
            "default_scan": bool(item["safe_default"] and enabled),
            "last_run": latest.get(check_id),
        })
    return out


__all__ = ["META_KEY", "disabled", "set_enabled", "selected_ids", "overview"]
