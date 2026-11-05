"""Scan-time automatic checks, explicitly allowlisted per project.

The normal scan is suggest-only by design. This module adds the opt-in bridge:
the operator names playbook IDs in the project's ``auto_checks`` setting, and
after the suggestion stage those matches run through the same ``checks``
engine as an Approve click. Nothing else runs automatically, and the allowlist
is stored on the project, so a new project cannot inherit another target's
automation.

Inputs are derived from the finding's own ``raw_json`` through
``checks.prefill_fields`` (the same zero-traffic prefill the approve form
uses). Required checkboxes are accepted only because this path itself is the
operator's explicit opt-in; a page/field that cannot be prefilled is skipped
with a logged reason instead of guessing.
"""
from __future__ import annotations

import json
import logging
import sqlite3

from app import checks, db

log = logging.getLogger(__name__)

META_KEY = "auto_checks"
DEFAULT_APPROVER = "auto-scan"


def configured(project) -> list[str]:
    """The project's allowlisted playbook IDs, in stable order."""
    try:
        raw = db.get_meta(project.db_path, META_KEY)
    except (OSError, ValueError, sqlite3.Error):
        return []
    if not raw:
        return []
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            values = [str(v).strip() for v in data]
        else:
            values = str(data).split(",")
    except (TypeError, ValueError, json.JSONDecodeError):
        values = str(raw).split(",")
    out: list[str] = []
    for value in values:
        if value and value not in out:
            out.append(value)
    return out


def save(project, value) -> list[str]:
    """Validate against the loaded library and persist the allowlist."""
    if isinstance(value, str):
        values = value.replace("\n", ",").split(",")
    else:
        values = list(value or [])
    from app import playbook_engine

    known = {pb.id for pb in playbook_engine.load_playbooks()}
    out: list[str] = []
    for raw in values:
        pid = str(raw or "").strip()
        if not pid:
            continue
        if pid not in known:
            log.warning("auto_checks: unknown playbook %r ignored", pid)
            continue
        if pid not in out:
            out.append(pid)
    db.set_meta(project.db_path, META_KEY, json.dumps(out))
    return out


def inputs_for(playbook_id: str, match: dict):
    """Build check inputs from a match, or return (None, why-not).

    Only empty defaults are filled by ``prefill_fields``; required checkbox
    fields are accepted as the allowlist's confirmation. Missing required
    text fields (a cookie, a credential, a body the finding never captured)
    stop the automatic run rather than inventing a value.
    """
    fields = checks.prefill_fields(match, checks.needs_input(playbook_id))
    inputs: dict[str, str] = {}
    missing: list[str] = []
    for field in fields:
        name = str(getattr(field, "name", "") or "")
        if not name:
            continue
        kind = str(getattr(field, "kind", "text") or "text")
        if kind == "checkbox":
            if name == "confirm" or bool(getattr(field, "required", False)):
                inputs[name] = "on"
            continue
        value = str(getattr(field, "default", "") or "").strip()
        if value:
            inputs[name] = value
        elif bool(getattr(field, "required", False)):
            missing.append(str(getattr(field, "label", "") or name))
    if missing:
        return None, "missing required input(s): " + ", ".join(missing)
    if not str(inputs.get("url") or "").strip():
        return None, "finding has no prefilled URL"
    return inputs, ""


def run(project, scan_id: int, approved_by: str = DEFAULT_APPROVER) -> list[dict]:
    """Execute allowlisted suggested matches for one scan; never raises."""
    ids = configured(project)
    if not ids:
        return []
    results: list[dict] = []
    try:
        rows = db.list_matches(project.db_path, "suggested")
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("auto_checks: match read failed for scan %s: %s", scan_id, exc)
        return []
    for row in rows:
        playbook_id = str(row.get("playbook_id") or "")
        if playbook_id not in ids or int(row.get("scan_id") or -1) != int(scan_id):
            continue
        if not checks.is_automated(playbook_id):
            log.info("auto_checks: %s has no automated check; skipped", playbook_id)
            continue
        match = db.get_match(project.db_path, int(row["match_id"]))
        if match is None:
            continue
        inputs, why = inputs_for(playbook_id, match)
        if inputs is None:
            log.warning("auto_checks: %s match %s skipped: %s",
                        playbook_id, row["match_id"], why)
            results.append({"match_id": row["match_id"], "playbook_id": playbook_id,
                            "verdict": "skipped", "summary": why})
            continue
        finding = {
            "id": match["finding_id"],
            "hostname": match["hostname"],
            "endpoint_path": match.get("endpoint_path"),
            "category": match.get("category"),
            "kind": match.get("kind"),
            "value": match.get("finding_value"),
            "raw_json": match.get("raw_json"),
            "service_id": match.get("service_id"),
            "scan_id": match.get("scan_id"),
        }
        try:
            result = checks.run_check(project, int(row["match_id"]), playbook_id,
                                      finding, inputs, approved_by)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            log.exception("auto_checks: %s match %s crashed", playbook_id,
                          row["match_id"])
            results.append({"match_id": row["match_id"], "playbook_id": playbook_id,
                            "verdict": "error", "summary": str(exc)[:300]})
            continue
        results.append({"match_id": row["match_id"], "playbook_id": playbook_id,
                        "verdict": result.verdict, "summary": result.summary[:300]})
        log.info("auto_checks: %s match %s -> %s", playbook_id,
                 row["match_id"], result.verdict)
    return results
