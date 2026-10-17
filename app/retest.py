"""Phase 17.10 (decision 10) — retest lifecycle for findings.

States: open -> claimed-fixed -> retest-pending -> verified-closed, plus
reopened. History is append-only (finding_lifecycle rows are never rewritten),
so every claim, retest and closure keeps its evidence.

Rules (decision 10):
- Claiming a fix creates an independent retest plan: same service/operation
  and the same confirmation-evidence type (playbook), executed under the
  CURRENT scope/consent via the normal check runner (app.checks.run_check) —
  the old suggestion dedup never blocks a retest.
- error / inconclusive / unreachable never close a finding. A passing
  (not_found) retest is the only state that may precede a closure.
- verified-closed additionally requires a valid negative control note and a
  baseline proving the check reached the right path (`baseline_ok`), with the
  operator recorded; a returned vulnerability (failed retest) automatically
  reopens the finding.
- A supplied session that lands on a login page makes the retest
  inconclusive no matter what the check body claimed.
- Retests run through checks.run_check with match_id=0: the retest row plus
  its lifecycle events ARE the audit record; the original match's result is
  never overwritten (db.set_match_executed replaces, it does not append).
"""

from __future__ import annotations

import json
import logging
import re

from app import db

log = logging.getLogger(__name__)

STATE_OPEN = "open"
STATE_CLAIMED = "claimed-fixed"
STATE_PENDING = "retest-pending"
STATE_CLOSED = "verified-closed"
STATE_REOPENED = "reopened"
STATES = (STATE_OPEN, STATE_CLAIMED, STATE_PENDING, STATE_CLOSED, STATE_REOPENED)

VERDICT_STATUS = {
    "confirmed": "failed",
    "not_found": "passed",
    "inconclusive": "inconclusive",
    "error": "error",
}
RETEST_STATUSES = ("planned", "running", "passed", "failed", "inconclusive", "error")

MIN_CONTROL_NOTE = 10
MAX_NOTE = 2000
MAX_INPUTS = 20000
AUTH_INPUT_KEYS = ("token", "password", "cookie", "cookie_a", "cookie_b")

_LOGIN_RE = re.compile(
    r"(?:\blogin\b|\bsign[\s-]?in\b|\blog[\s-]?in\b|type=[\"']password[\"']|"
    r"name=[\"']password[\"']|please log in|authentication required)",
    re.IGNORECASE,
)


class RetestError(ValueError):
    """Operator-fixable lifecycle problem (bad state, missing gate)."""


def state_of(project, finding_id: int) -> str:
    """Current lifecycle state; findings without history are 'open'."""
    states = db.latest_lifecycle_states(project.db_path)
    return states.get(int(finding_id), STATE_OPEN)


def history(project, finding_id: int) -> list[dict]:
    return db.list_lifecycle(project.db_path, finding_id)


def looks_like_login(text: str) -> bool:
    """Page-level login/authentication marker (not a bare endpoint name)."""
    return bool(_LOGIN_RE.search(str(text or "")))


def _redact_evidence(text: str, inputs: dict) -> str:
    out = str(text or "")
    for key in AUTH_INPUT_KEYS:
        secret = str(inputs.get(key) or "")
        if secret and len(secret) >= 4:
            out = out.replace(secret, "***")
    try:
        from app import sessions

        out = sessions.redact_text(out)
    except (OSError, ValueError, TypeError) as exc:  # redaction is best-effort
        log.debug("evidence redaction skipped: %s", exc)
    return out


def claim_fixed(project, finding_id: int, note: str, actor: str) -> str:
    """Operator claims the fix. Idempotent by history, never erases anything."""
    finding = db.finding_detail_row(project.db_path, finding_id)
    if finding is None:
        raise RetestError(f"unknown finding {finding_id}")
    current = state_of(project, finding_id)
    if current == STATE_CLOSED:
        raise RetestError("finding is already verified-closed — reopen it before a new claim")
    db.add_lifecycle_row(project.db_path, finding_id, STATE_CLAIMED,
                         actor or "operator", str(note or "")[:MAX_NOTE], None)
    return STATE_CLAIMED


def plan_retest(project, finding_id: int, playbook_id: str, inputs: dict | None,
                operator: str, service_id: int | None = None) -> int:
    """Independent retest plan: same service/operation, same evidence type.

    Not routed through the suggestion queue, so the old dedup can never block
    a retest. Executes nothing — run_retest does, under current scope/consent.
    """
    finding = db.finding_detail_row(project.db_path, finding_id)
    if finding is None:
        raise RetestError(f"unknown finding {finding_id}")
    if state_of(project, finding_id) == STATE_CLOSED:
        raise RetestError("finding is verified-closed — reopen it before planning a retest")
    pb = str(playbook_id or "").strip()
    if not pb:
        raise RetestError("a retest plan needs the original playbook (evidence type)")
    if service_id is not None and finding["service_id"] is not None \
            and int(service_id) != int(finding["service_id"]):
        raise RetestError("retest must target the same service as the finding")
    sid = int(service_id) if service_id is not None else finding["service_id"]
    source = db.service_source(project.db_path, sid) if sid is not None else None
    payload = inputs or {}
    if not isinstance(payload, dict):
        raise RetestError("retest inputs must be an object")
    inputs_json = json.dumps(payload)
    if len(inputs_json) > MAX_INPUTS:
        raise RetestError(f"retest inputs too large (>{MAX_INPUTS} bytes)")
    rid = db.add_retest(project.db_path, finding_id, pb, sid, source,
                        inputs_json, operator or "operator")
    db.add_lifecycle_row(
        project.db_path, finding_id, STATE_PENDING, operator or "operator",
        f"retest #{rid} planned with {pb} — same evidence type, current scope applies",
        f"retest:{rid}")
    return rid


def run_retest(project, retest_id: int, approved_by: str) -> dict:
    """Execute one planned retest through the normal check runner.

    Scope, input validation, adapter guards, execution stats and redaction all
    come from checks.run_check; the retest row records the outcome. A second
    run of the same plan is refused (one event, one stats entry).
    """
    row = db.get_retest(project.db_path, retest_id)
    if row is None:
        raise RetestError(f"unknown retest {retest_id}")
    if row["status"] != "planned":
        raise RetestError(f"retest #{retest_id} is {row['status']} — already executed")
    if not db.claim_retest_running(project.db_path, retest_id):
        raise RetestError(f"retest #{retest_id} was already claimed")
    finding = db.finding_detail_row(project.db_path, row["finding_id"])
    if finding is None:
        db.finish_retest(project.db_path, retest_id, "error",
                         json.dumps({"error": "finding is gone"}), None)
        raise RetestError("finding is gone")
    try:
        inputs = json.loads(row["inputs_json"] or "{}")
        if not isinstance(inputs, dict):
            inputs = {}
    except ValueError:
        inputs = {}

    service_before = row["service_url"]
    service_after = (db.service_source(project.db_path, row["service_id"])
                     if row["service_id"] is not None else None)
    service_changed = (service_before or "") != (service_after or "")

    from app import checks

    run_finding = {
        "id": finding["id"], "hostname": finding["hostname"],
        "endpoint_path": finding["endpoint_path"], "category": finding["category"],
        "kind": finding["kind"], "value": finding["value"],
        "raw_json": finding["raw_json"], "service_id": finding["service_id"],
    }
    result = checks.run_check(project, 0, row["playbook_id"], run_finding,
                              inputs, approved_by)
    status = VERDICT_STATUS.get(result.verdict, "error")
    evidence = _redact_evidence(result.evidence, inputs)
    summary = _redact_evidence(result.summary, inputs)
    has_auth = any(str(inputs.get(k) or "") for k in AUTH_INPUT_KEYS)
    login_page = looks_like_login(evidence) or looks_like_login(summary)
    if status == "passed" and login_page and has_auth:
        status = "inconclusive"
        summary = ("credentials were supplied but the retest landed on a login page — "
                   "session likely expired; the fix is NOT verified. " + summary)
    payload = {
        "retest_id": row["id"], "playbook_id": row["playbook_id"],
        "verdict": result.verdict, "summary": summary[:MAX_NOTE],
        "evidence": evidence[:1500], "target": result.target,
        "checked_at": result.checked_at, "service_before": service_before or "",
        "service_after": service_after or "", "service_changed": service_changed,
        "login_page": login_page, "has_auth": has_auth, "status": status,
    }
    db.finish_retest(project.db_path, retest_id, status,
                     json.dumps(payload), None)
    if service_changed:
        db.add_lifecycle_row(
            project.db_path, row["finding_id"], STATE_PENDING, approved_by or "operator",
            f"retest #{retest_id}: service source changed during retest "
            f"({service_before or 'unresolved'} -> {service_after or 'missing'}) — "
            "result recorded against the new source",
            f"retest:{retest_id}")
    if status == "failed":
        db.add_lifecycle_row(
            project.db_path, row["finding_id"], STATE_REOPENED, approved_by or "operator",
            f"retest #{retest_id} reproduced the finding (verdict=confirmed) — reopened",
            f"retest:{retest_id}")
    return payload


def close(project, finding_id: int, retest_id: int, baseline_ok: bool,
          control_note: str, closed_by: str) -> str:
    """verified-closed gate: passing retest + baseline + negative control."""
    row = db.get_retest(project.db_path, retest_id)
    if row is None or int(row["finding_id"]) != int(finding_id):
        raise RetestError("retest does not belong to this finding")
    if row["status"] in ("planned", "running"):
        raise RetestError(f"retest #{retest_id} has not run yet")
    if row["status"] == "failed":
        raise RetestError("retest reproduced the finding — a failed retest never closes it")
    if row["status"] != "passed":
        raise RetestError(
            f"retest is {row['status']} — error/inconclusive/unreachable never closes a finding")
    if not baseline_ok:
        raise RetestError("closure needs baseline_ok: evidence that the check reached the right path")
    note = str(control_note or "").strip()
    if len(note) < MIN_CONTROL_NOTE:
        raise RetestError(
            f"closure needs a negative-control note (>= {MIN_CONTROL_NOTE} chars) "
            "documenting the control and result")
    try:
        payload = json.loads(row["result_json"] or "{}")
    except ValueError:
        payload = {}
    if payload.get("login_page") and payload.get("has_auth"):
        raise RetestError(
            "a login page was seen during the retest — cannot prove the control reached "
            "the vulnerable path; refresh the session and retest")
    if state_of(project, finding_id) == STATE_CLOSED:
        raise RetestError("finding is already verified-closed")
    db.add_lifecycle_row(
        project.db_path, finding_id, STATE_CLOSED, closed_by or "operator",
        f"retest #{retest_id} passed; baseline reached the target path; "
        f"negative control: {note}", f"retest:{retest_id}")
    return STATE_CLOSED


def reopen(project, finding_id: int, note: str, actor: str) -> str:
    """Manual reopen (a failed retest reopens automatically)."""
    finding = db.finding_detail_row(project.db_path, finding_id)
    if finding is None:
        raise RetestError(f"unknown finding {finding_id}")
    text = str(note or "").strip()
    if len(text) < 3:
        raise RetestError("reopening needs a short note (what returned, or why)")
    db.add_lifecycle_row(project.db_path, finding_id, STATE_REOPENED,
                         actor or "operator", text[:MAX_NOTE], None)
    return STATE_REOPENED
