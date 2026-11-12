"""Shared helpers for the 2026-11-12 bWAPP build runners.

Every runner stages a SUGGESTED match for the project's current scan and then
executes it through ``auto_checks.run`` with an explicit mapping input.  The
same allowlist, scope gate, input validation, mutation gate and audit trail as
an operator Approve click are therefore in force; nothing here calls a check
directly.
"""
from __future__ import annotations

import json
import sqlite3
import urllib.parse
from pathlib import Path

PROJECT = "bwapp-r4"
BASE = "http://127.0.0.1:8081"
HOST = "127.0.0.1"
APPROVER = "mapping-2026-11-12"
KIND = "mapping-2026-11-12"


def project():
    from app.scheduler import resolve_project

    return resolve_project(PROJECT)


def scan_id(project) -> int:
    con = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT MAX(id) FROM scans").fetchone()
    finally:
        con.close()
    if not row or row[0] is None:
        raise SystemExit("the project has no scan; run one before the mapping")
    return int(row[0])


def _path(route: str) -> str:
    if route.startswith("http://") or route.startswith("https://"):
        return urllib.parse.urlsplit(route).path or "/"
    return route.split("?", 1)[0] or "/"


def ensure_finding(project, scan: int, route: str, params=()) -> int:
    """Reuse the mapping finding for this route, or create it once."""
    from app import db

    path = _path(route)
    value = BASE + path
    con = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    try:
        row = con.execute(
            "SELECT id FROM findings WHERE value=? AND kind=? ORDER BY id DESC LIMIT 1",
            (value, KIND)).fetchone()
        endpoint = con.execute(
            "SELECT e.id FROM endpoints e JOIN hosts h ON h.id=e.host_id "
            "WHERE h.hostname=? AND e.path=? ORDER BY e.id LIMIT 1",
            (HOST, path)).fetchone()
    finally:
        con.close()
    if row:
        return int(row[0])
    host_id = db.upsert_host(project.db_path, HOST, HOST, scan,
                             is_root=True, status="alive")
    endpoint_id = int(endpoint[0]) if endpoint else db.add_endpoint(
        project.db_path, host_id, path, scan, source=KIND, url=BASE + path)
    payload = {"host": HOST, "path": path, "params": list(params or ()),
               "url": BASE + path, "source": KIND}
    return db.add_finding(project.db_path, scan, host_id, endpoint_id, "INFO",
                          KIND, value, json.dumps(payload, sort_keys=True))


def stage(project, scan: int, route: str, playbook: str, note: str,
          params=()) -> tuple[int, str]:
    from app import db

    finding_id = ensure_finding(project, scan, route, params)
    match_id = db.add_match(project.db_path, finding_id, playbook, "suggested",
                            result=f"[{KIND}] {note}")
    match = db.get_match(project.db_path, match_id)
    return int(match_id), str((match or {}).get("status") or "")


def cookie_for(project, route: str) -> str:
    from app import sessions

    try:
        return sessions.jar_for(project, "login",
                                urllib.parse.urlsplit(BASE).netloc) or ""
    except (OSError, ValueError, sessions.SessionError):
        return ""


def execute(project, scan: int, match_id: int, inputs: dict,
            session: str = "login") -> dict:
    from app import auto_checks

    results = auto_checks.run(
        project, scan, approved_by=APPROVER, only_match_id=match_id,
        inputs_by_match={match_id: inputs}, session=session)
    if not results:
        return {"verdict": "skipped", "summary": "auto_checks selected nothing"}
    return results[0]


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    tmp.replace(path)


def summary(rows: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for row in rows:
        verdict = str(row.get("verdict") or "unknown")
        counts[verdict] = counts.get(verdict, 0) + 1
    return counts
