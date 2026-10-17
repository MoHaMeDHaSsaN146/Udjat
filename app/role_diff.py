"""Role-diff candidates (decision 17.8): crawl A vs crawl B differences.

A difference between two authenticated crawls is *candidate evidence* for the
decision-4 authorization matrix — never an authorization verdict on its own.
Session expiry, dynamic content and unrelated role variance can all produce
non-security differences, so candidates are persisted with an explicit
"requires matrix review" note and the matrix flow re-verifies with its own
sessions, mutations and confirmation rules.
"""

from __future__ import annotations

import json

from app import db

CANDIDATE_KIND = "authz_candidate"
CANDIDATE_NOTE = "candidate only — authorization matrix review required"


def _key(row: dict) -> tuple:
    return (row.get("method") or "GET", row.get("host") or "", row.get("path") or row.get("url") or "")


def diff(rows_a: list[dict], rows_b: list[dict]) -> dict:
    """Pure comparison of two crawl page sets (no persistence, no verdict).

    Each row: ``{host, path, method, status, url}``. Returns only-in-A,
    only-in-B and shared-path status differences.
    """
    map_a = {_key(row): row for row in rows_a}
    map_b = {_key(row): row for row in rows_b}
    only_a, only_b, status_diff, shared = [], [], [], 0
    for key, row in sorted(map_a.items()):
        counter = map_b.get(key)
        if counter is None:
            only_a.append(row)
            continue
        shared += 1
        if row.get("status") != counter.get("status"):
            status_diff.append({
                "host": row.get("host", ""),
                "path": row.get("path", ""),
                "method": row.get("method", "GET"),
                "url": row.get("url", ""),
                "status_a": row.get("status"),
                "status_b": counter.get("status"),
            })
    for key, row in sorted(map_b.items()):
        if key not in map_a:
            only_b.append(row)
    return {
        "only_in_a": only_a,
        "only_in_b": only_b,
        "status_diff": status_diff,
        "shared": shared,
    }


def _candidates(result: dict, label_a: str, label_b: str) -> list[dict]:
    rows = []
    for kind, key in (("only-in-a", "only_in_a"), ("only-in-b", "only_in_b")):
        for row in result.get(key, []):
            rows.append({
                "kind": kind, "host": row.get("host", ""), "path": row.get("path", ""),
                "method": row.get("method", "GET"), "url": row.get("url", ""),
                "status_a": row.get("status") if kind == "only-in-a" else None,
                "status_b": row.get("status") if kind == "only-in-b" else None,
                "label_a": label_a, "label_b": label_b,
            })
    for row in result.get("status_diff", []):
        rows.append({
            "kind": "status-diff", "host": row.get("host", ""), "path": row.get("path", ""),
            "method": row.get("method", "GET"), "url": row.get("url", ""),
            "status_a": row.get("status_a"), "status_b": row.get("status_b"),
            "label_a": label_a, "label_b": label_b,
        })
    return rows


def record(project, scan_id: int, result: dict, label_a: str, label_b: str) -> dict:
    """Persist diff candidates as AUTHZ candidates for matrix review."""
    rows = _candidates(result, label_a, label_b)
    from app import services
    for row in rows:
        host = row["host"] or project.root_target
        host_id = db.upsert_host(project.db_path, host, host, scan_id)
        path = row["path"] or "/"
        endpoint_id = services.add_endpoint(
            project.db_path, host_id, path, scan_id,
            source="role-diff", method=row["method"], url=row["url"] or None)
        db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id,
            "AUTHZ", CANDIDATE_KIND,
            f"{row['kind']}: {row['method']} {path}",
            json.dumps({**row, "note": CANDIDATE_NOTE}))
    return {"recorded": len(rows)}


def list_candidates(project, limit: int = 200) -> list[dict]:
    """Read-only listing for UI/report; newest first."""
    conn = db.get_conn(project.db_path)
    try:
        rows = conn.execute(
            "SELECT f.id, f.scan_id, h.hostname, f.value, f.raw_json, f.created_at "
            "FROM findings f LEFT JOIN hosts h ON h.id=f.host_id "
            f"WHERE f.kind=? ORDER BY f.id DESC LIMIT {int(limit)}",
            (CANDIDATE_KIND,)).fetchall()
    finally:
        conn.close()
    out = []
    for row in rows:
        try:
            payload = json.loads(row["raw_json"] or "{}")
        except ValueError:
            payload = {}
        out.append({
            "id": row["id"], "scan_id": row["scan_id"], "host": row["hostname"] or "",
            "value": row["value"], "kind": payload.get("kind", ""),
            "status_a": payload.get("status_a"), "status_b": payload.get("status_b"),
            "label_a": payload.get("label_a", ""), "label_b": payload.get("label_b", ""),
            "note": payload.get("note", CANDIDATE_NOTE),
        })
    return out
