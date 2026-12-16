"""Scan diffing (Phase 9): NEW / CHANGED / GONE between two scans.

Keying (documented, deterministic):
- identity of a finding = (hostname, kind, endpoint_path or "").
- NEW: identity in latest, absent in previous.
- GONE: identity in previous, absent in latest.
- CHANGED: identity in both, but the value differs (e.g. title changed,
  tech version bumped, status flipped). The pair is reported once.
Results are appended to scan_diffs (audit log) best-effort; the comparison
itself is pure and unit-testable via diff_findings().
"""

from __future__ import annotations

import logging
from pathlib import Path

from app import db

log = logging.getLogger(__name__)


def _key(f: dict) -> tuple:
    import json
    import re
    from app.normalize import endpoint_path, software_version
    try:
        raw = json.loads(f.get('raw_json') or '{}')
    except (ValueError, TypeError):
        raw = {}
    kind, value = f.get('kind', ''), f.get('value', '')
    identity = value
    if kind == 'open_port':
        match = re.search(r':(\d+)', value)
        identity = raw.get('port', match.group(1) if match else value)
    elif kind == 'tech':
        identity = software_version(value)[0]
    elif kind == 'mail_hygiene':
        identity = raw.get('check') or value.split(']')[0]
    elif kind == 'nuclei_hit':
        identity = (raw.get('template-id', value), raw.get('matched-at', ''))
    elif kind in ('live_host', 'dns_record', 'waf', 'cdn'):
        identity = kind
    elif kind in ('endpoint', 'wayback_url'):
        kind, identity = 'endpoint', ''
    elif kind == 'discovered_param':
        identity = raw.get('param', value)
    return (f.get('hostname', ''), f.get('service_id'), f.get('endpoint_method'), kind, endpoint_path(f['endpoint_path']) if f.get('endpoint_path') else '', str(identity))


def diff_findings(previous: list[dict], latest: list[dict]) -> dict:
    """Pure comparison. Returns {"new": [...], "changed": [...], "gone": [...]},
    where changed items are {"was": <old>, "now": <new>} pairs."""
    prev_map: dict[tuple[str, str, str], dict] = {}
    for f in previous:
        prev_map.setdefault(_key(f), f)
    latest_map: dict[tuple[str, str, str], dict] = {}
    for f in latest:
        latest_map.setdefault(_key(f), f)
    new = [latest_map[k] for k in latest_map if k not in prev_map]
    gone = [prev_map[k] for k in prev_map if k not in latest_map]
    changed = [{"was": prev_map[k], "now": latest_map[k]} for k in latest_map
               if k in prev_map and latest_map[k].get("value") != prev_map[k].get("value")]
    return {"new": new, "changed": changed, "gone": gone}


def diff_scans(db_path: Path, scan_a: int, scan_b: int,
               record: bool = True) -> dict:
    """Diff two scans of one project; optionally log rows to scan_diffs."""
    previous = db.get_scan_findings(db_path, scan_a)
    latest = db.get_scan_findings(db_path, scan_b)
    result = diff_findings(previous, latest)
    if record:
        conn = db.get_conn(db_path)
        try:
            for f in result["new"]:
                conn.execute(
                    "INSERT INTO scan_diffs(finding_value, change_type, "
                    "detected_at) VALUES(?, 'new', ?)",
                    (str(f.get("value", ""))[:500], db.now_iso()))
            for pair in result["changed"]:
                conn.execute(
                    "INSERT INTO scan_diffs(finding_value, change_type, "
                    "detected_at) VALUES(?, 'changed', ?)",
                    (str(pair["now"].get("value", ""))[:500], db.now_iso()))
            for f in result["gone"]:
                conn.execute(
                    "INSERT INTO scan_diffs(finding_value, change_type, "
                    "detected_at) VALUES(?, 'gone', ?)",
                    (str(f.get("value", ""))[:500], db.now_iso()))
            conn.commit()
        except Exception as exc:  # noqa: BLE001 - diff log must never break views
            log.warning("scan_diffs record failed (ignored): %s", exc)
        finally:
            conn.close()
    return result


def last_two_scans(db_path: Path) -> tuple[int | None, int | None]:
    scans = [s for s in db.list_scans(db_path, 100000) if s["status"] == "done"]
    if len(scans) < 2:
        return None, None
    return scans[1]["id"], scans[0]["id"]
