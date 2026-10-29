"""Independent spot-check of the regression 'added' set.

Recomputes baseline/current myself (same A/B shape as ab_regression.py, which
is the only honest way to isolate my delta) and then, for every added
suggestion, dumps the OBSERVED evidence at that route: status, content type,
detected formats, header names, and whether the claimed format is among them.

Nothing here reads a report. The right/wrong judgement is made from the
`observed` block printed next to each suggestion.

Run: PYTHONPATH=D:/Udjat python labs/cybergym-broad/spotcheck_regression.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.body_formats_broad import EXTRA_FORMATS  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ab_regression import CHAIN_FORMATS, LABS, _is_mine  # noqa: E402


def _suggestions(db_path, baseline):
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        return [], {}
    findings = db.get_scan_findings(db_path, scans[0]["id"])
    playbooks = [p for p in pe.load_playbooks() if not (baseline and _is_mine(p.id))]
    saved = (dict(pe.BODY_FORMATS), pe.STRONG_BODY_FORMATS, pe.NON_HTML_FORMATS)
    mine = set(EXTRA_FORMATS) | CHAIN_FORMATS
    try:
        if baseline:
            for name in mine:
                pe.BODY_FORMATS.pop(name, None)
            pe.STRONG_BODY_FORMATS = frozenset(saved[1] - mine)
            pe.NON_HTML_FORMATS = frozenset(saved[2] - mine)
        out = [(s.playbook_id, str(s.finding_value or ""), round(s.score, 3))
               for s in pe.match_all(playbooks, findings)]
    finally:
        pe.BODY_FORMATS.clear()
        pe.BODY_FORMATS.update(saved[0])
        pe.STRONG_BODY_FORMATS = saved[1]
        pe.NON_HTML_FORMATS = saved[2]
    by_value = {}
    for f in findings:
        by_value.setdefault(str(f.get("value") or ""), []).append(f)
    return out, by_value


def _observed(findings_for_value):
    """What the crawler actually saw at this route, from raw_json."""
    rows = []
    for f in findings_for_value:
        raw = f.get("raw_json")
        block = {}
        if raw:
            try:
                data = json.loads(raw) if isinstance(raw, str) else raw
                block = data.get("response") or {}
            except (TypeError, ValueError):
                block = {}
        for side in ("anon", "auth"):
            entry = block.get(side)
            if not isinstance(entry, dict):
                continue
            rows.append({
                "side": side,
                "status": entry.get("status"),
                "ctype": entry.get("content_type"),
                "formats": entry.get("formats"),
                "headers": sorted(k.lower() for k in (entry.get("headers") or {})),
            })
    return rows


def main() -> int:
    wanted = {"draft": [], "other": []}
    for name in LABS:
        db_path = PROJECTS_DIR / name / "project.db"
        if not db_path.exists():
            continue
        base, _ = _suggestions(db_path, baseline=True)
        cur, by_value = _suggestions(db_path, baseline=False)
        bset = {(p, v) for p, v, _ in base}
        added = sorted({(p, v) for p, v, _ in cur} - bset)
        print(f"\n===== {name}: {len(added)} added =====")
        for pid, val in added:
            score = next(s for p, v, s in cur if (p, v) == (pid, val))
            claimed = None
            try:
                pb = next(p for p in pe.load_playbooks() if p.id == pid)
                claimed = list(getattr(pb, "body_formats", []) or [])
            except StopIteration:
                pass
            print(f"\n  draft={pid}  score={score}")
            print(f"    value          : {val[:90]}")
            print(f"    draft claims   : body_formats={claimed}")
            for row in _observed(by_value.get(val, [])):
                print(f"    observed[{row['side']}]  status={row['status']} "
                      f"ctype={row['ctype']!r}")
                print(f"      formats      : {row['formats']}")
                print(f"      headers      : {row['headers']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
