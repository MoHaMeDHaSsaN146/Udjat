"""Would promoting the captured cookie facts to matcher evidence fire anything?

`endpoint_evidence()` (app/crawl_modes.py:455) copies 15 keys of the capture
into an endpoint finding's `raw_json['response']`. The capture itself has 17:
`cookies` and `signals` are dropped at that projection. `signals` has no
tokenizer class, so it is inert either way; `cookies` (name/samesite/secure/
httponly per cookie, value never read) is the only fact that could be promoted
today, and `_response_tokens` is the function that already promotes first-hand
header facts.

This measures the counterfactual WITHOUT touching the source: it loads the
stored findings of a finished scan, runs `match_all` as-is, then re-runs it
with (a) `cookies` re-attached to each finding's response block from
`endpoint_captures` and (b) `_response_tokens` monkeypatched to emit
`hdr:set-cookie` when a cookie was actually set. Both runs use the same
findings, the same library and the same scoring, so the delta is the change
and nothing else.

Reported as a MEASUREMENT OF THE PROJECTION, not of a shipped change — nothing
in app/ is modified.

Usage:
  measure_cookie_projection.py --project dvwa13-medium [--verbose]
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import playbook_engine as pe  # noqa: E402

DIRS = [REPO / "playbooks", REPO / "playbooks_drafts"]


def load_findings(db_path: Path) -> list[dict]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "select f.id, f.kind, f.value, f.raw_json, f.category, "
            "       e.path as endpoint_path "
            "from findings f left join endpoints e on e.id = f.endpoint_id"
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def cookie_map(db_path: Path) -> dict[tuple[str, str], list]:
    """(path, side) -> cookie facts, straight from the capture table."""
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "select path, anon_json, auth_json from endpoint_captures"
        ).fetchall()
    finally:
        conn.close()
    out = {}
    for path, anon, auth in rows:
        for side, raw in (("anon", anon), ("auth", auth)):
            if not raw:
                continue
            try:
                d = json.loads(raw)
            except ValueError:
                continue
            if d.get("cookies"):
                out[(path, side)] = d["cookies"]
    return out


def inject(findings: list[dict], cmap: dict) -> int:
    n = 0
    for f in findings:
        if not f.get("raw_json"):
            continue
        try:
            d = json.loads(f["raw_json"])
        except ValueError:
            continue
        block = d.get("response")
        if not isinstance(block, dict):
            continue
        hit = False
        for side in ("anon", "auth"):
            entry = block.get(side)
            if not isinstance(entry, dict):
                continue
            facts = cmap.get((f.get("endpoint_path"), side))
            if facts:
                entry["cookies"] = facts
                hit = True
        if hit:
            f["raw_json"] = json.dumps(d)
            n += 1
    return n


def pairs(sugs, paths: dict[int, str]) -> set[tuple[str, str]]:
    """Suggestion has no endpoint_path field; resolve it through finding_id."""
    return {(s.playbook_id, paths.get(s.finding_id, "")) for s in sugs}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    db_path = REPO / "projects" / args.project / "project.db"
    if not db_path.exists():
        print(f"no such project: {db_path}")
        return 1

    pbs = []
    for d in DIRS:
        if d.exists():
            pbs.extend(pe.load_playbooks(d))

    findings = load_findings(db_path)
    cmap = cookie_map(db_path)
    print(f"project {args.project}: {len(findings)} findings, "
          f"{len(pbs)} playbooks, {len(cmap)} capture sides with cookies")

    base = pe.match_all(pbs, [dict(f) for f in findings])
    paths = {f["id"]: str(f.get("endpoint_path") or "") for f in findings}
    print(f"\nbaseline suggestions: {len(base)}")
    for s in base:
        print(f"  . {s.playbook_id:<58} {paths.get(s.finding_id, '')} "
              f"({s.score:.4f})")

    # Monkeypatch: promote a real Set-Cookie to hdr:set-cookie evidence.
    original = pe._response_tokens

    def patched(finding):
        out = original(finding)
        raw = finding.get("raw_json")
        if not raw:
            return out
        try:
            d = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            return out
        block = d.get("response") if isinstance(d, dict) else None
        if not isinstance(block, dict):
            return out
        for side in ("anon", "auth"):
            entry = block.get(side)
            if isinstance(entry, dict) and entry.get("cookies"):
                out.setdefault("hdr:set-cookie", (1.0, "hdr"))
        return out

    pe._response_tokens = patched
    try:
        injected = inject(findings, cmap)
        after = pe.match_all(pbs, [dict(f) for f in findings])
    finally:
        pe._response_tokens = original

    print(f"findings that gained cookie facts: {injected}")
    print(f"with cookie promotion: {len(after)} suggestions")

    added = sorted(pairs(after, paths) - pairs(base, paths))
    lost = sorted(pairs(base, paths) - pairs(after, paths))
    scores = {(s.playbook_id, paths.get(s.finding_id, "")): s.score
              for s in after}
    print(f"\n+{len(added)} / -{len(lost)}")
    for pb, path in added:
        print(f"  + {pb:<58} {path}  ({scores.get((pb, path), 0):.4f})")
    for pb, path in lost:
        print(f"  - {pb:<58} {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
