"""Read-only evidence dump for one project: why did each suggestion exist?

For every persisted `playbook_matches` row it prints the finding it landed on,
the response/form evidence the matcher can actually see, the playbook's own
structural tokens, and the matcher-only score for that exact pair. Bridge rows
(the form/param, cookie, authz and session bridges) are marked as such: their
score is assigned by the bridge, so `match_all` cannot reproduce it and the
`score` column reads `—`.

It also prints the pure-matcher suggestions for the whole project, so bridge
noise and matcher noise can be told apart. Nothing is written to the project;
nothing is sent to the target.

Usage:
  evidence_gj.py --project gj-r8-a3 [--top 15]
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import db as dbmod  # noqa: E402
from app import playbook_engine as pe  # noqa: E402

DIRS = [REPO / "playbooks", REPO / "playbooks_drafts"]
TIER_A = {"path", "status", "error", "tech", "cve", "file", "param", "tmpl"}


def load_findings(db_path: Path, scan_id: int) -> list[dict]:
    """Exactly what the engine sees.

    `db.get_scan_findings` injects the stored capture as `raw_json['response']`
    for endpoint findings. A hand-rolled SELECT misses that, the tokenizer then
    sees no headers at all, and a faithful rescore reports zero suggestions —
    measured the hard way on this project (attempt 4's first evidence dump said
    "pure matcher: 0", which was my loader's fault, not the matcher's).
    """
    return dbmod.get_scan_findings(db_path, scan_id)


def forms_for(db_path: Path) -> dict[str, list[str]]:
    conn = sqlite3.connect(db_path)
    try:
        out = {}
        for path, action, fields in conn.execute(
                "select coalesce(e.path, ''), coalesce(fo.action,''), coalesce(fo.fields_json,'[]') "
                "from endpoint_forms fo left join endpoints e on e.id = fo.endpoint_id"):
            try:
                names = [f.get("name") or f.get("field") or str(f)
                         for f in json.loads(fields)]
            except (ValueError, TypeError, AttributeError):
                names = []
            out.setdefault(path, []).append(f"{action or '-'}: {names}")
        return out
    finally:
        conn.close()


def tokens_of(finding: dict) -> dict[str, str]:
    try:
        ev = pe._response_tokens(finding)
    except Exception as exc:  # noqa: BLE001 - diagnostic tool
        return {"<error>": f"{type(exc).__name__}: {exc}"}
    return {tok: cls for tok, (_w, cls) in sorted(ev.items())}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--top", type=int, default=15)
    a = ap.parse_args()

    db = REPO / "projects" / a.project / "project.db"
    conn0 = sqlite3.connect(db)
    scan_id = conn0.execute("select max(id) from scans").fetchone()[0]
    conn0.close()
    findings = load_findings(db, scan_id)
    by_id = {f["id"]: f for f in findings}
    pbs = []
    for d in DIRS:
        if d.exists():
            pbs.extend(pe.load_playbooks(d))
    pb_by_id = {p.id: p for p in pbs}
    forms = forms_for(db)

    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "select m.finding_id, m.playbook_id, m.status, f.kind, f.value, "
            "       e.path as path "
            "from playbook_matches m join findings f on f.id=m.finding_id "
            "left join endpoints e on e.id=f.endpoint_id "
            "order by e.path, m.playbook_id").fetchall()
    finally:
        conn.close()

    # Mirror `match_and_record` exactly: same findings (with capture evidence),
    # same tech map, same priors, same force-list. Otherwise the rescore is a
    # different measurement wearing the same name.
    tech_map = pe.service_tech_map(db, findings)
    try:
        stats = dbmod.get_all_playbook_stats(db)
    except (OSError, ValueError):
        stats = {}
    try:
        forced = dbmod.approved_playbook_kinds(db)
    except (OSError, ValueError):
        forced = set()
    boosts = {}
    for host, names in tech_map.items():
        if host.startswith("service:") or not names:
            continue
        boosts[host] = pe.exploit_ordering_boost(a.project, names)
    scored = {(s.playbook_id, s.finding_id): s
              for s in pe.match_all(pbs, findings, tech_map, stats,
                                    boosts=boosts, forced=forced)}

    print(f"project {a.project}: {len(findings)} findings, {len(pbs)} playbooks, "
          f"{len(rows)} persisted suggestion(s)\n")
    for r in rows:
        f = by_id.get(r["finding_id"]) or {}
        key = (r["playbook_id"], r["finding_id"])
        s = scored.get(key)
        print(f"== {r['playbook_id']}  ->  {r['path'] or r['value']}  "
              f"[{r['status']}]")
        print(f"   finding kind={r['kind']} value={str(r['value'])[:90]}")
        if s is not None:
            print(f"   matcher score={s.score:.4f} margin={s.score - pe.SUGGEST_THRESHOLD:+.4f} "
                  f"reason={getattr(s, 'reason', '')[:120]}")
        else:
            print("   matcher score=—  (bridge row: score assigned by the bridge, "
                  "not reproducible by match_all)")
        toks = tokens_of(f)
        if toks:
            a_toks = {k: v for k, v in toks.items() if v in TIER_A}
            b_toks = {k: v for k, v in toks.items() if v not in TIER_A}
            print(f"   tier-A tokens: {sorted(a_toks)}")
            print(f"   tier-B tokens: {sorted(b_toks)}")
        if (r["path"] or "") in forms:
            print(f"   forms on path: {forms[r['path']][:3]}")
        pb = pb_by_id.get(r["playbook_id"])
        if pb is not None:
            ev = pe._playbook_evidence(pb)
            structural = sorted(k for k, (_w, c) in ev.items() if c != "prose")
            print(f"   playbook structural tokens ({len(structural)}): {structural[:14]}")
        print()

    print(f"== pure-matcher top {a.top} (no bridges) ==")
    for s in sorted(scored.values(), key=lambda x: -x.score)[:a.top]:
        f = by_id.get(s.finding_id) or {}
        print(f"   {s.score:.4f} (+{s.score - pe.SUGGEST_THRESHOLD:.4f}) "
              f"{s.playbook_id:<52} {f.get('endpoint_path') or f.get('value')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
