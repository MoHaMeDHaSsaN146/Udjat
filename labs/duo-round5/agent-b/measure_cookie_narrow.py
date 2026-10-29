"""What does the SHIPPED cookie evidence do to a frozen population?

Round 4 projected "+2 suggestions, csrf at 0.3748-0.3769" for cookie evidence by
monkeypatching `_response_tokens` to emit `hdr:set-cookie`. That projection
describes a mechanism the lead rejected: `hdr:set-cookie` is true of every login
response on the internet, and the capture redacts the header anyway, so the
token was both too broad and unreachable from real data. REQUEST-002 asks for
the narrow version instead: `cookie:<attr>` derived from the per-cookie facts.

This measures the shipped code, not a monkeypatch. `cookies` reach the matcher
only through `raw_json['response']`, and no stored scan has them yet (the
whitelist changed after those scans ran), so they are injected from
`endpoint_captures` — the same value the next scan will write — and the delta is
the evidence's effect and nothing else.

    python labs/duo-round5/agent-b/measure_cookie_narrow.py --project dvwa14-medium
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs" / "dvwa-levels"))

from app import playbook_engine as pe  # noqa: E402
from measure_cookie_projection import cookie_map, load_findings  # noqa: E402

TARGET_PATHS = ("/vulnerabilities/csrf", "/vulnerabilities/csrf/")
CSRF_BOOK = "csrf-detection-methodology-state-changing-endpoint-with-no-a"


def index(suggestions):
    return {(s.finding_id, s.playbook_id): s for s in suggestions}


def path_of(finding):
    return (finding.get("endpoint_path") or "").split("?")[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    a = ap.parse_args()

    db_path = ROOT / "projects" / a.project / "project.db"
    findings = load_findings(db_path)
    cmap = cookie_map(db_path)
    lib = list(pe.load_playbooks())
    print(f"project={a.project} findings={len(findings)} playbooks={len(lib)} "
          f"capture-sides-with-cookies={len(cmap)}")

    base = pe.match_all(lib, [dict(f) for f in findings])

    injected = 0
    for f in findings:
        if not f.get("raw_json"):
            continue
        try:
            doc = json.loads(f["raw_json"])
        except ValueError:
            continue
        block = doc.get("response")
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
            f["raw_json"] = json.dumps(doc)
            injected += 1
    print(f"findings carrying cookie facts after injection: {injected}")

    after = pe.match_all(lib, [dict(f) for f in findings])
    b, o = index(base), index(after)
    added = sorted(set(o) - set(b))
    removed = sorted(set(b) - set(o))
    drift = sorted(k for k in set(b) & set(o) if abs(b[k].score - o[k].score) > 1e-12)

    print(f"\nsuggestions before={len(base)} after={len(after)} "
          f"delta={len(after) - len(base):+d}")
    for tag, rows in (("NEW", added), ("GONE", removed)):
        for fid, pid in rows:
            f = next((x for x in findings if x["id"] == fid), {})
            score = o.get((fid, pid), b.get((fid, pid))).score
            print(f"  {tag:5} f{fid:<5} {path_of(f):26} {pid:56} "
                  f"score={score:.4f}")
    if drift:
        print(f"\ndrift on pairs that stayed: {len(drift)}")
        for k in drift[:10]:
            print(f"  {k[1]:56} {b[k].score:.4f} -> {o[k].score:.4f}")

    threshold = pe.SUGGEST_THRESHOLD
    csrf = [s for s in after if s.playbook_id == CSRF_BOOK]
    print(f"\ncsrf playbook rows: {len(csrf)}")
    for s in csrf:
        f = next((x for x in findings if x["id"] == s.finding_id), {})
        print(f"  f{s.finding_id} {path_of(f)} score={s.score:.4f} "
              f"margin={s.score - threshold:+.4f}")
    if csrf:
        worst = min(s.score for s in csrf)
        print(f"  smallest margin: {worst - threshold:+.4f} "
              f"({'fragile <0.05' if worst - threshold < 0.05 else 'above 0.05'})")

    print("\n== verdict ==")
    outside = [k for k in added + removed
               if not any(path_of(next((x for x in findings if x["id"] == k[0]),
                                       {})).startswith(p) for p in TARGET_PATHS)]
    print(f"  material changes outside /vulnerabilities/csrf: {len(outside)}")
    for fid, pid in outside:
        f = next((x for x in findings if x["id"] == fid), {})
        print(f"    f{fid} {path_of(f)} {pid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
