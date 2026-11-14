"""Two questions the tier-gate audit cannot answer by itself.

(1) Is a blocked/benign playbook actually part of what the DVWA benchmark
    scores? `header_blockers.py` reasons about the library in isolation; the
    benchmark only counts the ids in `analyze.EXPECT`. A playbook that is
    blocked AND expected is a scoring gap; a playbook that is blocked and not
    expected is only a library-quality issue.

(2) For every playbook filed as "benign — a Tier-B class carries the match",
    is that alternative class actually POPULATED by what the capture records on
    DVWA today? The audit reads the schema, which only proves a class is
    DECLARED. This reads real findings and checks whether the token the
    playbook would need ever appears in a finding's evidence. Declared but
    never populated is the same dead end as an uncaptured header, just harder
    to see.

Usage:
  verify_alternatives.py --project dvwa13-medium
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import playbook_engine as pe  # noqa: E402
from app.crawl_modes import SAFE_HEADERS  # noqa: E402

DIRS = [REPO / "playbooks", REPO / "playbooks_drafts"]
NON_HEADER_TIER_B = {"body", "form", "param", "file", "tech", "tmpl", "cve"}


def load_expect() -> tuple[dict, dict]:
    """Import analyze.py for its EXPECT / MODULE_PATH tables (single source)."""
    spec = importlib.util.spec_from_file_location(
        "dvwa_analyze", REPO / "labs" / "dvwa-levels" / "analyze.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.EXPECT, mod.MODULE_PATH


def expected_index(expect: dict) -> dict[str, str]:
    """playbook id -> module it is the expected answer for."""
    out = {}
    for module, ids in expect.items():
        for pid in ids:
            out.setdefault(pid, module)
    return out


def finding_evidence_union(db_path: Path) -> tuple[set[str], dict[str, int]]:
    """Every token any real finding offers, plus how many findings offer it."""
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
    union: set[str] = set()
    counts: dict[str, int] = {}
    for r in rows:
        ev = pe._finding_evidence(dict(r))
        for tok in ev:
            union.add(tok)
            counts[tok] = counts.get(tok, 0) + 1
    return union, counts


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default="dvwa13-medium")
    args = ap.parse_args()

    expect, module_path = load_expect()
    exp_index = expected_index(expect)

    pbs = {}
    for d in DIRS:
        if d.exists():
            for pb in pe.load_playbooks(d):
                pbs[pb.id] = pb

    blocked, benign = [], []
    for pid, pb in pbs.items():
        ev = pe._playbook_evidence(pb)
        hdr_tokens = [t.split(":", 1)[1] for t in ev if t.startswith("hdr:")]
        if not hdr_tokens:
            continue
        missing = [h for h in hdr_tokens if not SAFE_HEADERS.match(h)]
        if not missing or len(missing) != len(hdr_tokens):
            continue
        classes = {cls for _, cls in ev.values()}
        alt = classes & NON_HEADER_TIER_B
        (benign if alt else blocked).append((pid, sorted(set(missing)),
                                            sorted(alt), sorted(classes)))

    print(f"library: {len(pbs)} playbooks   "
          f"blocked {len(blocked)} / benign {len(benign)}")
    print(f"EXPECT covers {len(exp_index)} distinct playbook ids "
          f"across {len(expect)} modules\n")

    print("=" * 72)
    print("Q1 — blocked playbooks vs the DVWA EXPECT set")
    print("=" * 72)
    for pid, hdrs, _alt, classes in blocked:
        mod = exp_index.get(pid)
        mark = f"EXPECTED for '{mod}'" if mod else "not in EXPECT"
        print(f"  {pid:<58} {mark}")
        print(f"     dropped={hdrs}  classes={classes}")

    print()
    print("=" * 72)
    print("Q2 — benign playbooks: is the alternative class really populated?")
    print("=" * 72)

    db_path = REPO / "projects" / args.project / "project.db"
    if not db_path.exists():
        print(f"  no project db: {db_path}")
        return 1
    union, counts = finding_evidence_union(db_path)
    print(f"  evidence union from {args.project}: {len(union)} distinct tokens\n")

    for pid, hdrs, alt, _classes in benign:
        pb = pbs[pid]
        ev = pe._playbook_evidence(pb)
        alt_tokens = {t: cls for t, (_w, cls) in ev.items()
                      if cls in NON_HEADER_TIER_B}
        hit = {t: counts[t] for t in alt_tokens if t in union}
        mod = exp_index.get(pid)
        tag = f" [EXPECTED for '{mod}']" if mod else ""
        print(f"  {pid}{tag}")
        print(f"     alternative tokens declared : {sorted(alt_tokens)}")
        if hit:
            print(f"     POPULATED on this target     : "
                  f"{ {t: f'{c} findings' for t, c in hit.items()} }")
        else:
            print(f"     POPULATED on this target     : NONE — "
                  f"declared but never observed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
