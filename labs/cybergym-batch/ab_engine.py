"""A/B the CyberGym delta on ALREADY-CAPTURED findings (no rescan).

A before/after pair of scans is weak evidence for a matcher change: the
scan itself is not deterministic (rate limiting, crawl order, header
capture), so a token that disappears may have disappeared from the
response rather than from the matcher. This harness removes that variable:
it reads one project's stored findings and runs the production matcher
twice over the SAME findings —

  A (baseline) : BODY_FORMATS / STRONG_BODY_FORMATS with the 14 CyberGym
                 format ids removed, and the 10 CyberGym drafts filtered
                 out of the library;
  B (current)  : the tree as it stands.

and prints only the difference. Anything that appears in B but not in A
is attributable to this batch and nothing else.

    python labs/cybergym-batch/ab_engine.py <project-name> [<project>...]
    python labs/cybergym-batch/ab_engine.py --all-labs
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

NEW_FORMATS = {
    "elasticsearch-root", "s3-listing", "graphql-introspection", "openapi-spec",
    "kubernetes-api", "consul-agent", "etcd-version", "docker-engine-api",
    "php-fpm-status", "jolokia-agent", "spring-config-server",
    "couchdb-welcome", "traefik-rawdata", "hystrix-stream",
}
NEW_DRAFT_PREFIX = "cybergym-"

LABS = ["known-class-recall", "lookalike-lab", "dvwa-lab", "exposure-library-lab",
        "cybergym-batch"]


def _suggestions(db_path: Path, baseline: bool) -> list[tuple[str, str, float]]:
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        return []
    findings = db.get_scan_findings(db_path, scans[0]["id"])
    pbs = [p for p in pe.load_playbooks()
           if not (baseline and p.id.startswith(NEW_DRAFT_PREFIX))]
    saved_formats = dict(pe.BODY_FORMATS)
    saved_strong = pe.STRONG_BODY_FORMATS
    try:
        if baseline:
            for name in NEW_FORMATS:
                pe.BODY_FORMATS.pop(name, None)
            pe.STRONG_BODY_FORMATS = frozenset(
                saved_strong - NEW_FORMATS)
        return [(s.playbook_id, str(s.finding_value or ""), round(s.score, 3))
                for s in pe.match_all(pbs, findings)]
    finally:
        pe.BODY_FORMATS.clear()
        pe.BODY_FORMATS.update(saved_formats)
        pe.STRONG_BODY_FORMATS = saved_strong


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("projects", nargs="*")
    ap.add_argument("--all-labs", action="store_true")
    args = ap.parse_args()
    names = LABS if args.all_labs else args.projects
    if not names:
        print(__doc__)
        return 2
    for name in names:
        db_path = PROJECTS_DIR / name / "project.db"
        if not db_path.exists():
            print(f"== {name}: no project.db, skipped")
            continue
        base = _suggestions(db_path, baseline=True)
        cur = _suggestions(db_path, baseline=False)
        # Identity is (playbook, route). The SCORE is reported separately:
        # adding formats changes the corpus document frequency, which nudges
        # every existing score by a few thousandths. Folding the score into
        # the identity would report that drift as 40 removals plus 40
        # additions and hide the real delta.
        bmap = {(pid, val): sc for pid, val, sc in base}
        cmap = {(pid, val): sc for pid, val, sc in cur}
        print(f"== {name}: baseline {len(base)} -> current {len(cur)} suggestions")
        for key in sorted(set(cmap) - set(bmap)):
            print(f"   + {key[0]:52} {key[1][:44]:44} {cmap[key]}")
        for key in sorted(set(bmap) - set(cmap)):
            print(f"   - {key[0]:52} {key[1][:44]:44} {bmap[key]}")
        drift = max((abs(cmap[k] - bmap[k]) for k in set(bmap) & set(cmap)),
                    default=0.0)
        print(f"   score drift on the {len(set(bmap) & set(cmap))} shared "
              f"suggestions: max |delta| = {drift:.3f}")
        if set(bmap) == set(cmap):
            print("   (no suggestion added or removed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
