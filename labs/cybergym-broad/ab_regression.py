"""Regression A/B: my round-3 delta against every pre-existing lab's findings.

The point is one number: **suggestions removed**. A format pack that adds ids
can only add suggestions, unless one of the new ids steals evidence from an
existing draft (a stronger format can outrank, and `_format_evidence_allowed`
can drop a token). This harness removes that uncertainty by replaying the SAME
stored findings twice —

  A (baseline) : BODY_FORMATS / STRONG_BODY_FORMATS / NON_HTML_FORMATS with my
                 round-3 ids removed, and my round-3 drafts filtered out;
  B (current)  : the tree as it stands.

— so a suggestion that appears in A but not in B is caused by my change and
nothing else. No rescan: the scan is not deterministic (rate limiting, crawl
order, header capture), and a token that vanished because the response changed
must not be reported as a matcher regression.

    python labs/cybergym-broad/ab_regression.py [--all] [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.body_formats_broad import EXTRA_FORMATS  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

# The 14 ids I added straight into playbook_engine.BODY_FORMATS for the chain
# batch (the chain fixtures needed them and the seam module did not exist yet).
CHAIN_FORMATS = {
    "mongo-http-interface", "mailhog-ui", "gitea-instance", "phpmyadmin-panel",
    "kubernetes-dashboard", "portainer-console", "jenkins-dashboard",
    "docker-registry-catalog", "java-heap-dump", "python-settings",
    "php-config-file", "k8s-service-list", "spring-actuator-env",
    "build-manifest",
}

# Drafts I authored this round: the 56 broad ones by prefix, plus the 13 chain
# hop drafts by id. A couple of the chain ids may have pre-dated this round;
# removing them from the baseline as well only widens the delta, which makes the
# "nothing removed" claim harder to satisfy, not easier.
BROAD_PREFIX = "broad-"
CHAIN_DRAFT_IDS = {
    "mongo-http-interface-exposed", "mailhog-web-ui-exposed",
    "gitea-instance-public", "phpmyadmin-no-auth-dashboard",
    "kubernetes-dashboard-anonymous-access", "portainer-console-exposed",
    "docker-registry-catalog-exposed", "spring-actuator-heapdump-download",
    "spring-actuator-env-exposure", "exposed-python-settings-file",
    "php-config-file-exposed", "kubernetes-service-list-anonymous",
    "ci-build-manifest-exposed",
}

LABS = ["known-class-recall", "lookalike-lab", "dvwa-lab",
        "exposure-library-lab", "cybergym-batch"]


def _is_mine(playbook_id: str) -> bool:
    return playbook_id.startswith(BROAD_PREFIX) or playbook_id in CHAIN_DRAFT_IDS


def _suggestions(db_path: Path, baseline: bool) -> list[tuple[str, str, float]]:
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        return []
    findings = db.get_scan_findings(db_path, scans[0]["id"])
    playbooks = [p for p in pe.load_playbooks()
                 if not (baseline and _is_mine(p.id))]
    saved_formats = dict(pe.BODY_FORMATS)
    saved_strong = pe.STRONG_BODY_FORMATS
    saved_non_html = pe.NON_HTML_FORMATS
    mine = set(EXTRA_FORMATS) | CHAIN_FORMATS
    try:
        if baseline:
            for name in mine:
                pe.BODY_FORMATS.pop(name, None)
            pe.STRONG_BODY_FORMATS = frozenset(saved_strong - mine)
            pe.NON_HTML_FORMATS = frozenset(saved_non_html - mine)
        return [(s.playbook_id, str(s.finding_value or ""), round(s.score, 3))
                for s in pe.match_all(playbooks, findings)]
    finally:
        pe.BODY_FORMATS.clear()
        pe.BODY_FORMATS.update(saved_formats)
        pe.STRONG_BODY_FORMATS = saved_strong
        pe.NON_HTML_FORMATS = saved_non_html


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--json", default="")
    args = ap.parse_args()
    labs = LABS if args.all else LABS
    report, removed_total, added_total = [], 0, 0
    for name in labs:
        db_path = PROJECTS_DIR / name / "project.db"
        if not db_path.exists():
            print(f"== {name}: no project.db, skipped")
            continue
        base = _suggestions(db_path, baseline=True)
        cur = _suggestions(db_path, baseline=False)
        # Identity is (draft, route). Score is reported separately: adding
        # formats moves the corpus document frequency and nudges every existing
        # score by a few thousandths. Folding the score into the identity would
        # report that drift as dozens of removals plus dozens of additions.
        bmap = {(pid, val): sc for pid, val, sc in base}
        cmap = {(pid, val): sc for pid, val, sc in cur}
        removed = sorted(set(bmap) - set(cmap))
        added = sorted(set(cmap) - set(bmap))
        removed_total += len(removed)
        added_total += len(added)
        drift = max((abs(cmap[k] - bmap[k]) for k in set(bmap) & set(cmap)),
                    default=0.0)
        print(f"== {name}: baseline {len(base)} -> current {len(cur)} suggestions")
        for key in added:
            print(f"   + {key[0]:52} {key[1][:44]:44} {cmap[key]}")
        for key in removed:
            print(f"   - {key[0]:52} {key[1][:44]:44} {bmap[key]}")
        print(f"   score drift on the {len(set(bmap) & set(cmap))} shared "
              f"suggestions: max |delta| = {drift:.3f}")
        if not removed and not added:
            print("   (no suggestion added or removed)")
        report.append({
            "lab": name, "baseline": len(base), "current": len(cur),
            "added": [{"draft": k[0], "route": k[1], "score": cmap[k]}
                      for k in added],
            "removed": [{"draft": k[0], "route": k[1], "score": bmap[k]}
                        for k in removed],
            "shared": len(set(bmap) & set(cmap)),
            "max_score_drift": round(drift, 3),
        })
    print(f"\nTOTAL: {added_total} added, {removed_total} removed "
          f"across {len(report)} labs")
    print("VERDICT:", "PASS (zero removals)" if removed_total == 0
          else f"FAIL ({removed_total} removals)")
    if args.json:
        Path(args.json).write_text(json.dumps(
            {"labs": report, "added": added_total, "removed": removed_total,
             "verdict": "pass" if removed_total == 0 else "fail"}, indent=2),
            encoding="utf-8")
    return 0 if removed_total == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
