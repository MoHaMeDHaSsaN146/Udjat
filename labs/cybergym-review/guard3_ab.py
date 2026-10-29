"""Before/after diff for the doc-route half of the content-type guard.

The SAME saved scan is scored twice: once with the guard as it was (HTML
content type plus the bucket-listing header requirements) and once with the
live guard (which also rejects a documentation route or a sample filename).
The only variable is the guard — the findings are the ones the labs already
crawled and stored, so nothing is re-fetched.

    python labs/cybergym-review/guard3_ab.py [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as engine  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

HERE = Path(__file__).resolve().parent

PROJECTS = [
    "hackbot-review-anon", "hackbot-review",
    "cybergym-batch", "cybergym-broad", "cybergym-round3",
    "known-class-recall", "lookalike-lab", "exposure-library-lab",
    "error-evidence-lab", "dvwa-lab", "indep-vulnweb",
]


def guard_before(name, content_type, headers, path=None):
    """The guard as it was BEFORE the doc-route change (content type only)."""
    if name not in engine.NON_HTML_FORMATS:
        return True
    if name == "s3-listing" and not engine._s3_listing_response(headers):
        return False
    if name == "gcs-listing":
        lower = {str(key).strip().lower() for key in (headers or {})}
        if not (lower & engine._GCS_LISTING_HEADERS):
            return False
    if name == "azure-blob-listing":
        lower = {str(key).strip().lower() for key in (headers or {})}
        if not (lower & engine._AZURE_BLOB_HEADERS):
            return False
    media = str(content_type or "").split(";")[0].strip().lower()
    return media not in ("text/html", "application/xhtml+xml")


def suggestions(playbooks, findings):
    out = {}
    for sug in engine.match_all(playbooks, findings):
        out[(sug.finding_id, sug.playbook_id)] = (sug.score,
                                                  tuple(sug.matched),
                                                  sug.finding_value)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=str(HERE / "guard3-ab.json"))
    ap.add_argument("--scan", action="append", default=[],
                    metavar="PROJECT=ID",
                    help="use a specific scan id instead of the newest one")
    ap.add_argument("--all-scans", action="store_true",
                    help="score every scan of a project (one project per host)")
    args = ap.parse_args()
    pinned = dict(row.split("=", 1) for row in args.scan)
    pinned = {name: int(sid) for name, sid in pinned.items()}
    playbooks = list(engine.load_playbooks())
    live = engine._format_evidence_allowed
    rows = []
    total_before = total_after = 0
    try:
        for project in PROJECTS:
            db_path = PROJECTS_DIR / project / "project.db"
            if not db_path.exists():
                print(f"skip  {project}: no project.db")
                continue
            scans = db.list_scans(db_path, limit=1)
            if args.all_scans:
                scans = db.list_scans(db_path, limit=50)
            if project in pinned:
                scans = [row for row in db.list_scans(db_path, limit=50)
                         if row["id"] == pinned[project]]
            scan = scans[0]
            findings = []
            seen = set()
            for row in scans:
                for finding in db.get_scan_findings(db_path, row["id"]):
                    if finding["id"] in seen:
                        continue
                    seen.add(finding["id"])
                    findings.append(finding)
            engine._format_evidence_allowed = guard_before
            old = suggestions(playbooks, findings)
            engine._format_evidence_allowed = live
            new = suggestions(playbooks, findings)
            gone = {k: v for k, v in old.items() if k not in new}
            added = {k: v for k, v in new.items() if k not in old}
            total_before += len(old)
            total_after += len(new)
            print(f"\n== {project} scan={scan['id']} findings={len(findings)} "
                  f"suggestions {len(old)} -> {len(new)}"
                  f"  removed={len(gone)} added={len(added)}")
            for (fid, pid), (score, matched, value) in sorted(
                    gone.items(), key=lambda kv: kv[1][2]):
                print(f"  - {score:.3f} {pid:52} {value}"
                      f"  <- {'; '.join(matched)[:80]}")
            for (fid, pid), (score, matched, value) in sorted(
                    added.items(), key=lambda kv: kv[1][2]):
                print(f"  + {score:.3f} {pid:52} {value}"
                      f"  <- {'; '.join(matched)[:80]}")
            rows.append({"project": project, "scan_id": scan["id"],
                         "findings": len(findings),
                         "before": len(old), "after": len(new),
                         "removed": [{"score": v[0], "playbook": k[1],
                                      "route": v[2], "matched": list(v[1])}
                                     for k, v in gone.items()],
                         "added": [{"score": v[0], "playbook": k[1],
                                    "route": v[2], "matched": list(v[1])}
                                   for k, v in added.items()]})
    finally:
        engine._format_evidence_allowed = live
    print(f"\nTOTAL suggestions {total_before} -> {total_after} "
          f"({total_after - total_before:+d})")
    Path(args.json).write_text(json.dumps(rows, indent=2), encoding="utf-8")
    print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
