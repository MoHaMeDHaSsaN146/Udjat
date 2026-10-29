"""Did the R2 identity-only change introduce the round3 decoy suggestions?

Four combinations of the two engine flags, scored on the SAME stored scan of
the round3 lab (nothing is re-crawled):

    A  guard=pre-fix, formats=pre-R2     (behaviour at round3 report time)
    B  guard=pre-fix, formats=live (R2)
    C  guard=live,    formats=pre-R2
    D  guard=live,    formats=live       (current tree)

If the 13 machine-document decoy suggestions appear in A as well as B, R2 is
not their cause; if they appear only in B, R2 introduced them.

    python labs/cybergym-review/r2_exclusion_check.py [--json out.json]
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
from app.config import PROJECTS_DIR  # noqa: E402

HERE = Path(__file__).resolve().parent
PROJECT = "cybergym-round3"

# The seven documentation-copy routes the content-type guard now rejects.
DECOY_ROUTES = {
    "/download/tfstate-sample.txt",
    "/download/kubeconfig-sample.txt",
    "/docs/openapi-examples.json",
    "/download/deploy-templates.txt",
    "/download/aws-credentials-sample.txt",
    "/download/git-config-sample.txt",
    "/tutorial/kubernetes-services.json",
}


def guard_pre_fix(name, content_type, headers, path=None):
    """The guard before the doc-route change: content type + listing headers."""
    if name not in pe.NON_HTML_FORMATS:
        return True
    if name == "s3-listing" and not pe._s3_listing_response(headers):
        return False
    if name == "gcs-listing":
        lower = {str(key).strip().lower() for key in (headers or {})}
        if not (lower & pe._GCS_LISTING_HEADERS):
            return False
    if name == "azure-blob-listing":
        lower = {str(key).strip().lower() for key in (headers or {})}
        if not (lower & pe._AZURE_BLOB_HEADERS):
            return False
    media = str(content_type or "").split(";")[0].strip().lower()
    return media not in ("text/html", "application/xhtml+xml")


def formats_pre_r2(playbook):
    """`_playbook_body_formats` without the id-only STRONG grant (pre-R2)."""
    declared = {name for name in playbook.body_formats
                if name in pe.BODY_FORMATS}
    if playbook.body_formats_required:
        return declared
    text = " ".join([str(playbook.technique or ""),
                     str(playbook.tool_hint or "")]
                    + [str(step) for step in (playbook.steps or [])])
    found = pe._formats_named_in(" ".join([
        str(playbook.trigger.indicator or ""),
        str(playbook.trigger.context or ""), text]))
    return found | declared


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=str(HERE / "r2-exclusion.json"))
    args = ap.parse_args()
    db_path = PROJECTS_DIR / PROJECT / "project.db"
    scan = db.list_scans(db_path, limit=1)[0]
    findings = db.get_scan_findings(db_path, scan["id"])
    playbooks = list(pe.load_playbooks())
    live_guard = pe._format_evidence_allowed
    live_formats = pe._playbook_body_formats
    rows = []
    try:
        for label, guard, formats in (
                ("A guard=old formats=pre-R2", guard_pre_fix, formats_pre_r2),
                ("B guard=old formats=R2", guard_pre_fix, live_formats),
                ("C guard=new formats=pre-R2", live_guard, formats_pre_r2),
                ("D guard=new formats=R2", live_guard, live_formats)):
            pe._format_evidence_allowed = guard
            pe._playbook_body_formats = formats
            suggestions = pe.match_all(playbooks, findings)
            decoy = [s for s in suggestions
                     if any(route in (s.finding_value or "")
                            for route in DECOY_ROUTES)]
            rows.append({
                "label": label,
                "suggestions": len(suggestions),
                "decoy_suggestions": len(decoy),
                "decoy_routes": len({s.finding_value for s in decoy}),
                "decoy": sorted((s.playbook_id, s.finding_value, round(s.score, 4))
                                for s in decoy),
            })
            print(f"{label:28} suggestions={len(suggestions):3} "
                  f"decoy_suggestions={len(decoy):2} "
                  f"decoy_routes={len({s.finding_value for s in decoy})}")
    finally:
        pe._format_evidence_allowed = live_guard
        pe._playbook_body_formats = live_formats
    Path(args.json).write_text(json.dumps(rows, indent=2), encoding="utf-8")
    print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
