"""Before/after on an already-recorded scan, with the new engine vs the old
semantics reconstructed in memory (no checkout, no edits to the tree).

Usage: python labs/cybergym-review/ab_compare.py <project> <ground_truth.py>
"""
from __future__ import annotations
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import db, playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402


def old_body_formats(playbook):
    text = " ".join(str(p or "") for p in (
        playbook.trigger.indicator, playbook.trigger.context,
        playbook.technique, playbook.tool_hint, *(playbook.steps or []))).lower()
    return {n for n, s in pe.BODY_FORMATS.items()
            if any(ph in text for ph in s["phrases"])} if text else set()


def old_trigger_formats(playbook):
    ident = " ".join(str(p or "") for p in (
        playbook.id.replace("-", " "), playbook.id,
        playbook.trigger.indicator, playbook.trigger.context)).lower()
    out = set()
    for n, s in pe.BODY_FORMATS.items():
        if n.replace("-", " ") in ident or any(ph in ident for ph in s["phrases"]):
            out.add(n)
    return out


def old_allowed(*_a, **_k):
    return True


def run(pbs, findings, before: bool):
    saved = (pe._playbook_body_formats, pe._playbook_trigger_formats,
             pe._format_evidence_allowed)
    if before:
        pe._playbook_body_formats = old_body_formats
        pe._playbook_trigger_formats = old_trigger_formats
        pe._format_evidence_allowed = old_allowed
    try:
        return pe.match_all(pbs, findings)
    finally:
        (pe._playbook_body_formats, pe._playbook_trigger_formats,
         pe._format_evidence_allowed) = saved


def main():
    project, gtpath = sys.argv[1], sys.argv[2]
    spec = importlib.util.spec_from_file_location("gt", gtpath)
    gt = importlib.util.module_from_spec(spec); spec.loader.exec_module(gt)
    dbp = PROJECTS_DIR / project / "project.db"
    sid = db.list_scans(dbp, limit=1)[0]["id"]
    findings = db.get_scan_findings(dbp, sid)
    pbs = pe.load_playbooks()
    before = run(pbs, findings, True)
    after = run(pbs, findings, False)
    bmap = {s.playbook_id: s for s in before}
    amap = {s.playbook_id: s for s in after}
    print(json.dumps({
        "project": project, "scan": sid, "findings": len(findings),
        "suggestions_before": len(before), "suggestions_after": len(after),
        "playbooks_before": len({s.playbook_id for s in before}),
        "playbooks_after": len({s.playbook_id for s in after}),
    }, indent=2))
    print("gained:", sorted(set(amap) - set(bmap)))
    print("lost:", sorted(set(bmap) - set(amap)))
    for cid in sorted(set(amap) | set(bmap)):
        b, a = bmap.get(cid), amap.get(cid)
        bs = round(b.score, 4) if b else None
        as_ = round(a.score, 4) if a else None
        if (b is None) != (a is None):
            print(f"  {cid:52} {bs} -> {as_}")
    if hasattr(gt, "CASES"):
        fired_b = {s.playbook_id for s in before}
        fired_a = {s.playbook_id for s in after}
        for case in gt.CASES:
            cid = case["id"]
            if (cid in fired_b) != (cid in fired_a):
                print(f"  CASE {cid}: before={cid in fired_b} after={cid in fired_a}")


if __name__ == "__main__":
    main()
