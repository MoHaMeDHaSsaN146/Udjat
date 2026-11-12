"""Run the authorized bWAPP mapping table through ``auto_checks``.

Each entry with ``status: mapped`` is staged as a SUGGESTED match on the
current scan and executed with the table's exact inputs.  The project's
``auto_checks`` allowlist is replaced for the duration and restored in a
``finally`` block, so a crash cannot leave the lab allowlisted.

Usage (on Kali, inside the repo):
    python3 labs/bwapp/tools/run_mapping.py [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import auto_checks, checks, db  # noqa: E402
from labs.bwapp.tools import _build_common as common  # noqa: E402

MAPPING = ROOT / "labs" / "bwapp" / "mapping-2026-11-12.json"
OUT = ROOT / "labs" / "bwapp" / "mapping-results-2026-11-12.json"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--retry", action="store_true",
                    help="stage a fresh finding generation (r2) for re-runs")
    ap.add_argument("--only", default="",
                    help="comma-separated bug ids to run (empty = all)")
    ap.add_argument("--generation", default="r2",
                    help="finding generation suffix for --retry (default r2)")
    args = ap.parse_args()

    table = json.loads(MAPPING.read_text(encoding="utf-8"))
    entries = [e for e in table["entries"] if e.get("status") == "mapped"]
    if args.only:
        wanted = {part.strip() for part in args.only.split(",") if part.strip()}
        entries = [e for e in entries if str(e["bug_id"]) in wanted]
    if args.retry:
        common.KIND = f"mapping-2026-11-12-{args.generation}"
    playbooks = sorted({e["playbook"] for e in entries})
    unknown = [p for p in playbooks if not checks.is_automated(p)]
    if unknown:
        print(json.dumps({"error": "no automated check", "playbooks": unknown}))
        return 2
    if args.dry_run:
        print(json.dumps({"mapped": len(entries), "playbooks": playbooks,
                          "entries": [e["route"] for e in entries]}, indent=1))
        return 0

    project = common.project()
    scan = common.scan_id(project)
    previous = auto_checks.configured(project)
    rows: list[dict] = []
    try:
        auto_checks.save(project, playbooks)
        print(json.dumps({"project": str(project.db_path), "scan": scan,
                          "allowlist": playbooks}, ensure_ascii=False))
        for entry in entries:
            playbook = entry["playbook"]
            named = {f.name for f in checks.needs_input(playbook)}
            inputs: dict[str, str] = {}
            if "url" in named:
                inputs["url"] = common.BASE + entry["route"]
            inputs.update({str(k): str(v) for k, v in (entry.get("inputs") or {}).items()})
            if "cookie" in named:
                cookie = common.cookie_for(project, entry["route"])
                if cookie:
                    inputs["cookie"] = cookie
            match_id, status = common.stage(
                project, scan, entry["route"], playbook,
                f"bug {entry['bug_id']} :: {entry.get('reason', '')}",
                params=())
            if status != "suggested":
                rows.append({"bug_id": entry["bug_id"], "route": entry["route"],
                             "playbook": playbook, "match_id": match_id,
                             "verdict": "skipped",
                             "summary": f"match is already {status}"})
                print(json.dumps(rows[-1], ensure_ascii=False))
                continue
            result = common.execute(project, scan, match_id, inputs)
            row = {"bug_id": entry["bug_id"], "route": entry["route"],
                   "playbook": playbook, "match_id": match_id,
                   "verdict": result.get("verdict"),
                   "summary": str(result.get("summary") or "")[:500]}
            rows.append(row)
            print(json.dumps(row, ensure_ascii=False))
    finally:
        auto_checks.save(project, previous)

    out = (OUT.with_name(f"mapping-results-2026-11-12-{args.generation}.json")
           if args.retry else OUT)
    payload = {"generated_at": db.now_iso(), "scan": scan, "target": common.BASE,
               "table": str(MAPPING.relative_to(ROOT)),
               "generation": args.generation if args.retry else "r1",
               "mapped_entries": len(entries), "rows": rows,
               "counts": common.summary(rows)}
    common.write_json(out, payload)
    print(json.dumps(payload["counts"], ensure_ascii=False))
    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
