"""Business-logic phase: one bounded price-trust probe after a backup.

The page at ``/insecure_direct_object_ref_2.php`` posts a hidden
``ticket_price`` with the order form.  The check computes the charged total
from the untouched form once, then again with only that field replaced by
``0.01``; a materially lower server total confirms client-controlled pricing.
Two POSTs, no checkout is followed.  The fresh DB dump from the stored-XSS
phase is the rollback point; this checker records the session-only side effect
in its evidence.

Usage (on Kali, inside the repo):
    python3 labs/bwapp/tools/run_business_logic.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import checks, db  # noqa: E402
from labs.bwapp.tools import _build_common as common  # noqa: E402

OUT = ROOT / "labs" / "bwapp" / "business-logic-results-2026-11-12.json"

TARGET = {
    "bug_id": 64,
    "bug": "Insecure DOR (Order Tickets)",
    "route": "/insecure_direct_object_ref_2.php",
    "playbook": "price-tamper-accepted",
    "inputs": {
        "price_param": "ticket_price",
        "quantity_param": "ticket_quantity",
        "canary_price": "0.01",
        "total_label": "Total amount charged",
        "fields": json.dumps({"action": "order"}),
        "confirm": "on",
    },
}


def main() -> int:
    project = common.project()
    scan = common.scan_id(project)
    from app import auto_checks
    previous = auto_checks.configured(project)
    try:
        auto_checks.save(project, [TARGET["playbook"]])
        playbook = TARGET["playbook"]
        inputs = {"url": common.BASE + TARGET["route"]}
        inputs.update(TARGET["inputs"])
        named = {f.name for f in checks.needs_input(playbook)}
        if "cookie" in named:
            cookie = common.cookie_for(project, TARGET["route"])
            if cookie:
                inputs["cookie"] = cookie
        match_id, status = common.stage(
            project, scan, TARGET["route"], playbook,
            f"business logic bug {TARGET['bug_id']} price trust")
        if status != "suggested":
            row = {"verdict": "skipped", "summary": f"match is already {status}",
                   "match_id": match_id}
        else:
            result = common.execute(project, scan, match_id, inputs)
            row = {"verdict": result.get("verdict"),
                   "summary": str(result.get("summary") or "")[:800],
                   "match_id": match_id}
    finally:
        auto_checks.save(project, previous)

    payload = {"generated_at": db.now_iso(), "scan": scan,
               "target": common.BASE, "target_entry": TARGET,
               "result": row,
               "authorization": "operator-authorized business-logic phase after a "
                                "fresh mysqldump + project DB copy"}
    common.write_json(OUT, payload)
    print(json.dumps(row, ensure_ascii=False))
    print(f"written: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
