"""Run the pending suggestions through the product path, twenty at a time.

Every item goes through ``auto_checks.run(..., only_match_id=...)`` — the same
path an Approve click uses. After each batch of 20 it prints the running verdict
counts, the free disk space and the elapsed time, and stops if free disk drops
below the 3 GiB floor. Nothing is counted as a result until it has a verdict.

Run on Kali:
    tmux new-session -d -s pending "python3 -u .bench/run_pending.py"
"""
from __future__ import annotations

import json
import shutil
import sys
import time
from collections import Counter

sys.path.insert(0, "/mnt/hgfs/Udjat")

from app import auto_checks, checks, db, runtime  # noqa: E402
from app.scheduler import resolve_project  # noqa: E402

PROJECT = "PracticeB-r4"
BATCH = 20
DISK_FLOOR_GB = 3.0
OUT = "/mnt/hgfs/Udjat/.bench/pending_run.jsonl"
VERDICTS = {"confirmed", "not_found", "inconclusive", "skipped", "error"}


def free_gb() -> float:
    return shutil.disk_usage("/").free / (1024 ** 3)


def main() -> int:
    project = resolve_project(PROJECT)
    pending = db.list_matches(project.db_path, "suggested")
    scans = sorted({int(row.get("scan_id") or 0) for row in pending})
    scan_id = max(scans) if scans else 0
    planned = [row for row in pending if int(row.get("scan_id") or -1) == scan_id]
    print(f"scan={scan_id} pending={len(planned)} all_pending={len(pending)}", flush=True)
    if not planned:
        return 0
    ids = sorted({str(row["playbook_id"]) for row in planned})
    auto_checks.save(project, ids)
    db.set_meta(project.db_path, "auto_checks_all", "1")
    print(f"allowlist={len(ids)} playbooks", flush=True)

    counts: Counter = Counter()
    start = time.time()
    log = open(OUT, "a", encoding="utf-8")
    with runtime.run_context(project):
        for index, row in enumerate(planned, 1):
            match_id = int(row["match_id"])
            playbook = str(row["playbook_id"])
            try:
                results = auto_checks.run(
                    project, scan_id, approved_by="operator-2026-11-10",
                    all_matches=True, max_runs=1, only_match_id=match_id)
            except (OSError, ValueError, RuntimeError) as exc:
                results = [{"match_id": match_id, "playbook_id": playbook,
                            "verdict": "error", "summary": str(exc)[:200]}]
            if results:
                verdict = str(results[0]["verdict"])
            else:
                # A playbook with no automated check is not "tested and clean":
                # it never reached the target, so it is its own verdict class.
                verdict = ("no_automated_check" if not checks.is_automated(playbook)
                           else "no_result")
            counts[verdict] += 1
            log.write(json.dumps({"match_id": match_id, "playbook": playbook,
                                  "verdict": verdict,
                                  "summary": (results[0].get("summary") if results else ""),
                                  "at": time.time()}) + "\n")
            log.flush()
            if index % BATCH == 0 or index == len(planned):
                elapsed = time.time() - start
                per = elapsed / index
                print(f"BATCH {index}/{len(planned)} "
                      f"counts={dict(sorted(counts.items()))} "
                      f"disk_free={free_gb():.2f}G elapsed={elapsed / 60:.1f}m "
                      f"per_item={per:.1f}s left~{(len(planned) - index) * per / 60:.1f}m",
                      flush=True)
                if free_gb() < DISK_FLOOR_GB:
                    print("STOP: disk floor reached", flush=True)
                    break
    log.close()
    print("FINISHED " + json.dumps(dict(sorted(counts.items()))), flush=True)
    print(f"still_pending={len(db.list_matches(project.db_path, 'suggested'))}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
