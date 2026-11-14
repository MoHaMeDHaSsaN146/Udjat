# Three runtime defects from the raw uvicorn log — 2026-11-02

## 1. NameError broke every /status with a failure marker

`_marker_applies()` used `datetime`/`timezone` while `app/web.py` imported
neither, so a scan that had a `scan-<id>.failed.json` sidecar answered HTTP 500
instead of its status. Fixed by importing both at module level.

Evidence: `GET /api/projects/testfire-auth6/scans/13/status` returned 500 before
the fix and 200 (`"status": "failed"`) after it.

## 2. FOREIGN KEY constraint failed in services._add_endpoint_once

`endpoints.first_seen_scan_id`/`last_seen_scan_id` reference `scans(id)`. The
UPDATE that merges a rediscovered endpoint's `source` wrote `last_seen_scan_id`
unconditionally, so if the scan row was gone (reconciled, killed, or erased by
the old local-DB mirror export) the whole persistence step raised
`sqlite3.IntegrityError: FOREIGN KEY constraint failed` and the collector's
findings were dropped.

Fix: the scan link is written only when `scans(id)` still exists; otherwise the
column stays NULL. The endpoint row itself is still merged.

Evidence: scan 16 (four collectors) completed `partial` with **zero** error
events and persisted findings, where the same path previously aborted.

## 3. "resume must retain original collectors" was an id-reuse bug

`scan_config:<id>` and `scan_checkpoints` are keyed by the scan id, and ids are
reused (INTEGER PRIMARY KEY without AUTOINCREMENT). A brand-new scan therefore
inherited the previous run's saved collector list and looked exactly like an
attempted resume with different collectors — three failures in one session
across restarts. Checkpoint rows would also have skipped work silently.

Fix: `db.create_scan()` deletes `scan_config:<id>` and `scan_checkpoints` for
the id it just allocated. Resume itself is deliberate (`--resume` validates the
collector set); what was wrong was treating a fresh row as a resume.

Evidence: scan 16 started with a four-collector set on a reused id with no
resume error and progressed normally.

## Why the local-run move has nothing to do with the venv or the tools

`localrun` changes only the working directory/sys.path of the application code
and where its SQLite files live. The virtualenv (`~/udjat-venv`) is still the
interpreter that runs the app, and the external tools under `~/tools` with the
same PATH are still what the collectors invoke; nothing was reinstalled,
relocated or re-resolved. That is why tool-based collectors behaved identically
before and after the move.
