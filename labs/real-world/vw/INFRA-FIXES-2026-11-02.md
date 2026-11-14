# Infrastructure fixes found while covering demo.testfire.net — 2026-11-02

Every item below was reproduced on the Kali box before it was changed, and the
fix was measured afterwards. None of them is target-specific.

## 1. A restarted server never reloaded edited code

`restart._perform_restart` passed `os.getcwd()` to `localrun.ensure_local_copy`.
After the first move to `~/udjat-run`, that cwd *is* the local copy, so
`should_run_local()` returned False, the sync became a no-op, and every later
restart re-ran the code snapshot taken at 11:46. A fix edited at 12:20 was
"restarted" twice and never loaded; the only visible symptom was a template
that changed while the Python code behind it did not.

Fix: `localrun` records the real source in `<run-dir>/.udjat-src` (and honours
`UDJAT_SRC`, exported by `scripts/kali/run.sh`). `ensure_local_copy()` prefers a
source that is actually on a shared mount, so a restart from the copy syncs from
the share instead of copying the copy onto itself.

## 2. The request-budget store lived on hgfs and corrupted itself

`budget.store_path()` returned `PROJECTS_DIR/.request-budget.sqlite3`, which is
`/mnt/hgfs/Udjat/projects/...` whenever the sources sit on the VMware share.
The run log showed:

```
app.budget: budget store unusable during a request (database disk image is malformed); repairing
app.budget: budget store still unusable ... after repair: disk I/O error
app.scan: collector crawler failed: file is not a database
```

Every request was refused before it was sent, so a "successful" scan produced no
new data. Fix: the default moves to `db.local_state_root()` when the configured
directory is on a shared mount, the same rule `db.db_path_for()` already applies
to the project database.

## 3. The local-DB mirror erased rows written during a scan

`scan.run_scan` wrapped every scan in `localdb.local_scan`, which snapshots the
project DB, runs on the copy and exports the copy over the target at the end.
The mirror exists for hgfs write failures, but the DB already lives on local
disk whenever the project does. Consequences measured here:

* a scan row created after a long scan started (id 14) was 404 on its own status
  URL — the finishing scan exported a snapshot taken before that row existed;
* heartbeats were written into the mirror while the dashboard read the target,
  so a live scan looked dead and `reconcile_interrupted_scans` marked it failed
  after 120 s.

Fix: mirror only when `project.db_path` is really on a shared mount.

## 4. Failure markers outlived the scan id

`scan-<id>.failed.json` is a sidecar file, and SQLite reuses the highest row id
once that row is gone. A fresh scan 11 was therefore reported `failed` from its
first second by the marker its predecessor left behind. Fix:
`db.set_scan_owner` clears the marker on every new claim, and `_scan_snapshot`
honours a marker only when its `closed_at` is not older than the run's
`started_at`.

## 5. Heartbeats failed silently

The only writer of the beat was a daemon thread whose failures went to a run.log
nobody could read. The scan thread now also beats on progress (throttled), and
the last failure is exposed as `liveness.beat_error` on the status API.

## Measurement after the fixes

Same project, same target, full collector set:

| before | after |
| --- | --- |
| `POST /scan` row 404 / killed at 120 s | scan 14 persists, status 200 |
| heartbeat frozen at creation time | heartbeat age 0.1–20 s throughout |
| findings frozen at 6143 | findings 7000 → 7809 during the run |
| new scan produced no suggestions | 61 suggestions for scan 14 |

`/system` now also prints the projects directory and `UDJAT_DB_DIR`, which is
what identified the project/DB split in the first place.

## Still open

* POST forms are not crawled: `/bank/showTransactions` is still absent from the
  inventory even though the operator approved that submission.
* No PII detector (account/SSN/card numbers with a label) exists yet, so the
  authenticated "PII exposure" rows of the ALToroJ list remain uncovered.
* `_bridge_redirect_params` still keys on parameter *names*
  (`next|url|return|continue|redirect`), so `/disclaimer.htm?url=...` is the only
  redirect candidate; value-shaped URLs in other parameters are missed.
* `pytest` is not installed in the Windows workspace interpreter; the test suite
  was not run from here.
