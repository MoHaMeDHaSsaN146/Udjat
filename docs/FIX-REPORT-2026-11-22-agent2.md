# Fix report — agent-2 (index + async DB isolation)

**Scope:** the two fixes assigned to agent-2. Files touched: `app/db.py`,
`app/web.py`, and two new test modules. No file owned by agent-1
(`base.py`, `scope.py`, `localdb.py`) was modified.

**Environment:** Kali `192.168.8.105`, venv `/home/kali/udjat-venv`,
repo `/mnt/hgfs/Udjat`.

---

## Fix 1 — hot-path indexes (the 30× dedupe query)

### Problem

`add_finding()` dedupes every row with:

```sql
SELECT id FROM findings
WHERE scan_id=? AND host_id=?
  AND COALESCE(endpoint_id,-1)=COALESCE(?,-1)
  AND kind=? AND value=? AND service_id IS ?
```

The only usable index was `finding_service(service_id)`, which has almost no
selectivity (most findings share a service or are NULL). The planner scanned
the same rows for every insert.

### Change

`app/db.py` now defines one `QUERY_INDEXES` block, appended to `SCHEMA` for new
projects and applied lazily by `get_conn()` for projects created before this
change:

```sql
CREATE INDEX IF NOT EXISTS findings_dedupe
  ON findings(scan_id, host_id, kind, value, endpoint_id);
CREATE INDEX IF NOT EXISTS endpoints_scan ON endpoints(first_seen_scan_id);
CREATE INDEX IF NOT EXISTS endpoints_host_path ON endpoints(host_id, path);
CREATE INDEX IF NOT EXISTS matches_finding
  ON playbook_matches(finding_id, playbook_id);
```

`_INDEX_ENSURED` keeps the lazy upgrade to one write per DB path per process.
A read-only DB fails the index write and keeps serving reads (the error is
caught, not raised).

### Evidence (measured, not asserted)

5,000 findings in a fresh project, 300 dedupe lookups:

```
before=0.210s after=0.007s speedup=31.4x
plan: SEARCH findings USING INDEX findings_dedupe
      (scan_id=? AND host_id=? AND kind=? AND value=?)
```

Old-project upgrade: drop `findings_dedupe`, close, reopen through
`get_conn()` → the index is recreated (`lazy ensured: True`).

Tests (`tests/test_db_query_indexes.py`, 3 tests, OK in 0.30s):

- new project has all four indexes;
- an old project gets `findings_dedupe` on first open;
- 5,000 findings: plan uses `findings_dedupe` and the measured time is at
  least 2× faster (the real run was 31×; the assertion is deliberately
  tolerant for CI).

---

## Fix 2 — DB/file work off the event loop

### Problem

Async handlers called SQLite (and session JSON) directly. A write waiting on
a lock can block for `sqlite3.connect(timeout=30)` seconds, freezing every
page and WebSocket in the dashboard.

### Change

Every direct DB/file call in an async handler is now
`await asyncio.to_thread(...)`. The handlers touched:

| Handler | Calls moved to a worker thread |
|---|---|
| `start_scan_with_fuzz` | `ensure_project`, `target_budget.get/save`, `_auto_checks.save`, `sessions.get_session`, `db.create_scan` |
| `captures_refresh` | `db.list_scans`, `sessions.get_session` |
| `project_settings_api` | `project_settings.set/load`, `db.set_meta` |
| `finding_lifecycle` | `db.finding_detail_row` ×2, `db.save_assessment`, `retest.claim_fixed/plan_retest/close/reopen` |
| `approve_run` | `db.get_match` ×2 |
| `manual_verdict` | `db.get_match` ×2, `checks.record_manual_verdict` |
| `sessions_action` | `sessions.save_session/delete_session`, `authlogin.save` |
| `preset_create` | `db.create_preset` |
| `fuzz_job_ws` | `db.get_fuzz_job` ×2 |

`sessions_action`'s `db.create_scan` was already inside `_crawl`, which was
already passed to `asyncio.to_thread`; it is verified, not rewritten. The
direct session-store file writes in the same handler were also wrapped.

### Evidence (measured, not asserted)

A real ASGI request through `httpx.ASGITransport` against the actual
`create_app()`. `db.set_meta` was replaced with a function that sleeps 1.2s:

```
GET /projects while write pending: 0.035s status=200
POST total: 1.225s status=200
```

If the handler called `db.set_meta` directly, the GET would have waited for
the remaining ~1.05s; the test asserts `< 0.6s` and would fail.

Tests (`tests/test_web_async_db.py`, 2 tests, OK in 1.55s):

- `test_slow_write_does_not_freeze_a_read` — the measurement above;
- `test_no_async_handler_calls_db_directly` — AST guard over `app/web.py`;
  zero direct `db.*` calls in async handler bodies (nested sync helpers that
  are handed to `to_thread` are allowed).

---

## Regression checks

| Check | Result |
|---|---|
| `tests.test_db_query_indexes` | 3 tests, OK (0.30s) |
| `tests.test_web_async_db` | 2 tests, OK (1.55s) |
| `tests.test_integration` (with `tests/` on path) | 18 tests, OK (43s) |
| `tests.test_localdb`, `tests.test_retest_report` | 28 tests, OK (49s) |
| `tests.test_suggestion_*` | 24 tests, OK |
| Full suite | `Ran 3810 tests in 1836.711s — OK (skipped=2), EXIT=0` |

## Commit

`d81fe9c` — 5 files, 496 insertions(+), 46 deletions(-); no push

No push, no `main`, no file outside the two assigned modules and their tests.
