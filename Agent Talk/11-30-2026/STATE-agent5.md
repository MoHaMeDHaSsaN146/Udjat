# STATE-agent5 — 2026-11-30 (path-tree conversion)

**Task:** apply the approved design (PD-1..PD-9, PD-7 corrected) under PD-10/PD-11, then
promote the model and wire the approved shadow phase into the real scan loop.

**Branch / HEAD:** `precision-review-2026-11-15` / `0e9d041` before the promotion batch.
No push, `main` untouched. `tests/fixtures/articles.zip` is not mine.

**VERIFIED ON KALI (2026-11-30 10:10 UTC):** A1 batch — 12 trees, 10/10 tests, TEST_RC=0.

**VERIFIED ON KALI (2026-11-30 10:27:51 UTC):** A2 + importer — 13/13 tests, A2 78/78,
fixtures 378 → attached 326 / skipped 52 / trees 90, IMPORT_RC=0. Raw output in
`KALI-RUN-2026-11-30.txt`; the first A2 run failed on `template-arithmetic` and the fix is
recorded there.

**OPERATOR DECISION (2026-11-30):** production wiring is **shadow first** (design §7.2
phase 1), with PD-4 promotion of the model/engine into `app/pathways/`. Live role probes and
a site binder are a separate later step.

**Shadow implementation:**

- Promoted `model.py`, `engine.py`, `registry.py` and the A1/A2 tree modules to
  `app/pathways/` (`trees_a1.py` 12, `trees_a2.py` 78 = 90). Added `loader.py` and
  `shadow.py`.
- `app/collectors/pathways.py` is registered in `DEFAULT_ORDER` but off by default;
  `UDJAT_PATH_TREES=shadow` (or `on`/`1`) enables it. It writes
  `runs/<ts>/pathways-shadow.json`, returns no Finding, and sends no request.
- `execute()` is called for every executable chain with a runner that always returns
  `blocked: no-role-bound-site`; the execution path is tested with a synthetic read-only
  chain. The real corpus report is trees=90, chains=31, executable=0, withheld=31,
  live_requests=0, findings_changed=False.
- `app/scan.py` changed only for the import, `COLLECTORS` entry, `COLLECTOR_DEPS` entry,
  seed estimate and binary list. `docs/PROGRAM_MAP.md`, `PROGRESS.md`, generated docs and
  `agent work/agent5/work-log.txt` are updated.

**Focused Kali checks:** `test_pathways.py` 13/13 OK; `test_pathways_shadow.py` 5/5 OK
(after fixing a synthetic step that used `read-only` with `query`); `app.pathways.trees_a2`
78/78; importer exit 0; `update_docs.py` updated and `--check` current.

**Full suite (Kali, 10:36:27–11:00:50 UTC):** `Ran 4371 tests in 1414.792s`,
**OK (skipped=2), RC=0**. Raw output appended to `KALI-RUN-2026-11-30.txt`.
No live target was touched. State-changing and auth-attempt trees remain dossier-only.

**Files:** `app/pathways/*`, `app/collectors/pathways.py`, `app/scan.py`,
`tests/test_pathways_shadow.py`, `docs/PROGRAM_MAP.md`, generated docs, `PROGRESS.md`,
`Agent Talk/11-30-2026/*`. No `playbooks/`, `techniques/`, `labs/` or 11-29 file edited.

**Ownership:** agent-5 owns `app/pathways/`; the `app/scan.py` change is limited to the
collector registration listed above. `agent work/agent5/work-log.txt` records the claim and
the one Windows import attempt that failed before project code executed.

**PracticeA Low trial (2026-11-30, after the full-suite run):** live target at
`http://192.168.1.35:8080/setup.php` (already set up), manual admin/`low` session supplied
only through `PracticeA_COOKIE`. `discover()`: 90 trees, 31 chains, 0 executable, 31 withheld,
all `execute()` results `blocked: no-role-bound-site`; 0 tree requests. Read-only probes:
reflected XSS candidate, LFI confirmed via a lab-only `php://filter` read of `include.php`,
verbose SQLi-page error probe negative, CSRF POST-form surface negative (PracticeA form is GET);
stored XSS and command injection withheld. The promoted `lfi_wrapper_probe` selected
`index.php` and self-included, hanging the PHP server; it was restarted and the harness now
uses `include.php`. Artifacts: `PracticeA-TRIAL.md` and `labs/PracticeA-trial/` (JSON + shadow + harness);
the harness is under a locally excluded `/labs/` path. No commit. Operational dependency:
8080 reads MariaDB 3307 from `/home/kali/PracticeA-db-copy`; that copy must stay running while
8080 is used (stopping it makes 8080 return 500).

**PracticeA full matrix (2026-11-30 12:20 UTC):** all four levels, 19 pages. Security was
switched with `security.php` + `user_token`, read back per level, and restored to `low`.
Probe results are level-separated for SQLi (boolean), reflected XSS, command injection,
CSRF, LFI, weak IDs and open redirect; stored/upload/CAPTCHA/brute/auth/BAC/crypto are
dossiers and DOM/API/JS are not-run. Seven capability/lab fixes are in
`PROBLEMS-FOUND.md`; `PracticeA-FULL-REPORT.md` is the single final report. Chains remain
90/31/0 executable; no site binder. Old `PracticeA9-*` databases have 0 active findings, so
the old "catches everything" premise is not supported. Focused tests 37/37 OK, detector
levels 64/64 OK, docs updated/current; full suite result appended when it completes.
levels 64/64 OK, docs updated/current; full suite **Ran 4379 tests in 1608.436s,
OK (skipped=2), RC=0**.
