# AGENTS.md

## Language

- Always reply to the user in Arabic (Egyptian dialect), even when the question is in English.
- Code, file names, commands and technical identifiers stay in English.

## Execution host — absolute rule for every agent (operator directive 2026-11-07)

**Windows must never be used to execute Udjat, in any form, under any circumstance.**
This includes the application/server, CLI, scans, collectors, the test suite or any
individual test, Python/Node commands, dev previews, local proxies, restarts, and
screenshots of a locally rendered copy. Windows is allowed only for editing,
reading, searching, and reviewing files.

All execution, verification, restarts, live scans, and screenshots must run on
**Kali** (the authorized execution host). If Kali is unavailable, stop and report
the blocker. Never fall back to Windows, and never substitute a Windows preview
or proxy for the Kali instance.

## Maintenance documentation (required after every code change)

Read `docs/PROGRAM_MAP.md`, `docs/CODE_MAP.md` and `docs/FUNCTION_INDEX.md` before editing. After each completed change, update PROGRAM_MAP if architecture changed, update PROGRESS, then **on Kali** run `python scripts/update_docs.py`, `python scripts/update_docs.py --check` and `python -m unittest discover -s tests -v`. Never run those commands on Windows and never claim completion with stale generated documentation.

## Living coverage memory — mandatory for every agent (operator directive 2026-11-07)

Prior findings and suggestions are detection knowledge, not one-off results. Every agent must keep the automation coverage current so the next agent can expand it without rediscovering context:

1. **Before working**, read `PROGRESS.md`, `labs/techniques/coverage.json`, the latest scan evidence, and the owning agent log in `agent work/`. Check whether the target already has a finding, a bounded probe, or only a suggestion.
2. **When you confirm a vulnerability or add a useful suggestion**, do one of these before calling the work complete:
   - add/update a generic playbook under `playbooks/` (with `auto_try: false`), and/or
   - add a bounded T2 probe under `app/detection_probes.py`, `app/active_web.py`, or the matching collector, with a regression test.
   Do not hardcode a benchmark target, credentials, or a destructive chain into the core scanner. Lab-specific recipes belong under `labs/`.
3. **Update the coverage matrix** in `labs/techniques/coverage.json` (or the current lab pack) using explicit statuses: `automated_finding`, `bounded_probe`, `session_assisted`, `suggestion_only`, `manual`, `blocked`. A suggestion alone is never `automated_finding`. `automated_finding` is reserved for a *confirmed* automated detection: a technique **candidate** (something the runner produced that a human still has to judge) is recorded as `bounded_probe`. That is why the matrix can legitimately show zero `automated_finding` rows while the scanner keeps producing candidates — it is the vocabulary working, not missing detection (see also the note at the top of `scripts/update_coverage.py`).
4. **Record what changed** in `PROGRESS.md`, the generated docs, and your own `agent work/<agent>/work-log.txt`: files, tests run, live evidence, limitations, and the next expansion. Never rewrite another agent's log.
5. **“Expand coverage” means moving items to a stronger status**, not adding another duplicate suggestion. Prefer generic primitives (safe GET probes, bounded mutation through the gate, session-assisted read-only checks) over benchmark-specific answers.
6. Safety still wins: scope and mutation gates, no `auto_try`, no destructive/DoS/RCE execution, and critical checks remain evidence/dossier-only. `labs/` may describe the oracle; it must not bypass those rules.

## Session log — 2026-11-07 → 2026-11-09 (audit + precision round)

Written for the next agent: what was done, how it was verified, and what is still open.
The long-form evidence is in `PROGRESS.md` and `docs/ASSUMPTION_AUDIT_2026-11-08.md`.

### How execution actually works on this box (verified, not assumed)

- Kali is `192.168.8.141` (moved 2026-12-02; was `192.168.1.35`, `192.168.8.137`, `10.187.144.1`, `192.168.1.9`,
  `192.168.8.117`, `192.168.8.115`, `192.168.1.13`, `192.168.8.81`), reachable over SSH as
  `kali`/`kali`; the Windows edit host is `192.168.1.4`; the dashboard listens on `:8000`; the
  PracticeC target was `192.168.1.4:3000`. Windows only edits.
- The server does **not** run from the share: `python3 -m app.localrun --print /mnt/hgfs/Udjat`
  syncs `RUNTIME_DIRS` into `/home/kali/udjat-run` and the process runs there. `tests/`,
  `labs/`, `docs/`, `curriculum/` are deliberately not copied.
- Tests therefore run **from the share** (they are not in the copy):
  `cd /mnt/hgfs/Udjat && PYTHONPATH=/mnt/hgfs/Udjat:/mnt/hgfs/Udjat/tests \
   python -m unittest discover -s tests -p "test_*.py"`
  The share is ~2× slower than local disk: 871s for 2874 tests here, 649s for
  2842 tests from a local copy.

### Commits landed in this session

| Commit | What it does |
|---|---|
| `17b0815` | `active_web` (15 checks, 12 safe + 3 gated), `target_map`, terminal logs page, per-project request budget; fixes `scope.urlopen` downgrading POST to GET |
| `5bfbdf1` | PracticeC coverage pack + round 11/12 reports |
| `7b00a50` | Draft identity gate (suggestions 48 → 7), tech artifact signatures (0 → 1), refusals no longer fake lost coverage |
| `bbf35c4` | Round report for the above |
| `36a0dfd` | Hanging-test fix + `_shell` timeout clamp + `tests/test_subprocess_hygiene.py` |
| `314f206` | Architectural assumption audit (first pass + grep results) |
| `de07aee` | dalfox through the metered gateway, draft gate learns body formats, crawler seed recording, test fixes |
| `ef3d8b4` | `check_store()` bounds the budget store doctor |
| `ca229e9` | Login identity slot chosen by name; `j_username`/`user_login`/wrapped names recognised |
| `051d856` | IPv6 targets can hold a session (`normalize_host` + browser bracketing) |
| `e1387cb` | Audit second round: `checks.py` and `browser/` decision points |

### Measured results (same target, default plan)

| Metric | Before | After |
|---|---|---|
| Suggestions | 48 (38 playbooks) | **7** |
| `tech` findings | 0 | **1** (Angular, body-sign) |
| Collectors ending `partial` | 6 | **0** |
| Scan status | always `partial` | **`done`** |
| Default plan | 31 collectors | 28 (`UNMETERED_OPT_IN`) |
| Full suite | — | **2874 tests, 871s, OK (skipped=1)** |

### Traps this session hit — do not repeat them

1. **A test must not let the host decide its engine.** `test_post_dedup_keeps_variants_get_merges`
   mocked `_python_fuzz` while `_run_job` chose `ffuf_available()`: green on a box without
   ffuf, hung ~1h on Kali (`_shell.run(cmd, timeout=3600)` against `example.test`).
   `tests/test_subprocess_hygiene.py` now fails any test that calls `run_job()` without
   pinning the engine in the same function.
2. **`sqlite3.connect` has an implicit 5s timeout.** Do not call a connect "unbounded"
   without checking; the unbounded part in `budget.py` was `PRAGMA quick_check`, and that
   is what `check_store(deadline=…)` bounds.
3. **Identity is defined twice.** Sessions key on `host:port` (`sessions.normalize_host`);
   the browser guard keys on hostname only (`browser/guard.py:64`). Assume nothing.
4. **`jar_for` is cookies only.** `sessions.headers_for` is the only path that emits
   `Authorization: Bearer`; `crawl_modes` uses `jar_for`, so a bearer-only target is
   `uncompared` even with a valid token.
5. **Two normalisation rules bite deliberately**: `scope.normalized_path` refuses encoded
   `%00`/`%2f` (four PracticeC backups stay unrecorded by design), and `_clamp_timeout`
   caps any shell-out at 3600s.

### Open items handed over

- **`checks.py:1216` `_looks_authenticated`** decides "login worked" from English words
  (`dashboard`, `welcome`, `logout`, `sign in`) plus `Set-Cookie`. A non-English app or a
  JSON API reads as a rejected login — same class as the identity slot fixed in `ca229e9`.
- **`browser/guard.py:33,149`** treats a `403`/`429` on *any* response as a stop signal,
  including a blocked image or font: one forbidden asset aborts the whole verification.
- **Not read yet:** `browser/runner.py`, `manager.py`, `instrumentation.py`,
  `detectors/*`, the bodies of `checks.py:2046-3336`, and `db.py`.
- `logs/` appears untracked after a local run; it holds terminal output and should be
  git-ignored before anyone commits by accident.

### Third round (2026-11-09) — browser bodies and check bodies

22 more entries in the audit (ملحق 2). The three that decide a verdict wrongly:

- `checks.py:2206` — SSTI is confirmed when the string `49` appears anywhere in
  the body; the baseline never proves 49 was absent. A price or an id confirms it.
- `checks.py:2474` — a probe request that fails at transport level is treated as
  an SSRF signal when the baseline succeeded. Network flake becomes a finding.
- `browser/manager.py:125` — a failed `add_cookies` logs a warning and the run
  continues anonymous; the report then looks authenticated.

Queued in the approved fix classes (identity / encoding-language / fail-silent):
`manager.py:135` `localStorage['token']`, `manager.py:125` silent anonymous run,
`instrumentation.py:57` raw-text canary, `checks.py:2109` English verdict markers.

**Kali was unreachable for part of 2026-11-09** (SSH timeouts); it returned at
`192.168.8.72` and the round completed there. Six fixes landed, one commit each,
every regression test executed against the old code first: SSTI's ambient `49`,
SSRF's transport-failure sentence, the silent anonymous browser run, the single
`localStorage['token']` key, the raw-text canary match, and dalfox's English
verdict phrases. Full suite: **2892 tests, 802.8s, OK (skipped=1)**.

**Fifth round (2026-11-09):** the remaining detectors and
`checks.py:2971-3560` are now read (ملحق 4 in the audit). Four fixes landed —
unorderable JS versions, CSP-blocked DOM XSS notes, four URL shapes for version
extraction, and `WHITELIST` read as a cache HIT — full suite **2921 tests,
1394.6s, OK (skipped=1)**.

Two items need a decision, not a patch:
- `dom_data_manipulation` reports an instrumented `textContent` write as a
  high-confidence finding. Correct evidence, wrong claim.
- `check_transport_hygiene` returns `inconclusive` for missing HSTS while its
  summary calls it a note-level finding; the verdict should carry the note.

**Sixth round (2026-11-09):** `checks.py` is now read end to end (4568 lines).
The last block produced IIS-1 (a body comparison that makes IIS shortname
detection permanently `inconclusive` on 404 pages that echo the path), RC-1/RC-2
(two docstrings promising "never raises" while `sqlite3.Error` is outside the
caught tuple), and two positives — `check_session_invalidation` (anonymous and
post-change controls before the old-session claim) and `check_price_tamper_reflect`
(never confirms on reflection alone).

The `\s` SyntaxWarning is fixed in `2edb740` with a subprocess regression test.
Full suite: **2923 tests, 1198.8s, OK (skipped=2)**.

Still unread across the repo: `app/db.py` (full), `app/scan.py` and `app/web.py`
(orchestration, read in parts), `app/services.py`, `app/normalize.py` (partly).

**Seventh round (2026-11-11, PracticeB):** `check_second_order_sink` now infers its
cookie from the bound run session (`sessions.jar_for`), because demanding a pasted
cookie made a readable page answer as a login gate and produced a false
`inconclusive` — four regression tests in `tests/test_csrf_phpinfo_second_order.py`.
Re-running the seven gateway-inconclusive fields with no cookie input changed none
of them to confirmed: the page is now read and the marker really is absent, so the
old message was hiding the answer, not blocking it. Two operational traps: a scan
started without a TTY stalls at the mutation gate when the policy is `ask` (set
`UDJAT_MUTATION_POLICY=allow` + `UDJAT_MUTATION_SCOPE=127.0.0.1` for an isolated
lab), and `labs/PracticeB/tools/second_order_write.py` must build its Project from the
re-homed database with a bare-host `root_target`. Full suite: **3072 tests,
1227.2s, OK (skipped=1)**. Official ratio unchanged: 21 rows / 22 pages of 133,
33 pairs on 31 routes.

## Current planning state — 2026-10-16

The newest plan is **Phase 17**, decisions 0–16. The operator explicitly authorized all remaining implementation without intermediate check-ins and a restart ONLY after the entire implementation is complete and verified. Decision 0 is committed (5245cdb); decisions 1–4 are committed and regression-verified (976cce1, 14ec44d, 6c2c116, 28eb525; coverage limitations in PROGRESS; decision 4 covers the read-only matrix with state-changing/compound modes documented as disabled); decisions 5–11 are implemented, gate-verified and committed with this update; decisions 12–16 are implemented and gate-verified (decisions 13–15: instrumented/disposable fixtures and local opt-in evidence store, production compatibility unverified; decision 16: pinned local SSVC table, feed provenance with failure visibility and hypothesis-only graph, no automatic execution). Earlier documentation-only language is historical. Phase 16 deferred full-library lab acceptance remains open; Phase 15 remains backlog. Read PROGRESS for actual evidence.

## In-Progress Work

- Framework training ingestion rollout: see PROGRESS_framework_training.md - ALL STEPS COMPLETE (2026-10-20); final gate 748 tests OK (skipped=1)
- Playbook curriculum rollout: see PROGRESS_playbook_talk.md — ALL STEPS COMPLETE (2026-10-19); final gate 714 tests OK (skipped=1)

## Framework training ingestion (completed 2026-10-20)

Write-up learning is drafts-only and operator-reviewed:

- `import_writeup`, `python -m app.ingestion.batch`, and the audited `propose_playbook` chat tool write only to `playbooks_drafts/` with `tier: draft`, `auto_try: false`, and forced low confidence. `propose_playbook` additionally requires the per-turn `allow_propose` toggle and makes zero model calls.
- Dedup checks the playbook id and a technique key against both `playbooks/` and `playbooks_drafts/`; machine lanes never overwrite an existing file and add a `Related: <id>` note for near-misses instead of merging.
- `app/ingestion/safety.py` is the shared denylist: auto-saving lanes refuse the whole document with the family + preview, while the web form strips and counts. The web path stays one write-up → one draft → one review form; multi-item volume belongs to the batch CLI.
- Provenance uses `writeup:` / `mined:<corpus>` / `agent-proposed:<model>@<request-id>` / `manual:` prefixes plus one canonical `PROVENANCE:` notes block; no new Playbook field.
- Review surface: `/playbooks?tier=draft` and a draft badge; one confirmed reject deletes the draft and appends an inert `rejected.log` line (never touching `playbooks/`).
- Declared fences: no scrapers, no `api_specs.py`/CVE-sync coupling. G12 (automatic second confirmation covers only AUTHN/SESS, not INPVAL/OAST) is recorded in `docs/PLAYBOOK_AUTHORING.md`.
- Verification: 748 tests OK (1 skipped), documentation current, 34 templates compile.

## Agent coordination (operator-requested)

`agent work/` is the shared handoff directory for Codex, Muse-Spark, Opencode, and subsequent agents. At the beginning of each work session, read the other agent's latest `work-log.txt` and compare it with the current files and Git state. Each agent owns its own folder: `agent work/Codex/`, `agent work/Muse-Spark/`, or `agent work/Opencode/` (subsequent agents use their own named folder). Append to your own log after each meaningful work batch; never rewrite the other agent's history.

Use `=== YYYY-MM-DD HH:mm:ss UTC — subject/status ===`, followed by changes and exact file paths, checks actually run and their results, limitations/blockers, and the next handoff. Mark another agent's claims and user-reported runtime results as reported, not independently verified. Record files being worked on before a code change and recheck the other log before touching overlapping files. Logs communicate intent; they are not an atomic lock. Resolve overlapping ownership before editing. Do not place credentials or raw sensitive findings in these logs.

Keep PROGRESS.md and the generated documentation workflow in sync with completed code changes. This is session-based coordination, not a background watcher. `agent work/` is Git-ignored: copy it explicitly when moving the project to Kali or another checkout.

### File ownership and handoff (operator directive 2026-11-23)

This round proved that "the file was quiet for N minutes" is **not** a handoff. A file another agent is editing remains theirs until they explicitly release it in the shared log or commit it. The following is mandatory and fail-closed:

1. Before editing, write the exact file list and intent in the shared log, read the other agent's latest entry, and recheck `git status` immediately before the first edit.
2. Never edit a file with uncommitted changes you did not make. A clean `git status` is not enough if the file is staged or untracked by the other agent; require an explicit `released: <paths>` line from that agent.
3. If blocked, write a patch or dossier under your own `agent work/<agent>/patches/` and wait; do not touch the other agent's working tree.
4. Commit your own files before handing off, and state the commit hash and file list in the log. A handoff is a commit plus a release line, not a timeout.
5. On an overlapping edit, stop immediately, record both hashes/timestamps, and resolve ownership before continuing. Never "fix it quietly" in another agent's uncommitted file.
6. Do not run a full suite while another agent may edit the tree. Freeze, record the exact tree hash/`git status`, and only then run the gate.
7. **`app/playbook_engine.py` belongs to agent-1** (operator directive 2026-11-25). agent-2 reviews agent-1's changes to it and does not edit it; agent-1 answers review requests with a patch or a commit, never a request to "just test it". The matcher is shared by every detector, so a change there needs a focused run of `test_tech_product_scope` + `test_playbook_category_enum` + `test_phase16` before handoff.

## Deep Training/ (operator live-lab material — never committed)

`Deep Training/` holds the operator's live-lab training material and evidence reports (currently `PracticeA/low-report.txt`: the PracticeA security-level reports from the Kali live lab, companion to `agent work/Opencode/work-log.txt`). Source: the operator's own PracticeA runs — training data and write-ups, not scratch files. It is listed in `.gitignore` and must never be committed. No application code reads this folder at runtime; it is evidence/documentation only and explains the live-lab tool fixes recorded in PROGRESS.

## Project overview

You are building **Udjat** (working codename — rename freely) — a recon-focused penetration-testing automation framework for a single operator, built around:

1. A **playbook engine**: fixed-schema YAML entries that match against recon findings and *suggest* a testing technique — never auto-executes without operator approval.
2. A **write-up ingestion pipeline**: operator pastes/uploads a pentest write-up → an LLM call extracts it into a playbook YAML using a fixed prompt → operator reviews and saves it → the library grows over time.
3. A **full web dashboard** for running scans, reviewing findings, approving suggested tests, browsing the playbook library, visualizing the attack surface, fuzzing, and chatting with an AI that can query the collected data.
4. **Project isolation with a cross-project watchlist**: every target is its own self-contained project, but a lightweight global index tracks every piece of software+version ever fingerprinted across all projects, so a newly published CVE/exploit for something seen months ago on an old project still reaches the operator.
5. Everything core to the tool (recon, playbook matching, the attack-surface graph, exploit-db/CVE sync, fuzzing) runs on **free, local, open-source tooling with zero ongoing cost**. The only components that can ever cost money are the two LLM-dependent features (write-up ingestion, AI chat) — both optional, both behind one config the operator controls, and both able to point at a free local model instead of a paid API.

Read this whole file before writing any code. Build in the phases listed near the end, **one phase at a time, stopping to check in with the operator after each one** — see "Working across sessions" below.

## Hard rules — never violate these, no matter what else you're asked to optimize for

1. **Scope enforcement is mandatory.** Every target must be checked against a `.scope` file before any *active* test runs (anything beyond passive recon — i.e. anything that becomes a `playbook_matches` execution). If a target isn't listed, refuse and log it. Never skip this silently.
2. **`auto_try` defaults to `false` on every playbook, always.** The engine may *suggest* a matched playbook. It may only *execute* it if the operator explicitly approves that specific match, or has deliberately flipped `auto_try: true` on that one playbook file themselves.
3. **No credential spraying without a second, explicit confirmation**, separate from the normal suggestion-approval flow, and always rate-limited.
4. **The fuzzing module is always rate-limited** (see Fast fuzzing module below) — default to a conservative requests/second cap; the operator can raise it, but the default must never be "as fast as possible."
5. **Every executed active test (including fuzzing runs) is logged**: target, playbook/job id, timestamp, who approved it, result. This is the operator's audit trail, not optional telemetry.
6. Passive recon does not require a scope-file match to *run*, but always requires an operator-supplied target — never scan opportunistically, and never silently follow a discovered link onto a different root domain without flagging it as a new, unconfirmed asset first.
7. Playbook `technique` / `notes` / `tool_hint` fields, and anything the fuzzing module stores as a "payload", describe **testing and detection methodology** — confirming whether a weakness exists — never multi-step exploitation chains or anything beyond what's needed to prove a finding.
8. **Every new check function is classified before it is written, and critical checks are never executed by the agent** (see "Check classification and independent review" below). The classification is a fixed rule, not the agent's judgement call.

## Check classification and independent review — operator directive (2026-10-20)

This applies to every check function or playbook draft written from now on. It is fail-closed: ambiguity means critical.

### A. Classification rule

A check is **critical** if any of these is true:

- its category is `AUTHN`, or its draft/YAML has
  `requires_second_confirmation: true` (use the existing flags as the
  criterion, do not re-litigate them);
- it can plausibly reach RCE, command injection or code execution — even
  when the check is detection-only (Shellshock-style markers, command
  execution probes);
- it changes real account or session state: password/email/role changes,
  CSRF, host-header reset, logout invalidation, or any action whose effect
  outlives the request, even on a local lab;
- it may carry weapon content under the Phase 16 decision #8 denylist.

A check is **non-critical** only if all of these are true:

- it is read-only and changes no target state;
- its verdict is decided by one or two HTTP responses (header reflection,
  CORS/CSP misconfiguration, cache miss/hit detection with no reset or
  account action attached);
- it runs against the isolated local lab only.

Anything the agent cannot classify cleanly is treated as **critical**.

### B. Critical checks — evidence collection only, no execution

The agent must not run a critical check, even against a local lab, even
when the tool would technically allow it. Instead it writes a dossier:

- the exact request to send (method, path, headers, body) as a ready-to-run
  `curl` command or equivalent;
- the response expected if the target is actually weak, and how to tell it
  apart from a false positive;
- limits and warnings (single-use token, lockout, rotate credentials,
  use a throwaway account, etc.);
- the first line of the file must be exactly
  `MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN`, not buried in prose.
- start from `docs/CHECK_DOSSIER_TEMPLATE.md`; it encodes the required
  sections and the human sign-off checklist.

Critical items go only in report section 2. They can never move to section 1.

### C. Non-critical checks — execute, then independent review

- The agent that writes a check must not grade its own result.
- After running it and recording TP/TN/FP/FN, launch a reviewer with a
  fresh context that did not see the check being written (a separate agent
  invocation such as the Task tool, never a self-review prompt in the same
  thread). The reviewer
  verifies: (a) a real HTTP request actually occurred (an `error` or
  exception with no request is not a result), and (b) the recorded verdict
  matches the raw response evidence, not the author's claim.
- The result reported to the operator is the reviewer's result, not the
  author's self-assessment.

### D. Required report shape

Every new-work report has three visibly separate sections:

1. **Executed and independently confirmed** — non-critical only.
2. **Dossier ready for manual execution** — critical; no execution attempt.
3. **Needs the operator's manual verification** — anything that failed,
   passed only partially, or is uncertain, with the exact reason.

Nothing critical may appear in section 1. No uncertain item may be buried in
a generic "failed / not run" list; section 3 exists so the operator can retest
quickly without rereading the whole report.

## Tech stack and why

- **Orchestrator / backend: Python 3.11+, FastAPI.** Async, native WebSocket support (live scan progress, live fuzz progress), and the easiest path for the LLM-calling features. Pydantic for every schema.
- **Database: SQLite, one file per project** (see Project isolation below) **plus one small global file.** Zero-ops, portable, and a project folder can be zipped/archived/deleted independently of every other project.
- **Recon tools: shelled out as subprocesses, never reimplemented.** subfinder, httpx, dnsx, naabu, hakrawler, nuclei, gowitness, ffuf — fast, maintained Go binaries. Python's job is sequencing, parsing, and deciding what happens next, exactly like reconFTW/Osmedeus.
- **Frontend: server-rendered Jinja2 + HTMX** for most pages, plus **vis-network** (MIT-licensed, loaded from a single CDN `<script>` tag, nothing to build) just for the one attack-surface-graph page — the only page that genuinely needs a JS visualization library. Skip a full SPA pipeline; it's extra moving parts a single build pass is less likely to get right end to end.
- **LLM calls** (write-up ingestion + AI chat — the *only* two features with any possible cost): one unified config, `LLM_API_BASE` / `LLM_API_KEY` / `LLM_MODEL` env vars, OpenAI-compatible endpoint. Leaving these unset simply disables both features — the rest of the tool works fully without them. Pointing them at a local free model (e.g. an Ollama endpoint) makes these features free too.
- **AI access to the tool's own data: an MCP server**, not a bespoke protocol. See "AI access layer" below — it's free, it's self-documenting (which is exactly the "guide file" you asked for), and it means Claude Desktop, Claude Code, OpenCode, or the in-dashboard chat can all use the exact same tool definitions.

## Project isolation & the cross-project watchlist

Every target the operator scans is a **project**, stored completely self-contained:

```
projects/
└── <project_name>/
    ├── project.db            # SQLite — everything about this project only
    └── runs/
        └── <timestamp>/      # raw collector output + run.log for one scan
```

A project folder can be copied, zipped, archived, or deleted without touching any other project.

Separately, at the repository root, one small **global** database tracks only what's needed to answer "has anything new come out for software I've seen before, on *any* past engagement":

```
watchlist/
└── watchlist.db              # global, tiny — just tech fingerprints + alerts
```

At the end of every scan, the backend upserts that scan's `tech_stack` rows into `watchlist.db`'s `tech_watchlist` table, tagged with the project name they came from. A separate sync job (see next section) checks this global table against new CVEs/exploits — *not* against any one project's full data — so checking for new vulnerabilities never requires opening every project's database.

## Data model — per project (`project.db`)

```sql
CREATE TABLE project_meta (key TEXT PRIMARY KEY, value TEXT);
-- holds: name, root_target, created_at

CREATE TABLE scans (
  id INTEGER PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL                 -- running | done | failed
);

CREATE TABLE hosts (
  id INTEGER PRIMARY KEY,
  hostname TEXT NOT NULL UNIQUE,       -- e.g. api.target.com
  parent_domain TEXT NOT NULL,         -- e.g. target.com
  is_root BOOLEAN DEFAULT 0,
  status TEXT,                         -- alive | dead | unknown (from httpx)
  first_seen_scan_id INTEGER REFERENCES scans(id),
  last_seen_scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE endpoints (                -- "كل صب دومين الدايرز بتوعه": every dir/path belongs to its host
  id INTEGER PRIMARY KEY,
  host_id INTEGER REFERENCES hosts(id),
  path TEXT NOT NULL,                  -- /api/v1/users, /admin, ...
  method TEXT,
  source TEXT,                         -- hakrawler | dir_bruteforce | manual
  first_seen_scan_id INTEGER REFERENCES scans(id),
  last_seen_scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE tech_stack (
  id INTEGER PRIMARY KEY,
  host_id INTEGER REFERENCES hosts(id),
  software_name TEXT NOT NULL,         -- "nginx", "WordPress", "OpenSSL"...
  version TEXT,
  cpe TEXT,                            -- NVD-style CPE if resolvable
  detection_source TEXT,               -- httpx | wappalyzer | banner-grab | manual
  detected_at TEXT NOT NULL
);

CREATE TABLE findings (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  host_id INTEGER REFERENCES hosts(id),
  endpoint_id INTEGER REFERENCES endpoints(id),   -- nullable
  category TEXT NOT NULL,              -- WSTG category, see below
  kind TEXT NOT NULL,                  -- subdomain | js_secret | bucket | ...
  value TEXT NOT NULL,
  raw_json TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE relationships (            -- feeds the attack-surface graph
  id INTEGER PRIMARY KEY,
  source_host_id INTEGER REFERENCES hosts(id),
  target_host_id INTEGER REFERENCES hosts(id),
  relation_kind TEXT NOT NULL,          -- calls_api | links_to | cors_allows
  evidence TEXT,                        -- the JS file / page this was seen in
  scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE playbook_matches (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER REFERENCES findings(id),
  playbook_id TEXT NOT NULL,
  status TEXT NOT NULL,                 -- suggested | approved | rejected | executed
  approved_by TEXT,
  approved_at TEXT,
  result TEXT
);

CREATE TABLE scan_diffs (
  id INTEGER PRIMARY KEY,
  finding_value TEXT NOT NULL,
  change_type TEXT NOT NULL,            -- new | changed | gone
  detected_at TEXT NOT NULL
);
```

`category` everywhere uses the **OWASP WSTG test categories** — the one fixed taxonomy shared by findings, playbooks, and the final report:
`INFO, CONFIG, IDENT, AUTHN, AUTHZ, SESS, INPVAL, ERR, CRYPST, BUSLOGIC, CLIENT`

## Data model — global (`watchlist/watchlist.db`)

```sql
CREATE TABLE tech_watchlist (
  id INTEGER PRIMARY KEY,
  project_name TEXT NOT NULL,
  host TEXT NOT NULL,
  software_name TEXT NOT NULL,
  version TEXT,
  cpe TEXT,
  first_seen TEXT NOT NULL,
  last_checked TEXT
);

CREATE TABLE alerts (
  id INTEGER PRIMARY KEY,
  tech_watchlist_id INTEGER REFERENCES tech_watchlist(id),
  source TEXT NOT NULL,                 -- nvd | exploitdb | kev
  identifier TEXT NOT NULL,             -- CVE id or EDB-ID
  title TEXT,
  severity TEXT,
  is_kev BOOLEAN DEFAULT 0,             -- true = CISA-confirmed actively exploited in the wild
  found_at TEXT NOT NULL,
  acknowledged BOOLEAN DEFAULT 0
);
```

## Exploit-DB / NVD / CISA KEV sync module

`app/watchlist/sync.py`, runs on a schedule (e.g. daily) or on demand from the dashboard:

1. **searchsploit** (local, free, offline-capable): `searchsploit -u` to refresh the local Exploit-DB copy, then for each row in `tech_watchlist`, `searchsploit "<software_name> <version>"` — it already does version-range matching. Any hit → new `alerts` row, `source: exploitdb`.
2. **NVD CVE API 2.0** (`https://services.nvd.nist.gov/rest/json/cves/2.0`, free, no key required — a free key just raises the rate limit from 5 to 50 requests/30s): query by CPE where you have one, else by keyword (software name). Poll using the `lastModDays` style window so you only ever ask "what's new since I last checked," not the whole database. Any match against a `tech_watchlist` row → new `alerts` row, `source: nvd`.
3. **CISA KEV catalog** (free, no key, the list of vulnerabilities confirmed to be *actively exploited in the wild*): cross-reference every CVE id you already matched via NVD against KEV. If it's in KEV, set `is_kev = true` on that alert — this is the signal that should actually interrupt the operator, since it means the bug isn't just theoretical.
4. Surface unacknowledged `alerts` (especially `is_kev = true` ones) on a dedicated dashboard **Watchlist / Alerts** page, and optionally through the notification webhook — grouped by `project_name`, so the operator immediately knows *which* old engagement is now worth a second look.

This module needs no AI, no manual curation, and nothing that isn't free — it's pure data matching.

## Attack-surface graph

The dashboard's **Graph** page answers "who talks to whom" for one project, rendered with **vis-network** (one CDN `<script>` tag, nothing else to install):

- **Nodes** = `hosts` (and optionally `endpoints` for a more detailed view), colored by WSTG category of their worst finding or by live/dead status.
- **Edges** = `relationships` rows.

Populate `relationships` during the crawl/JS-analysis step (`app/collectors/crawler.py` and a small JS-scanning helper): scan every crawled JS file and page for patterns like `fetch("https://...")`, `axios.get(...)`, hardcoded base URLs, and any `Access-Control-Allow-Origin` response header — each is one `relationships` row (source = the host serving that JS/page, target = the host being called, `relation_kind` set accordingly). This needs no LLM call — it's pattern matching over already-collected text.

## Gap-fill collectors (added after comparing against reconFTW / Axiom / Osmedeus)

Four real gaps identified by comparing this spec against established recon frameworks — these are missing capability, not deliberate scope differences, so add them as first-class collectors:

- **`app/collectors/port_scan.py`** — `naabu` for fast port discovery, then `nmap -sV` on whatever naabu finds open for service/version fingerprinting. Writes to both `tech_stack` (service+version, feeding the cross-project watchlist same as any other fingerprint) and `findings` (category `CONFIG`). Respect Hard Rule 1 like any active-ish step (naabu/nmap are noisier than passive DNS/subdomain enum) — check scope before scanning.
- **`app/collectors/graphql_detect.py`** — probe common paths (`/graphql`, `/api/graphql`, `/graphiql`, `/v1/graphql`, etc.) on every discovered host, confirm via an introspection query, write a `findings` row (category `CONFIG`) when one responds. This is detection only — do not attempt a full schema dump or mutation testing here, that becomes a playbook suggestion (`graphql-introspection-exposure`, below).
- **`app/collectors/cdn_detect.py`** — check response headers (`CF-Ray`, `X-Served-By`, `X-Akamai-*`, `Via`...) and known CDN IP ranges against each host. Write a `tech_stack` row (`software_name: "cdn:<provider>"`). Other collectors should read this before running: if a host is CDN-fronted, `port_scan` should flag that the scanned IP is the CDN edge, not the origin, rather than silently reporting CDN infrastructure as if it were the target's own server.
- **`app/collectors/param_discovery.py`** — `arjun` against discovered endpoints to find hidden/unlinked parameters, written as `endpoints` rows (`source: param_discovery`) so the Fuzzer module has real targets to aim at instead of only what the crawler happened to find linked.

## Dual-mode crawling rule (operator directive 2026-10-24)

A route reached by the crawler may be user-specific, so the program must observe
**both** modes and show the comparison as data:

- **Rule.** Every discovered route is requested twice: anonymously (no cookies)
  and, when an operator session is bound, as that session. This applies to every
  discovery stage — crawler, dirsearch/content discovery, wayback, JS analysis —
  because the stage reads the project's `endpoints` table, not just its own links.
- **Stage.** `crawl_modes` (in `app/scan.py`, depends on `crawler`) runs
  automatically in the default scan. Caps: 40 routes/host, 5 req/s, every request
  under scope + the shared budget. Redirects are NOT followed: the first-hop
  status and `Location` are the evidence.
- **No session = `uncompared`**, never "no difference". The dashboard says so
  explicitly; the run directory gets `crawl-modes.json`.
  Page: `/projects/<name>/crawl-modes` (linked from the project page).
- **Classification** (`app/crawl_modes.py`): `auth-gated` (401/403 or a login
  redirect anonymously, page for the session), `auth-diff` (different final
  path/title), `auth-blocked` (session lost access), `same`, `uncompared`,
  `unreachable`. None of these is an authorization verdict.
- **Evidence → matcher.** The observation is attached to the endpoint finding
  (`raw_json.response`). The matcher (`_response_tokens`) promotes, at full
  weight: non-2xx statuses (Tier B corroboration only), specific header NAMES,
  served body-format ids (`BODY_FORMATS`, e.g. autoindex/Prometheus/git-config),
  and JSON top-level field names (minus a generic-key stoplist). A 2xx status is
  never evidence; generic headers (`content-type`, `www-authenticate`, ...) and
  generic JSON keys (`error`, `email`, ...) never admit a match.
- **Secrets.** Cookies/authorization/API-key header values are redacted before
  storage; bodies are never stored by this path (format ids only), and the
  cookie jar remains host-bound and `https_only`-aware.

## Scan resumption & scheduling

Two practical gaps, both missing from the current design:

- **Resumption/checkpoint.** Add a `scan_checkpoints` table to `project.db` (`scan_id`, `collector_name`, `status`, `finished_at`). Each collector marks itself done here as it finishes. If a scan process is interrupted and re-started against the same `scan_id`, `scan.py` must skip any collector already marked done and resume with the rest — never silently restart from zero on a long scan.
- **Scheduled re-scanning.** A project can have an optional `schedule` field in `project_meta` (`off` / `daily` / `weekly`). A small background loop (APScheduler, or even a plain `while True` + `sleep` in its own thread is fine for a single-operator tool — don't over-engineer this) checks due projects and kicks off a new scan automatically, which then flows into the existing diff logic (`scan_diffs`) and the watchlist sync exactly like a manually-triggered scan.

## Fast fuzzing module (Intruder-style)

`app/fuzzer/` wraps **ffuf** (already Go, already fast — this directly satisfies "not slow"):

- **Wordlist manager**: operator can select *multiple* wordlists for one job; the manager merges and deduplicates them (`sort -u` equivalent) before handing them to ffuf, so the operator never preps a combined list by hand.
- **Payload library by vulnerability class**: `wordlists/xss/`, `wordlists/sqli/`, `wordlists/lfi/`, `wordlists/dirs/`, `wordlists/params/` — seed this folder from **SecLists** (free, the de-facto standard collection, almost certainly already on a Kali box or one `apt install seclists` away) so there's real coverage on day one, not empty folders.
- **Attack modes map directly onto ffuf's own multi-position support** — don't reinvent Burp's Sniper/Pitchfork/Cluster-bomb concepts from scratch, just expose ffuf's existing `-w list1:KW1 -w list2:KW2` (cluster-bomb-style, every combination) and single-position modes through the dashboard UI.
- A **Fuzzer** dashboard page: pick target + position(s), pick wordlist(s), pick rate limit (defaults conservative — Hard Rule 4), run, see live hits via WebSocket. Interesting hits become `findings` rows like everything else, which the playbook engine can then match against too.

## AI access layer (optional, zero cost unless you choose otherwise)

Two things share one implementation:

1. **`app/tools.py`** — plain Python functions with clear docstrings: `query_findings(project, category=None)`, `query_playbooks(query=None)`, `get_project_summary(project)`, `search_exploits(software, version)`, `get_graph(project)`, etc. Read-only. This is the single source of truth for "what data can an AI pull from this program" — write it once.
2. **`app/mcp_server.py`** — a thin MCP (Model Context Protocol) wrapper exposing every function in `tools.py` as an MCP tool. This *is* the "guide file for how the AI works and takes information from the program" you asked for — MCP tool definitions are self-describing (name, description, schema), so any MCP-aware client (Claude Desktop, Claude Code, OpenCode, or anything else that speaks MCP) can connect to it with no separate documentation to write or keep in sync. It's a free, open protocol — no cost to implement or run.

The dashboard's **Chat** page is a thin layer on top of the same `tools.py`: it sends the operator's question plus the `tools.py` function signatures as OpenAI-style function-calling tools to whatever's configured in `LLM_API_BASE`/`LLM_API_KEY`/`LLM_MODEL`, executes whichever functions the model calls, and shows the answer. Since it's read-only against `tools.py`, the chat feature can never itself trigger an active test — it can only look at data that already exists.

(For reference/validation that this general direction is sound: open-source attack-surface-management projects like **OASM** and **CISOToolbox/Surface** already ship almost exactly this pattern — NVD + CISA KEV syncing, an attack-surface graph, and an MCP server for AI querying — which is good confirmation this is a well-trodden, sensible design, not a shot in the dark.)

## Write-up ingestion pipeline

`app/ingestion/extractor.py`:

1. Accepts raw text — pasted, uploaded (.txt/.pdf/.docx), or a URL.
2. Sends it to the configured LLM (same `LLM_API_BASE`/`LLM_API_KEY`/`LLM_MODEL` as the chat feature) with the fixed prompt in `prompts.py` below, asking for *only* the Playbook YAML fields.
3. Parses the response as YAML, validates against the Playbook schema.
4. On validation failure: show the raw error to the operator for a manual fix — never silently discard.
5. On success: show it as a **draft**, not yet saved.
6. Operator edits if needed, clicks Save → written to `playbooks/<id>.yaml`.

Extraction prompt — put this verbatim in `prompts.py`:

```
You are extracting a structured testing-technique record from a penetration-test write-up.
Read the write-up below and output ONLY a YAML object with exactly these fields, no other text:
id, category, trigger.indicator, trigger.context, technique, tool_hint, confidence, severity, source, notes.
category must be one of: INFO, CONFIG, IDENT, AUTHN, AUTHZ, SESS, INPVAL, ERR, CRYPST, BUSLOGIC, CLIENT.
Keep "technique" and "notes" strictly descriptive of the TESTING/detection method, not a weaponized payload
or multi-step exploitation chain.
If the write-up doesn't give enough information for a field, write null instead of inventing detail.

Write-up:
{{writeup_text}}
```

## Duplicate/near-duplicate playbook policy (standing rule — operator directive 2026-10-23)

- Never auto-delete a playbook that detects the same vulnerability class via a genuinely different method/signature, even if another playbook already covers that vulnerability class.
- If two playbooks' detection logic can be cleanly merged into one (one is a strict superset or the methods are complementary), merge them and keep the best of both — but always show the diff for operator approval first, never auto-commit.
- If merging is not clean (the methods are different enough that combining risks losing one path's edge-case handling), KEEP BOTH as separate playbooks tagged as variants of the same vulnerability class, rather than deleting either.
- Deleting a playbook entirely (not merging) requires explicit operator approval every time — never automatic, never inferred from "looks similar enough."

## Playbook schema — fixed field names, never rename these

```yaml
id: string                   # kebab-case, unique
category: string             # one of the WSTG categories above
trigger:
  indicator: string          # what pattern in a Finding should match this
  context: string             # when this applies
technique: string            # human-readable description of the test to try
tool_hint: string            # a concrete command or tool invocation
confidence: low|medium|high
severity: info|low|medium|high|critical
auto_try: false               # MUST default to false — see Hard Rules
requires_second_confirmation: false   # true for credential-related playbooks (Hard Rule 3) AND for every playbook the "Check classification and independent review" rule below makes critical (AUTHN category, RCE/command-execution-plausible, or state-changing) — the Suggestions queue must show a separate, explicit "are you sure" step beyond the normal Approve button when this is true
source: string                # "writeup: <name/link>" or "manual"
notes: string                  # caveats, false-positive risk, anything to watch for
body_formats: [string]        # optional: body-format ids this draft detects (see BODY_FORMATS)
body_formats_required: false  # true = ONLY body_formats count, and one must be observed
```

`body_formats` is additive by default: the declared formats are added to the
formats inferred from the draft's own wording, so an older draft keeps its
measured behaviour. `body_formats_required: true` is the opt-in strict form
for drafts whose document grammar IS the mechanism; it also stops a route word
alone from firing the draft. It is per-draft on purpose: making identity-only
format claims global cost 41 suggestions across the regression labs (0 gained)
when measured on 2026-10-27.

**Exploit chains are separate from playbooks.** `playbooks_chains/*.yaml` is a
read-only correlation surface (`app/chains.py`): each step must reference a
finding/playbook suggestion the matcher already produced, each link must verify
a value disclosed by an earlier step, and there is no execution path. Do not
hang a chain off a Playbook and do not add an auto-execute path to a chain.

`playbook_engine.py` loads every `*.yaml` under `playbooks/` at the start of each scan (hot-reload), validates with Pydantic, and **skips + logs a warning** for anything that fails validation rather than crashing.

**Two separate sources feed the engine, and they stay separate:**
- `playbooks/` — the operator's own hand/AI-curated techniques (the 8 seed files below), small in number, high value, specific to lessons they've personally learned.
- **nuclei + nuclei-templates** — run as its own collector, using the ~free, community-maintained, constantly-updated template repository as-is (`nuclei -ut` to fetch/update it). This is "all the famous ones" with zero hand-writing required — don't try to convert thousands of nuclei templates into the custom Playbook schema; let nuclei do what it already does best, and let its hits land in `findings` like any other collector's output.

## Seed playbooks — create these exact files in `playbooks/`

```yaml
# playbooks/jwt-alg-none-bypass.yaml
id: jwt-alg-none-bypass
category: AUTHN
trigger:
  indicator: "JWT token found in Authorization header or cookie"
  context: "token-based auth endpoint"
technique: "Decode the JWT header, change 'alg' to 'none', strip the signature segment, resend, and check whether the server still accepts it"
tool_hint: "jwt_tool -X a <token>"
confidence: medium
severity: high
auto_try: false
requires_second_confirmation: true
source: "manual"
notes: "Confirm the server truly skips signature verification rather than just tolerating a malformed header — false positives are common"
```

```yaml
# playbooks/shellshock-cgi-probe.yaml
id: shellshock-cgi-probe
category: CONFIG
trigger:
  indicator: "a discovered path contains /cgi-bin/"
  context: "legacy Apache/CGI server"
technique: "Send a request with a crafted User-Agent that exploits unsanitized environment-variable parsing in old Bash (CVE-2014-6271), and check for evidence the injected command ran"
tool_hint: "curl -A \"() { :;}; echo VULNERABLE-SHELLSHOCK-TEST\" http://<target>/cgi-bin/<script>"
confidence: medium
severity: critical
auto_try: false
requires_second_confirmation: true
source: "manual"
notes: "Very old CVE — only worth testing on clearly legacy-looking hosts. Use a harmless marker string, never a real command."
```

```yaml
# playbooks/http-methods-xst.yaml
id: http-methods-xst
category: CONFIG
trigger:
  indicator: "live host responds to OPTIONS"
  context: "any web server"
technique: "Enumerate allowed methods via OPTIONS, then specifically check whether TRACE is enabled (cross-site tracing / XST risk) and whether PUT/DELETE are unexpectedly open"
tool_hint: "curl -X OPTIONS http://<target> -i ; curl -X TRACE http://<target> -i"
confidence: high
severity: medium
auto_try: false
source: "manual"
notes: "TRACE alone is low-impact — dangerous only combined with another flaw. Flag, don't over-rate it alone."
```

```yaml
# playbooks/heartbleed-weak-ssl.yaml
id: heartbleed-weak-ssl
category: CRYPST
trigger:
  indicator: "host serves HTTPS on 443"
  context: "any TLS endpoint"
technique: "Run nmap's ssl-enum-ciphers to grade supported cipher suites/protocol versions, and separately check for Heartbleed (CVE-2014-0160) on hosts reporting OpenSSL 1.0.1 through 1.0.1f"
tool_hint: "nmap --script ssl-enum-ciphers -p 443 <target>"
confidence: high
severity: critical
auto_try: false
source: "manual"
notes: "Old CVE but a cheap automated check worth keeping — occasionally shows up on forgotten legacy hosts"
```

```yaml
# playbooks/session-fixation-check.yaml
id: session-fixation-check
category: SESS
trigger:
  indicator: "a session cookie or session-id parameter is set before login"
  context: "any login flow"
technique: "Capture the pre-login session identifier, complete a login without letting the server issue a new one, and confirm whether the same identifier stays valid post-authentication"
tool_hint: "manual Burp/ZAP walkthrough: note the cookie before login, repeat after, diff"
confidence: medium
severity: high
auto_try: false
source: "manual"
notes: "Also check whether the app accepts an attacker-supplied session id passed via URL/cookie before the victim ever logs in"
```

```yaml
# playbooks/timing-attack-user-enum.yaml
id: timing-attack-user-enum
category: AUTHN
trigger:
  indicator: "login or password-reset form"
  context: "any authentication endpoint"
technique: "Compare response time for a known-invalid username against a guessed-valid username with a wrong password — a slower response suggests a hash comparison happened, implying the username exists"
tool_hint: "scripted timing harness: N requests per candidate, compare median latency"
confidence: medium
severity: medium
auto_try: false
source: "manual"
notes: "Needs enough samples to be statistically meaningful — never conclude from one request pair"
```

```yaml
# playbooks/oauth-redirect-uri-check.yaml
id: oauth-redirect-uri-check
category: AUTHN
trigger:
  indicator: "an OAuth authorization request is observed (response_type, redirect_uri params present)"
  context: "any OAuth/SSO login flow"
technique: "Check whether redirect_uri is strictly matched against a registered allow-list, or whether it can be tampered with (different domain, open-redirect path, subdomain tricks) and still accepted"
tool_hint: "manual parameter tampering on the authorize request in Burp/ZAP"
confidence: medium
severity: high
auto_try: false
source: "manual"
notes: "Also worth checking whether returned authorization codes are bound to the original client_id"
```

```yaml
# playbooks/otp-rate-limit-check.yaml
id: otp-rate-limit-check
category: AUTHN
trigger:
  indicator: "a 2FA/OTP entry step is observed"
  context: "any 2FA flow (SMS, email, or TOTP)"
technique: "Submit repeated incorrect OTP guesses against the same session/account and confirm whether the server enforces a lockout, delay, or attempt cap"
tool_hint: "scripted loop against the OTP-verification endpoint, observing status codes/timing per attempt"
confidence: high
severity: high
auto_try: false
source: "manual"
notes: "Keep attempt volume low, test only against the operator's own test account"
```

```yaml
# playbooks/sqlmap-injection-probe.yaml
id: sqlmap-injection-probe
category: INPVAL
trigger:
  indicator: "endpoint has a query parameter, form field, or JSON body field that reaches a database-backed response"
  context: "any parameterized endpoint, especially ones discovered via param_discovery"
technique: "Run sqlmap's detection-only mode against the parameter to confirm whether it's injectable, without proceeding to data extraction"
tool_hint: "sqlmap -u \"<url>\" --batch --level=1 --risk=1 --technique=BEU"
confidence: medium
severity: critical
auto_try: false
requires_second_confirmation: true
source: "manual"
notes: "Keep --level/--risk low for the initial detection pass — higher levels generate far more requests and are noisier than needed just to confirm a finding"
```

```yaml
# playbooks/dalfox-xss-probe.yaml
id: dalfox-xss-probe
category: INPVAL
trigger:
  indicator: "endpoint reflects a query parameter or form field back into the HTML response"
  context: "any endpoint with reflected input"
technique: "Run dalfox against the parameter to confirm whether injected markup survives unescaped (reflected/DOM XSS), stopping at proof of reflection"
tool_hint: "dalfox url \"<url>\""
confidence: medium
severity: high
auto_try: false
requires_second_confirmation: true
source: "manual"
notes: "A confirmed reflection is the finding — no need to chase a full exploit chain (cookie theft, etc.) to prove the weakness exists"
```

```yaml
# playbooks/ssti-probe.yaml
id: ssti-probe
category: INPVAL
trigger:
  indicator: "endpoint accepts input that appears in a server-rendered template context (e.g. a 'name' field echoed into a page, or a templating engine identified by tech_fingerprint)"
  context: "any server-side templating engine (Jinja2, Twig, Freemarker, Velocity...)"
technique: "Submit engine-specific arithmetic/polyglot probes (e.g. {{7*7}}, ${7*7}, #{7*7}) and check whether the response evaluates them instead of echoing them literally"
tool_hint: "manual probe set in Burp/ZAP, or tplmap for automated detection"
confidence: medium
severity: critical
auto_try: false
requires_second_confirmation: true
source: "manual"
notes: "Stop at confirming evaluation happened — do not escalate the probe toward RCE payloads"
```

```yaml
# playbooks/command-injection-probe.yaml
id: command-injection-probe
category: INPVAL
trigger:
  indicator: "endpoint parameter appears to be passed to a shell/system call (e.g. a 'filename', 'host', or 'ping'-style diagnostic field)"
  context: "any endpoint that looks like it shells out to the OS"
technique: "Submit a harmless, observable injection probe (e.g. a command separator followed by a sleep/delay, or a unique marker written to a benign location) and confirm execution via timing or an out-of-band callback"
tool_hint: "manual timing-based probe (e.g. ; sleep 10) in Burp/ZAP, or commix for automated detection"
confidence: medium
severity: critical
auto_try: false
requires_second_confirmation: true
source: "manual"
notes: "Timing/OOB confirmation only — never chain into an actual reverse shell or persistence to prove this finding"
```

```yaml
# playbooks/http-smuggling-probe.yaml
id: http-smuggling-probe
category: CONFIG
trigger:
  indicator: "host sits behind a reverse proxy, load balancer, or CDN (confirmed via cdn_detect or server headers) and a second front-end/back-end server pair is identifiable"
  context: "any architecture with more than one HTTP server in the chain"
technique: "Send CL.TE / TE.CL probe requests to detect disagreement between the front-end and back-end on request boundaries"
tool_hint: "smuggler.py, or manual Burp HTTP Request Smuggler extension probes"
confidence: low
severity: critical
auto_try: false
requires_second_confirmation: true
source: "manual"
notes: "High false-positive risk — confirm with more than one probe variant before treating this as a real finding"
```

```yaml
# playbooks/graphql-introspection-exposure.yaml
id: graphql-introspection-exposure
category: CONFIG
trigger:
  indicator: "a GraphQL endpoint was confirmed by graphql_detect"
  context: "any GraphQL API"
technique: "Confirm whether introspection is enabled in production (full schema dump via a standard introspection query) and whether any mutations are exposed without authentication"
tool_hint: "graphql-cop <url>, or a manual introspection query in a GraphQL client"
confidence: high
severity: medium
auto_try: false
requires_second_confirmation: false
source: "manual"
notes: "Introspection alone is informational, not critical — severity escalates sharply if unauthenticated mutations are also exposed, note that separately if found"
```

```yaml
# playbooks/password-spray-check.yaml
id: password-spray-check
category: AUTHN
trigger:
  indicator: "a login form or auth endpoint is confirmed, and the operator has supplied a candidate username list for this engagement"
  context: "any authentication endpoint, operator's own test scope only"
technique: "Attempt a small set of common/seasonal passwords against the supplied username list, one attempt per username per round, with delay between rounds, to check for weak-password exposure and lockout-policy behavior"
tool_hint: "a rate-limited scripted loop — never a raw brute-force tool run unattended"
confidence: medium
severity: high
auto_try: false
requires_second_confirmation: true
source: "manual"
notes: "Operator must supply the username list explicitly per engagement — never auto-generate it from discovered emails/usernames. Must be rate-limited independently of the normal Suggestions-queue rate limit. Real account lockouts and alerting are expected side effects — confirm this is acceptable for the specific engagement before approving."
```

## Dashboard — required pages

1. **Projects** — list/create/switch projects; shows each project's root target and last-scan time.
2. **New scan** — exact flow:
   - Enter a domain or URL (this also creates the project if it doesn't exist yet).
   - Choose: **Auto** (equivalent to scope `*` — recon everything reachable) **or Custom scope** (a text box to list explicit domains/CIDRs/paths, one per line, written straight into that project's `.scope` file). Typing `*` in the custom box is explicitly equivalent to Auto — same mechanism, matching the `.scope`/`*` convention the operator already uses.
   - Pick which collector modules to run.
3. **Live scan view** — WebSocket progress per collector, findings streaming in.
4. **Findings browser** — filterable by WSTG category, scan, kind; grouped by host → its endpoints, matching the domain → subdomain → dirs hierarchy.
5. **Attack-surface graph** — the vis-network view described above.
6. **Suggestions queue** — every `playbook_matches` row with `status=suggested`; Approve runs `scope.py`'s check then executes.
7. **Playbook library** — browse/search/edit playbooks; "Import from write-up" opens the ingestion flow.
8. **Fuzzer** — the Intruder-style module above.
9. **Watchlist / Alerts** — unacknowledged cross-project alerts from the Exploit-DB/NVD/KEV sync, `is_kev` ones flagged first.
10. **Chat** — the AI access layer above.
11. **Diff / monitoring view** — per project, NEW / CHANGED / GONE between the last two scans.
12. **Report** — Markdown/HTML report grouped by WSTG category.

## Working across sessions

Maintain **`PROGRESS.md`** at the repo root, updated at the end of every phase (and every meaningful sub-step within a long phase): what's built, what's decided, what's next, any deviation from this file and why. Before starting work in any session, read `AGENTS.md` (this file, the fixed plan) and then `PROGRESS.md` (the current state) — this is what lets a brand-new chat, or a second chat running in parallel, pick up exactly where the last one stopped without re-explaining anything.

**Stop and ask the operator for confirmation before starting the next phase.** Don't chain all phases into one uninterrupted run — each phase should end with a short summary of what now works and a question of whether to continue, adjust, or go deeper on something specific first.

## Build order

1. **Phase 1 — core + collectors, no web UI.** `subdomain_enum`, `live_hosts`, `crawler`, `tech_fingerprint`, `dns_enum`, `waf_detect`, writing into a real project's `project.db` (hosts/endpoints/findings). CLI only. Verify against one real domain.
2. **Phase 2 — playbook engine.** Schema, loader, matcher, the 8 seed playbooks, nuclei-templates as a separate collector, `playbook_matches` table — still CLI, print suggestions to the terminal.
3. **Phase 3 — FastAPI dashboard core.** Projects, New scan (with the exact scope flow above), Live scan view, Findings browser, Suggestions queue wired to real approve/reject + `scope.py`.
4. **Phase 4 — attack-surface graph.** `relationships` population from JS/page analysis + the Graph page.
5. **Phase 5 — cross-project watchlist.** `watchlist.db`, the sync-on-scan-completion step, the Exploit-DB/NVD/KEV sync module, Watchlist/Alerts page.
6. **Phase 6 — fuzzing module.** Wordlist manager, SecLists-seeded payload library, ffuf wrapper, Fuzzer page.
7. **Phase 7 — write-up ingestion + Playbook library page.**
8. **Phase 8 — AI access layer.** `tools.py`, `mcp_server.py`, Chat page.
9. **Phase 9 — remaining collectors** (`github_recon`, `cloud_storage_recon`, subdomain takeover check), Diff/monitoring view, notifications webhook, Report.
## Phase 10 — Speed & parallel orchestration (the #1 operator complaint)

**Why:** `scan.py::run_scan` currently runs all 14 DEFAULT_ORDER collectors in a
flat `for` loop, one at a time. Verified by reading the code directly (not
assumed): there is no ThreadPoolExecutor, no asyncio.gather, nothing — pure
sequential execution. This is the actual root cause of "it's slow," separate
from (and in addition to) the WebSocket bug below.

**Also verified directly in the current code (do not trust PROGRESS.md's
"MERGE" entry on this point — it only covers streaming/noise-filtering, not
this):** `app/web.py`'s `async def scan_ws` (~line 501) and
`async def fuzz_job_ws` (~line 886) both still call bare `time.sleep(1)`
inside their polling loop. Since both are `async def` running on FastAPI's
single event loop, this freezes the *entire app* — every other request,
every other project's WebSocket — for a full second on every iteration,
for the whole duration of any scan or fuzz job. Fix this for real this time.

### 10.1 — Fix the blocking bug (do this first, it's one line each)
Replace every bare `time.sleep(` found inside an `async def` function with
`await asyncio.sleep(`, adding `import asyncio` where missing. Scope: the
whole codebase, not just the two lines above — grep for it, don't assume
these are the only two. (Collectors' own `time.sleep` calls, e.g. in
`checks.py`'s rate-limited playbook checks or `param_discovery.py`'s token
bucket, run in background *threads*, not the event loop — those are correct
as-is and must NOT be touched.) Also remove the duplicate `_scan_snapshot()`
call per loop iteration in `scan_ws` — compute it once per tick, reuse for
both the send and the done-check.

### 10.2 — Real collector dependency graph (verified from actual DB reads)

Replace the flat `DEFAULT_ORDER` list with an explicit dependency graph. I
traced every collector's `db.list_*`/`db.host_finding_summary` calls to
build this — it is not a guess:

```python
# app/scan.py — replaces DEFAULT_ORDER
COLLECTOR_DEPS: dict[str, set[str]] = {
    # Tier 0 — need only root_target + scope, nothing else has run yet
    "subdomain_enum": set(),
    "github_recon": set(),             # project.root_target only, no host dep at all

    # Tier 1 — need subdomain_enum's hosts persisted (db.list_hostnames)
    "live_hosts": {"subdomain_enum"},
    "dns_enum": {"subdomain_enum"},
    "crawler": {"subdomain_enum"},
    "tech_fingerprint": {"subdomain_enum"},
    "waf_detect": {"subdomain_enum"},
    "cloud_storage_recon": {"subdomain_enum"},
    "takeover_check": {"subdomain_enum"},
    "graphql_detect": {"subdomain_enum"},

    # Tier 2 — need live_hosts' alive/dead status (db.host_finding_summary)
    # or crawler's endpoints (db.list_endpoints)
    "cdn_detect": {"live_hosts"},
    "js_analysis": {"crawler"},
    "param_discovery": {"crawler"},

    # Tier 3 — port_scan reads cdn_detect's tech_stack rows to label the
    # scanned IP as CDN-edge vs origin (see port_scan.py's own docstring:
    # "CDN-aware: if cdn_detect already fingerprinted the host...")
    "port_scan": {"cdn_detect"},
}
# nuclei_scan stays opt-in, never in the default graph. If selected, treat
# it as depending on {"live_hosts"} — same tier as cdn_detect.
```

Executor: resolve `COLLECTOR_DEPS` into **tiers** (topological batches —
Kahn's algorithm, ~15 lines, stdlib only) and run each tier with
`concurrent.futures.ThreadPoolExecutor(max_workers=<profile limit>)`,
waiting for the whole tier (`as_completed`) before starting the next one.
This is the same "group size" batching reconFTW itself uses
(`PAR_SUB_PASSIVE_GROUP_SIZE` etc.) — don't build fine-grained per-edge
scheduling, tier-batching is simpler, correct, and enough here.

This reuses the *exact same* `COLLECTORS[cname]` function objects and the
*exact same* `run(project, workdir, on_item=...)` contract — no collector's
internal code changes. Each collector still does its own
`scope.check_or_raise` for active-ish steps (Hard Rule 1 is enforced inside
the collector, not by the scheduler, so it's untouched by this refactor).

**Thread-safety note:** today only one collector writes to the shared
in-memory progress state / `on_progress` callback at a time, so there's no
race. Once collectors run concurrently, two threads can call `on_progress`
at the same moment — audit every place that mutates shared scan state
(the dict behind `_scan_snapshot`, `_SCAN_LOCK` usage in `web.py`) and make
sure every write is lock-protected. `_persist(project, scan_id, findings)`
and `db.mark_checkpoint_done` must also be safe to call from multiple
threads landing at nearly the same time — SQLite's own locking handles the
DB row-level part, but check for any read-modify-write pattern in Python
around them.

**Resumption (Phase 8.5) stays correct:** `checkpoint_done` must still be
read once at scan start exactly as now; a tier's already-done collectors
are skipped before submitting that tier to the executor, not during.

### 10.3 — Perf profiles (reconFTW-style naming, operator-selectable per scan)

```python
PERF_PROFILES = {"low": 2, "balanced": 4, "max": 8}  # max_workers for ThreadPoolExecutor
```
Add a `perf_profile` choice (low/balanced/max, default `balanced`) to the
New Scan form and to the CLI (`--perf-profile`), stored per-scan (not
global) so the operator can go conservative on a sensitive target and max
on their own box. This does not change Hard Rule 4 (fuzzer rate limit) —
that's requests/second inside one job, this is collectors-running-at-once,
a different axis entirely.

### 10.4 — Dry-run (Osmedeus-style preview, commits nothing)

A `dry_run=true` path (New Scan form checkbox + CLI `--dry-run`) that:
- resolves the scope exactly as a real scan would (reuses `parse_target_input`
  / `.scope` logic, zero writes),
- prints the tier plan: which collectors run in which tier, grouped,
- checks `shutil.which()` for every binary each selected collector needs and
  reports found/missing per collector (reuse `_shell.which`),
- shows the current ETA estimate (10.5) for this collector set and profile,
- starts nothing, writes zero rows to `scans`/`findings`/anything.
Dashboard: a "Preview" button next to "Start scan" that renders this as a
read-only page/panel before the operator commits.

### 10.5 — ETA that learns from history (not a static guess)

Schema change — `scan_checkpoints` gains a `started_at` column (existing
table, so guard the ALTER for already-initialized project DBs the same way
`get_project_or_404`'s schema-ensure already handles old DBs elsewhere):

```sql
ALTER TABLE scan_checkpoints ADD COLUMN started_at TEXT;  -- wrap in try/except, ignore "duplicate column"
```

Each collector marks `started_at` when its tier is submitted to the
executor (not when the function literally begins — close enough, avoids
threading the timestamp through every collector signature) and
`finished_at` as today. A new `app/db.py` helper,
`collector_duration_estimate(db_path, collector_name) -> float | None`,
averages `finished_at - started_at` over that **same project's** last 5
completed scans for that collector (SQLite, isolated per project — do NOT
build a cross-project timing table; that would reopen the "query every
project's DB" problem the watchlist was specifically built to avoid).
First-ever scan for a project (no history): fall back to a small hardcoded
seed-guess table (document it as a rough starting point only, e.g.
`subdomain_enum: 20, live_hosts: 15, dns_enum: 10, crawler: 60,
js_analysis: 30, cdn_detect: 10, port_scan: 90, graphql_detect: 15,
param_discovery: 45, tech_fingerprint: 20, waf_detect: 15,
github_recon: 10, cloud_storage_recon: 20, takeover_check: 15` seconds) —
self-corrects from scan 2 onward.

**Tier-aware total:** ETA for a tier = the slowest collector's estimate in
that tier (they run together), ETA for the whole scan = sum of tier ETAs.
Show this both in dry-run (10.4) and live, updating as each tier finishes
(don't just show one static number computed once at the start).

### 10.6 — Live view: multiple rows "running" at once

The stage table (already per-collector rows with status/duration/count/error
from the earlier UI bundle) must show **several rows in "running" state
simultaneously**, each with its own elapsed time and its own share of the
tier ETA — not one spinner at a time like today. The per-item streaming
boxes (Subdomains/Dirs grouped by host, from the earlier merge) keep working
exactly as-is; they just now may receive items from two collectors'
`on_item` callbacks interleaved, which is fine as long as each event is
still tagged with its source collector/host as today.

### Verification required before calling this done

Run a real scan against a target you have permission to test (your own
domain, not example.com) and show, pasted here — not summarized:
1. A timestamped `run.log` excerpt proving at least two Tier-1 collectors
   (e.g. `crawler` and `waf_detect`) literally have overlapping
   start→finish wall-clock windows.
2. Dry-run output for that same target, before the real run.
3. While that scan is running, issue a plain `curl` (or hit `/projects`
   from a second browser tab) and show it responds in well under a second —
   proof the event-loop freeze is actually gone this time, not just claimed.
4. Run a second scan on the *same* project and show the ETA displayed at
   its start reflects the first scan's real timings (not the seed guesses).
5. Confirm `--resume` still works: interrupt a scan mid-tier, resume it,
   show the checkpointed collectors are skipped and the rest complete.

Update `PROGRESS.md` with the same level of honesty as every previous
phase — what's verified against a real run vs. only unit-tested, and any
deviation with its reason. **Stop and summarize here. Do not start Phase 11
automatically** — a separate prompt for it will come after this phase is
reviewed, same convention as every phase before it.
## Phase 11 — Coverage parity with reconFTW (full spec)

**Scope decision from the operator:** build the OSINT *core* now (dorks,
emails, metadata, favicon/CMS, a real gitleaks pass), defer the rest of
reconFTW's OSINT bundle (noseyparker, gato, cloud_enum, mail hygiene) to
Phase 12, already tracked below — do not build Phase 12 items here.

### New entries in `COLLECTOR_DEPS` (app/scan.py) — merge into the existing dict, do not replace it

```python
COLLECTOR_DEPS.update({
    # Tier 0 — no host dependency, same class as github_recon
    "osint_dorks": set(),
    "osint_emails": set(),

    # Tier 1 — need subdomain_enum's hosts persisted
    "wayback_urls": {"subdomain_enum"},

    # Tier 2 — need live_hosts' alive/dead status, or crawler's endpoints,
    # or dns_enum's A records already persisted
    "screenshot": {"live_hosts"},
    "favicon_cms": {"live_hosts"},
    "osint_metadata": {"crawler"},
    "dns_recon": {"dns_enum"},
    "broken_links_check": {"crawler"},

    # Tier 3 — needs cdn_detect's tech_stack CDN tags, same tier as port_scan
    "cdn_bypass": {"cdn_detect"},
})
```

Resulting tiers after this merge (for your own sanity-check before coding —
recompute via the same Kahn's-algorithm function from Phase 10, don't
hardcode this list anywhere):
- Tier 0: subdomain_enum, github_recon, osint_dorks, osint_emails
- Tier 1: live_hosts, dns_enum, crawler, tech_fingerprint, waf_detect, cloud_storage_recon, takeover_check, graphql_detect, wayback_urls
- Tier 2: cdn_detect, js_analysis, param_discovery, screenshot, favicon_cms, osint_metadata, dns_recon, broken_links_check
- Tier 3: port_scan, cdn_bypass

### 11.1 — `app/collectors/wayback_urls.py`

`waymore` first (covers Wayback + OTX + CommonCrawl in one pass — closest
free equivalent to reconFTW's own tool), fallback to `waybackurls` if
present, fallback to a direct `http://web.archive.org/cdx/search/cdx`
stdlib query (JSON output, no binary needed at all — document this as the
"always works, zero install" tier, same spirit as every other collector's
3-tier fallback). Passive — no scope check (same class as subdomain_enum,
queries a third party, never touches the target). Writes **both**:
- `findings` rows (`category=INFO`, `kind=wayback_url`), and
- `endpoints` rows (`source=wayback`) — so the Fuzzer and `param_discovery`
  get real historical paths to aim at, not just what the live crawler found
  today. Cap at a sane number per host (e.g. 500) with a clear "truncated,
  N more available" note in the log — don't silently drop, don't silently
  explode a huge project.db on an old domain with 50k archived URLs.

### 11.2 — `app/collectors/screenshot.py`

`gowitness` (already a declared Prerequisite since Phase 1, never actually
used until now — verify that before writing a line of code, don't assume).
**Active** (it renders the live page) → `scope.check_or_raise` per host,
same discipline as `port_scan`. Missing binary → warn-and-skip, no
Python-rendering fallback (headless Chromium fallback is out of scope —
too heavy a dependency for a "keep it free and light" tool; document this
explicitly as a deliberate gap, not a silent omission). Saves screenshots
under `projects/<name>/runs/<ts>/screenshots/<host>.png`, writes a
`findings` row (`category=INFO`, `kind=screenshot`, `value=<relative path>`).
New dashboard page `/projects/{name}/screenshots` — a simple thumbnail
grid (host name under each image, click to open full-size), reusing the
same static-file-serving pattern already used for the Udjat logo/Logo/
assets. No new JS library — plain CSS grid.

### 11.3 — `app/collectors/favicon_cms.py`

Two independent, cheap checks in one collector (both only need a live host,
share the one HTTP round-trip where possible):
- **Favicon hashing**: fetch `/favicon.ico`, compute `mmh3.hash(base64.encode(content))`
  (the Shodan/Censys-style hash). Keep a tiny curated table of known
  product/framework favicon hashes (WordPress default, Jenkins, Grafana,
  phpMyAdmin, a handful of the most common self-hosted panels — document
  the table as a living, operator-extendable list, same spirit as
  `config/noise_domains.txt`-style editable files, not a one-time hardcode).
  A match → `tech_stack` row (feeds the watchlist like any other
  fingerprint) + `findings` row (`category=INFO`, `kind=favicon_match`).
- **CMS detection**: lightweight signature matching (known paths like
  `/wp-login.php`, `/administrator/`, meta-generator tags in the HTML,
  known static-asset paths) for WordPress/Joomla/Drupal/Magento — same
  style as the existing `tech_fingerprint.py` ("banner-grab + body
  signatures"), not a dependency on CMSeeK (heavy, many transitive deps —
  against the "keep it free and light" principle; note this explicitly as
  the reason for *not* shelling out to CMSeeK). `tech_stack` row +
  `findings` row (`category=CONFIG` — a fingerprinted CMS+version is
  security-relevant, not just informational, and it's what feeds the
  watchlist's CVE matching).
**Active** → scope-checked per host, same as screenshot.

### 11.4 — `app/collectors/dns_recon.py` (separate file from `dns_enum.py` on purpose — see rationale)

Rationale for a *new* file instead of extending `dns_enum.py`: zone
transfer is meaningfully more active/noisy than a plain A-record lookup
(a direct TCP connection attempting a full zone dump against the target's
own nameservers), so it deserves the same "active-ish, scope-checked"
treatment as `port_scan`/`graphql_detect` rather than quietly riding along
inside the passive `dns_enum`. Depends on `dns_enum` (Tier 2) so its A
records are already persisted and readable via `db.list_hostnames`/the
existing findings.

Four checks, each independently failable (one failing must never skip the
rest — same discipline as every other collector):
- **Zone transfer (AXFR)**: resolve NS records for the root domain first
  (via `dnsx -ns` if present, else `dnspython` — already a dependency
  since Phase 9's `takeover_check`, no new install needed), then attempt
  AXFR against each nameserver. A successful transfer is a severe,
  conclusive finding on its own — no playbook needed for this one, it's
  not a "maybe, go confirm it" suggestion, the collector already proved it.
  `findings` row `category=CONFIG`, `kind=zone_transfer_exposed`,
  `value=<full zone dump summary, or just the record count — don't dump
  the whole zone into one Finding row if it's huge>`. Scope-check the
  nameserver host before attempting (Hard Rule 1 spirit).
- **ASN enumeration**: `asnmap` if present, else a free lookup (BGPView's
  free JSON API or Team Cymru's whois, stdlib-only) against each resolved
  IP. `tech_stack`/`findings` row (`category=INFO`, `kind=asn_info`).
- **Reverse PTR sweep**: for each resolved IP's /24 (bounded — never sweep
  more than ~256 addresses per host's range, and only for IPs actually
  seen, not speculative ranges), `socket.gethostbyaddr` each address.
  Findings only for PTR records that resolve to something in-scope or
  obviously related — don't flood findings with every unrelated PTR hit
  on a shared range. `category=INFO`, `kind=ptr_record`.
- **SRV/MX/TXT/NS/CAA records**: `dnsx` with the matching flags if present,
  else `dnspython` resolver fallback for each type. Reuse the existing
  `kind=dns_record` naming (same as `dns_enum`'s A-record findings) with
  the record type tagged in `raw_json`, so the Findings page's existing
  `kind` filter doesn't fragment into five near-duplicate filter options.

### 11.5 — `app/collectors/osint_dorks.py`

**Two genuinely different things, do not conflate them:**
1. **Google dorks**: Udjat does **not** scrape Google search results —
   Google's ToS prohibits automated scraping and it's unreliable
   (CAPTCHAs, rate limits) even if attempted. Instead, generate a curated
   set of dork query strings for the target domain (`site:<target>
   filetype:env`, `site:<target> intitle:"index of"`,
   `site:<target> ext:sql`, `site:<target> inurl:admin`, etc. — a
   maintainable list, same editable-file spirit as the noise-domains list)
   and write each as a `findings` row (`category=INFO`,
   `kind=dork_suggestion`, `value=<query string + a ready-to-click
   google.com/search?q=... link>`) for the operator to open themselves.
   Zero requests to Google from the collector. Document this choice
   plainly in the collector's docstring so a future session doesn't
   "helpfully" add scraping later.
2. **GitHub dorks**: this one *does* execute, via the GitHub Search API —
   reuse `github_recon.py`'s existing `_api_get` auth/token pattern, don't
   duplicate it (import and call it, or extract it to a tiny shared
   helper if that's cleaner). Difference from `github_recon`'s existing
   code search: `github_recon` searches for the target *domain name*
   appearing in code; `osint_dorks` searches a curated set of
   *sensitive-filename* dork patterns scoped to the target
   (`filename:.env <target>`, `filename:config <target> password`,
   `extension:sql <target>`, `extension:log <target>`) — genuinely
   different queries, not a re-run of the same search. Needs
   `GITHUB_TOKEN` exactly like the code-search tier already does; without
   one, log exactly that and skip this half (the Google-dork half still
   runs regardless). `findings` row `category=CONFIG`,
   `kind=github_dork_hit`.
No scope check needed for either half — neither ever sends a single
request to the target's own infrastructure.

### 11.6 — `app/collectors/osint_emails.py`

Free, no-binary core (always runs):
- **WHOIS/RDAP**: query the free RDAP endpoint (`rdap.org` redirects to
  the right registry, stdlib `urllib`, no API key) for the root domain,
  extract any non-privacy-redacted registrant/admin/tech email.
- **Homepage scrape**: fetch a small fixed set of pages on the root
  domain only — `/`, `/contact`, `/about`, `/team`, `/privacy` — and
  regex for `[\w.+-]+@[\w-]+\.[\w.-]+` patterns, filtering obvious
  placeholders (`example@`, `your@email`, image/CSS false-positives).
  This only ever touches `project.root_target` itself — never a
  discovered subdomain — so it stays within Hard Rule 6's "operator-
  supplied target" without needing a `.scope` lookup, but scope-check it
  anyway for consistency with every other collector that sends a request
  (cheap, always passes, keeps the discipline uniform rather than being
  an unexplained exception).
Optional enhancement layer: if `theHarvester` is installed (new optional
Prerequisite, pip), run it too and merge results (dedup by email string) —
log plainly when it's absent and skip, same as every other optional tool.
`findings` row `category=INFO`, `kind=email_found`,
`raw_json={"source": "rdap|homepage|theharvester"}`.

### 11.7 — `app/collectors/osint_metadata.py`

Reads `db.list_endpoints(project.db_path)` (populated by `crawler`/
`wayback_urls` by the time this runs — Tier 2, after crawler), filters to
document-looking extensions (`.pdf`, `.docx`, `.xlsx`, `.pptx`, `.doc`,
`.xls`), downloads a bounded number (e.g. 20, newest/first-seen first —
document the cap) **from URLs already discovered by this project's own
crawl, never a new host** (so no additional scope check beyond what
`crawler` already enforced when it found them). Extracts metadata:
`exiftool` if present (broadest format coverage), else `pypdf` (already a
dependency since Phase 7's ingestion pipeline — PDF-only fallback,
document that DOCX/XLSX metadata is skipped without exiftool rather than
silently claiming full coverage). Flag especially: author names, software/
producer strings (useful for tech fingerprinting), and GPS coordinates if
present (a real, common, often-embarrassing finding in practice — call
this out specifically in the Finding's `value` when present, don't bury it
in a generic metadata blob). `findings` row `category=INFO`,
`kind=doc_metadata`.

### 11.8 — `app/collectors/cdn_bypass.py`

Depends on `cdn_detect` (Tier 3, same tier as `port_scan`). For each host
`cdn_detect` tagged as CDN-fronted: pull candidate origin IPs from crt.sh's
certificate-transparency JSON (`crt.sh/?q=<host>&output=json` — same free
source `subdomain_enum`'s fallback already uses, no new dependency) looking
for SANs that resolve to a non-CDN IP, plus (if `hakoriginfinder` is
installed — new optional Prerequisite) its own historical-DNS correlation.
For each candidate IP, send a direct-IP request with the real `Host:`
header set and compare response similarity (title + a cheap content hash)
against the live CDN-fronted response. A strong match →
`findings` row `category=CONFIG`, `kind=cdn_origin_candidate`,
`value=<candidate IP + similarity evidence>` — **and** feed it into the
attack-surface graph (Phase 4): add a node for the candidate origin IP and
an edge `<host> --possible_origin_of--> <IP>` via the existing
`db.add_relationship`/graph API, so it shows up visually next to the
CDN-fronted host it maps to, not just buried in the findings table.
Scope-check the host before attempting (it's an active probe against
infrastructure tied to the target).

### 11.9 — `app/collectors/broken_links_check.py` (operator addition, cheap reuse of existing data)

Depends on `crawler` (Tier 2). Reuses the same-domain links `crawler`
already extracted (no new network calls beyond a cheap DNS resolution
check per unique external-looking hostname already recorded as
`unconfirmed` by `js_analysis`'s Hard-Rule-6 handling, plus any dangling
subdomain pattern among the project's own discovered subdomains). For each
such reference, attempt a resolution; `NXDOMAIN` or a dangling CNAME
pointing at a deprovisioned cloud resource → `findings` row
`category=CONFIG`, `kind=dangling_link`, `value=<the dead target + where
it was linked from>`. This complements `takeover_check` (which only
checks the project's *own* subdomains' CNAMEs) by also checking outbound
references *from* the target's pages — a different angle on the same
takeover-vector class. Keep it genuinely cheap: skip if there's nothing
new beyond what `takeover_check` already flagged, don't duplicate rows.

### `github_recon.py` upgrade — real gitleaks pass (modifies existing file, no new DAG node)

Today it only does GitHub repo-name/code *search* via the API — `gitleaks`
has been a declared Prerequisite since Phase 8.5 and is never actually
invoked (verify this yourself in the current code before writing anything,
same discipline as the Phase 10 async-bug check — don't trust that a
listed Prerequisite is wired up just because it's listed). Add: for each
repo the existing search tier already finds as plausibly related to the
target (cap at a small number, e.g. 5, to keep this fast and polite to
GitHub), do a shallow (`--depth 1`) clone into a temp dir under `workdir`,
run `gitleaks detect` against it, parse hits into `findings` rows
(`category=CONFIG`, `kind=github_secret`, secrets redacted in `value` same
as every other secret-handling path in this codebase — reuse the existing
redaction helper, don't write a new one), then delete the clone. Missing
`gitleaks` or `git` → warn-and-skip this half, the API-search half still
runs regardless (same partial-failure discipline as everywhere else).

### Prerequisites additions (append to the existing section, don't reorder what's there)

```bash
# Go-based (Phase 11)
go install github.com/tomnomnom/waybackurls@latest            # fallback if waymore unavailable
go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest
go install github.com/hakluke/hakoriginfinder@latest           # optional — cdn_bypass has a crt.sh-based fallback

# Python-based
pip install waymore --break-system-packages                    # preferred wayback source (wayback+OTX+CommonCrawl)
pip install mmh3 --break-system-packages                       # favicon hashing
pip install theHarvester --break-system-packages                # optional — osint_emails has a free fallback already

# Usually already on Kali
exiftool    # document metadata — osint_metadata falls back to pypdf (PDF-only) without it
```
`gowitness`, `gitleaks`, and `dnspython` are **already** declared
Prerequisites from earlier phases — do not re-add them, just note in
PROGRESS.md that this phase is what finally makes use of them.

### Dashboard changes
- New page `/projects/{name}/screenshots` (11.2).
- Existing Findings page: new `kind` filter values appear automatically
  since it already filters by whatever `kind` strings exist — no code
  change needed there beyond making sure the new kinds show sensible
  labels, not raw snake_case, if the page does any label-prettifying today.
- Graph page (Phase 4): render `cdn_bypass`'s origin-candidate edges (11.8).

### Verification required before calling this done

Same discipline as Phase 10 — paste real, timestamped output, not a
summary of having run it:
1. A real scan on a target you have permission to test, showing at least
   one hit from each new collector in `run.log` (or an honest "ran clean,
   zero findings, here's why" for ones that legitimately found nothing —
   silence isn't proof, say which case it was).
2. One real screenshot file path that actually opens as an image.
3. The exact dork query list `osint_dorks` generated for that target (the
   Google half) plus one real GitHub API dork result or an honest "no
   token configured, skipped, here's the log line proving it skipped
   cleanly instead of crashing."
4. If zone transfer is attempted against a target where it's expected to
   be refused (most will be) — show the refusal is handled as a clean
   non-finding, not an unhandled exception that kills the collector.
5. Confirm scope enforcement on at least one of the newly active-ish
   collectors (screenshot/favicon_cms/dns_recon/cdn_bypass): show a
   deliberately out-of-scope host being refused and logged, same style as
   Phase 2/8.5's scope self-tests.
6. Confirm the tier placement is actually correct at runtime — paste the
   `run.log` timing excerpt showing e.g. `osint_metadata`/`screenshot`
   genuinely start only after `crawler`/`live_hosts` finished, not before.

Update PROGRESS.md with the same honesty level as every previous phase.
Stop and summarize here. Phase 12 (full OSINT parity backlog) stays
exactly as already documented below — do not start it, it needs its own
separate prompt.

## Phase 12 — Full OSINT parity backlog (tracked on purpose, explicitly NOT scoped into Phase 11 — do not build until a dedicated prompt asks for it)

- Leak-detection engines beyond gitleaks: noseyparker and/or a second differently-tuned pass.
- GitHub Actions workflow audit (gato-equivalent — injectable triggers / secrets exposure in public Actions workflows).
- Broader multi-cloud enumeration beyond the current S3/GCS/Azure guesser (cloud_enum-equivalent).
- Mail hygiene: SPF/DMARC/DKIM record checks.
- API-leak checking: keys found in JS/responses tested against known leaked-key detectors.
- Third-party/SaaS exposure enumeration.

## Phase 12 — Detection depth (nuclei tiers, fuzzer recursion, CDN-bypass verification)

Three refinements to existing collectors, identified by comparing Udjat
against reconFTW's depth on features we already have a shallow version of.
This phase touches nuclei_scan.py, app/fuzzer/, and cdn_bypass.py — no new
top-level collectors.

### 12.1 — nuclei: severity tiers, DAST templates, headless mode

nuclei_scan.py currently runs one flat pass. Change it to:
- Severity-tiered waves: run -severity critical,high first and persist
  those findings immediately, then continue with -severity medium,low,info
  as a second wave in the same job. Both waves still go through the
  existing scope-check-per-host logic (Hard Rule 1) — tiering changes
  ordering, not the safety gate.
- DAST template category: add an explicit, operator-visible toggle for
  nuclei's dynamic/fuzzing template categories (as opposed to only static
  CVE-signature templates). Verify the actual current flag name against
  `nuclei -tl` / `nuclei -h` on the installed version rather than assuming
  it hasn't changed since training data.
- Headless mode: add -headless as an opt-in flag (off by default) for
  JS-rendered-content detection. This needs a Chromium/Chrome binary — add
  it to Prerequisites, and make nuclei_scan.py detect its absence and skip
  headless templates with a clear log line rather than failing the whole
  collector (same missing-binary discipline as every other collector).

### 12.2 — Fuzzer: recursion, IIS shortname, LFI preset

app/fuzzer/runner.py and the wordlist/preset system:
- Recursion: add ffuf's -recursion with -recursion-depth capped at 2 by
  default (operator-configurable, but the default must stay conservative —
  this is a Hard Rule 4 rate-limit concern, recursive fuzzing multiplies
  request volume fast).
- IIS shortname scanning: only relevant when tech_fingerprint (or
  cdn_detect/banner data) identifies IIS. Implement as its own small
  technique, triggered as a playbook suggestion (iis-shortname-enum,
  category CONFIG) rather than an always-on collector — conditional on
  tech stack, exactly like the existing seed playbooks' trigger pattern.
  Add this playbook to playbooks/.
- LFI preset: wordlists/lfi/lfi.txt already exists but isn't wired into a
  dedicated fuzz mode. Add a built-in Saved Mode called "LFI sweep" that
  targets path/file-style parameters (from param_discovery findings) with
  this wordlist and checks responses for path-traversal success
  signatures (e.g. root:.*:0:0:, [extensions] from Windows ini files)
  rather than just status code — a raw 200 is not proof of traversal.

### 12.3 — CDN bypass: verify and fix

Before building anything new here: read the current
app/collectors/cdn_bypass.py against this definition and report which
parts are real vs. which were a detection-only stub under the bypass
name — per this project's verify-don't-trust rule, do not assume the
Phase 11 version already does this correctly just because it exists.

Real CDN-bypass origin-discovery needs ALL of:
1. Historical DNS lookup for A/AAAA records that predate the CDN
   migration (free sources: crt.sh certificate history often leaks an
   origin IP from before CDN adoption, plus any dns_recon history already
   collected).
2. Checking response headers and error pages (502/504 from the CDN edge
   sometimes leak the origin IP or an internal hostname).
3. For each IP candidate found this way: a direct HTTPS request to that
   IP with the Host: header set to the real hostname (bypassing the CDN's
   edge routing), comparing the response body hash against the normal
   CDN-fronted response.
4. Only a candidate that passes step 3 (content hash match, served
   without going through the CDN) counts as a confirmed origin — anything
   short of that is a lead, not a finding, and must be labeled as such
   (confidence: low) rather than reported as a confirmed bypass.

Write this as a finding (category: CONFIG, kind: cdn_bypass_candidate for
unconfirmed leads, kind: cdn_bypass_confirmed only when step 3-4 pass).

## Phase 13 — OSINT parity backlog

Everything here is a free, open-source tool or pure DNS/API query — flag
clearly in Prerequisites if any step would ever need a paid tier, and
prefer the free path explicitly (same discipline as nuclei -ut /
searchsploit -u / NVD-without-a-key already in this file). Do not start
this phase until Phase 12 is done, verified, and reported.

### 13.1 — Second leak-engine: noseyparker

github_recon.py already clones repos for gitleaks (Phase 11). Add
noseyparker as a second pass over the same clone — do not clone twice.
Tag findings with which engine caught them (detection_source: gitleaks
vs detection_source: noseyparker) so overlap is visible rather than
silently deduplicated.

### 13.2 — GitHub Actions audit (gato-equivalent)

New collector github_actions_audit.py, using gato (open-source, free) as
a subprocess, same pattern as every other external-tool collector. Reuses
the SAME GitHub token already required for Phase 11's osint_dorks/github
code search — do not add a second token requirement or document a second
one in Prerequisites. If the token is missing, skip with a clear log
line, same as any other missing-prerequisite collector. Findings land as
category: CONFIG.

### 13.3 — Multi-cloud enumeration (extends cloud_storage_recon.py, not a new system)

Extend the existing collector's provider coverage rather than building
separate infrastructure:
- Add naming-pattern coverage for providers beyond S3/GCS/Azure already
  covered: DigitalOcean Spaces, Linode Object Storage, Backblaze B2 —
  same unconfirmed-vs-confirmed-ownership discipline already in this
  collector (bucket-name match alone is a lead, not a finding — this was
  the exact lesson from the iana false-positive incident in this
  project's own history, keep applying it here).
- Scope stays unauthenticated external enumeration (public/private
  status, listing if open) — not IAM/cloud-function enumeration, which
  would need authenticated access and is out of scope for a recon tool.

### 13.4 — API-leak checking (extends _jsparse.py's secret scanning, not a new collector)

_jsparse.extract_secrets() currently uses generic regex. Add a named
signature registry for common provider key formats (AWS access key
AKIA[0-9A-Z]{16}, Google API key AIza[0-9A-Za-z_-]{35}, Stripe live key
sk_live_/pk_live_, Slack token xox[baprs]-, generic JWT shape) so
js_secret findings report WHICH provider's key format matched, not just
"possible secret" — a precision improvement on existing code, same file,
same function.

### 13.5 — Third-party/SaaS exposure enumeration

New lightweight collector saas_tool_detect.py: checks a curated list of
common self-hosted enterprise tools (Jira, Confluence, Jenkins, GitLab,
Grafana, Kibana, phpMyAdmin, pgAdmin, Portainer) by known default path +
response-fingerprint pairs, against every discovered host. Detection
only (category: CONFIG) — confirming a tool is reachable and its version
if the banner reveals one. Never attempt default-credential login — that
crosses into Hard Rule 3 territory and is explicitly out of scope for
this phase.

### 13.6 — Mail hygiene (SPF/DMARC/DKIM)

New lightweight collector mail_hygiene.py: pure DNS TXT lookups on the
root domain for SPF, DMARC, and DKIM selectors — checks presence and
basic policy strength (e.g. SPF -all vs ~all vs missing; DMARC p=reject
vs p=none/absent). Zero cost, no external tool needed — reuse whatever
DNS library dns_enum.py already uses. Findings land as category: CONFIG.

## Phase 14 — Detection depth (external security review, 2026-10-16)

**Context:** an external code-level security review (not from this
session — a separate review pass) read the actual current code
(checks.py, scope.py, playbook_engine.py, all 26 collectors,
fuzzer/runner.py, watchlist/sync.py, security.py, ai_control.py) and
rated the scope/audit/AI-guardrail layer as excellent, but flagged a real
gap: content data (JS/params/fuzzing) isn't consistently becoming
testable targets, and the highest-severity vuln classes (injection) still
have no automated check functions. Ten items, ranked by leverage on
actual vulnerability discovery. Build them one sub-section at a time,
full regression after each, same discipline as Phase 12/13 — not all ten
in parallel.

### 14.0 — Provenance check FIRST, before any of the below

`security.py` (AccessGuard: loopback-default, peer-IP+Host-header check,
Origin/sec-fetch-site CSRF check, constant-time compare) and
`ai_control.py` (strict Pydantic+extra=forbid on every AI tool, frozen
scope compared before execution, 3-active-action cap, FUZZ banned in
netloc/username, rate≤20/recursion≤2 floors) were praised by the review
as the strongest part of the codebase — but neither file was ever speced
in any AGENTS.md phase across this project's history. Before trusting
that review of them, or building anything in 14.1-14.10 that touches
the same active-execution path these two files guard: find out when and
why they were added (check for an undocumented PROGRESS.md entry, git
log if this became a repo, or just ask directly), read both files in
full yourself, and report what you find — don't assume they're exactly
as described just because the description sounds right.

### 14.1 — JS → endpoints + source maps (highest leverage, build first)

In `js_analysis.py`: any JS reference that starts with `/` (a relative
API path like `fetch("/api/v1/users")`) or any same-host absolute API
call is currently only recorded as a graph self-edge and then dropped
(documented in Phase 4's PROGRESS.md entry as deliberate — correct for
the *graph*, wrong for *endpoint discovery*, these are two different
uses of the same data). Fix: every such reference must ALSO become an
`endpoints` row (`source=js_analysis`), independent of whether it
becomes a graph edge. This directly feeds `param_discovery` and the
Fuzzer with real API surface they currently never see.

Also add: `.js.map` source-map detection and parsing (if a `.js` file
has a matching `.map`, fetch it, extract original file paths — these
frequently contain unminified source with more endpoints/internal
comments than the bundle itself). If `katana` is present, prefer it with
`-jc -kf -fx` (JS-crawl + known-files + form-extraction) over the
existing crawler for this phase's hosts — document it as an enhancement
tier, same fallback discipline as every other collector (katana absent →
current crawler behavior, unchanged).

Also, same file: expand the secrets pattern registry (AWS secret-key
format beyond the AKIA-prefix check, GCP service-account JSON shape,
SendGrid/Twilio/Discord/Telegram/OpenAI/NPM token formats) and add a
CORS misconfiguration finding specifically for
`Access-Control-Allow-Origin: *` combined with
`Access-Control-Allow-Credentials: true` (a real, distinct, currently
unflagged misconfig — not just "CORS edge recorded").

### 14.2 — Automated INPVAL checks (same rails as the existing 8, with ONE important difference)

Add real `checks.py` functions for the playbooks that have had only a
`tool_hint` since Phase 8.5 and never an actual check: SQLi
(`sqlmap --batch --level=1 --risk=1 --technique=BEU`, detection-only),
XSS (`dalfox`), SSTI (polyglot probe), command injection (`commix`
detection mode), HTTP smuggling (`smuggler`, detection mode). Same
`run_check` pipeline as every existing check: scope first, approve,
execute, audit, redact. **Important difference from the original 8**:
those are near-zero-footprint single probes (one TRACE request, one JWT
swap). sqlmap/dalfox/commix send multiple requests with real payloads —
meaningfully louder. Treat them with the SAME caution as the
password-spray playbook, not the same as heartbleed: hard-coded request
caps and timeouts in the code (not just in the tool_hint string), and
set `requires_second_confirmation: true` on these five playbook files
(the schema field already exists from Phase 8.5) rather than leaving
them on the plain single-click Approve flow.

Widen `run_check`'s exception handling at the runner boundary (currently
catches a bounded set — confirm exactly what, per 14.0's "read before
trusting" rule — a bare `KeyError` or similar from a new check function
must become `error` + logged, never an unhandled crash).

### 14.3 — Wildcard DNS + subdomain depth

`subdomain_enum.py`: before anything else runs, resolve one random
non-existent label under the root domain; if it resolves, the domain has
wildcard DNS and every "discovered" subdomain downstream is potentially
fabricated — flag this prominently (a `findings` row, `category=INFO`,
`kind=wildcard_dns_detected`) and filter it out of further processing
rather than letting it poison every subsequent collector silently. Add
brute-force/permutation generation (`alterx`/`gotator` if present,
resolved via `massdns`/`dnsx`) and recursive discovery (subdomains of
subdomains) as an opt-in deeper mode, same fallback discipline as
everywhere else.

### 14.4 — ffuf auto-calibration + response filters

`fuzzer/runner.py`: add `-ac` (ffuf's auto-calibration) as the default,
and size/word-count filters, so a dynamic site whose error page returns
200 doesn't turn every wordlist entry into a false hit. Also add: a
ready-made "backup files" preset (`.bak`, `.old`, `.swp`, `.git/`, cheap
and high-yield), POST-body fuzzing, custom-header support (for
authenticated fuzzing), and optional proxy pass-through (for manual
Burp review) — the current GET-only, no-auth-header mode misses most
modern app vulns.

### 14.5 — OSV.dev + EPSS in the watchlist

`watchlist/sync.py`: add OSV.dev (free, no key, far more accurate than
NVD for npm/PyPI/Go packages that show up in `tech_stack`) as a second
source alongside NVD/KEV, and EPSS (free) as a triage signal alongside
KEV. Same dedup/overlap discipline as the existing NVD sync.

### 14.6 — nuclei rate limit + naabu top-1000 + nmap scripts

`nuclei_scan.py`: add an explicit `-rl` (rate limit) flag — currently
unset, meaning nuclei's own default concurrency applies with no Hard
Rule 4-style floor. `port_scan.py`: naabu's port list widens from
top-100 to top-1000 by default (opt-in full-range scan stays available);
add optional nmap NSE scripts (`http-title,http-headers,ssl-cert`, and
`http-vuln-cve2017-5638` as an opt-in example) — document the stdlib
28/29-port fallback explicitly as "degraded coverage," not a silent
equivalent.

### 14.7 — httpx -td in tech_fingerprint

`tech_fingerprint.py` feeds the entire cross-project watchlist — every
missed fingerprint is a missed CVE match. When `httpx` is present, use
its `-td` (technology detection, Wappalyzer DB) output and merge with
the existing banner/body-signature results rather than relying on the
signature set alone.

### 14.8 — CSRF-aware checks + cookie jar

Several existing checks (OTP rate-limit, session fixation, password
spray) currently return `inconclusive` against any modern app with a
CSRF token, because they don't fetch/carry one. Add a shared cookie-jar
+ CSRF-token-fetch helper in `checks.py` that these checks use before
submitting a form action, so they can actually reach a real
confirmed/not_found verdict on CSRF-protected apps instead of defaulting
to inconclusive every time.

### 14.9 — Fix the dead TLS-downgrade branch in the Heartbleed/weak-SSL check

Verify first (per 14.0's discipline) exactly what SSL context the
current Heartbleed check builds. If it's `ssl.create_default_context()`
(or equivalent), that already blocks TLS<1.2 and weak ciphers at the
Python/OpenSSL level — meaning the "detect weak TLS" branch can never
actually fire; every genuinely vulnerable server would be misreported as
`inconclusive`. Fix: a dedicated, clearly-commented detection-only
context (`minimum_version` lowered, `set_ciphers('DEFAULT@SECLEVEL=0')`)
used ONLY for this one check, never reused elsewhere in the codebase.
Also stop hardcoding port 443 — check whatever HTTPS ports `live_hosts`
actually found (including 8443).

### 14.10 — Playbook matcher word-boundary + LFI signature set + param_discovery budget

`playbook_engine.py`: the keyword matcher currently does substring
matching (`auth` matches `oauth` and `author`) — switch to real token
matching with word boundaries. Also reduce the weight given to
`raw_json` in the match haystack (currently adds a lot of noise).

Fuzzer's LFI content-check: expand past the current 2 signatures —
`/etc/shadow` lines, `[boot loader]`, `[fonts]`,
`/proc/self/environ`, `<?php` (source disclosure), `win.ini`.

`param_discovery.py`: `MAX_PROBES` is currently a single global budget
shared across every host in the project, meaning the first ~12 endpoints
can exhaust it and starve every host discovered after. Verify this
yourself first (read the actual cap logic, per 14.0's discipline), then
fix it to a per-host budget (or a rate-based cap) instead of one global
total.

### Verification required (same discipline as every phase so far)

For each sub-section: positive + negative-control unit tests, then a
real run against a target you have permission to test, pasted here —
not summarized. Specifically:
- 14.1: a real relative-path JS endpoint that previously would have
  been dropped, now showing up as an `endpoints` row — paste the
  before/after.
- 14.2: one real sqlmap/dalfox detection-only run, its request count and
  timing (proving the tighter caps are real, not just documented), and
  the `requires_second_confirmation` step actually firing in the
  dashboard.
- 14.9: confirm the fixed Heartbleed check can actually reach
  `confirmed` against a deliberately-vulnerable test target (an old
  OpenSSL test server, or a local fixture) — if it still can't,
  the fix isn't done.
- Everything else: at minimum, one real finding or an honest "ran clean,
  here's why" per sub-section.

Update PROGRESS.md per sub-section, same explicit true/false-per-claim
detail as Phase 12/13. Stop and report full Phase 14 status when all ten
sub-sections (14.1-14.10) are done — do not start Phase 15.

## Phase 15 — detection-quality backlog (tracked, not started)

Smaller items from the same review, real but lower individual leverage
— build only when a dedicated prompt asks for them:
- JWT check: add the empty-signature (`alg` unchanged, signature
  stripped) variant alongside the existing `alg:none` swap.
- OAuth redirect check: compare the `Location` header's actual domain,
  not a `"code="` substring match (false-positive prone).
- Session fixation: also test fixation via URL parameter, not cookie
  only.
- `mail_hygiene.py`: SPF lookup-count (>10 = permerror), DKIM key
  length (flag 1024-bit), DMARC `sp=`/`rua` presence, MTA-STS — all
  DNS-only, zero cost.
- `takeover_check.py`: widen the CNAME fingerprint table from the
  community `can-i-take-over-xyz` list.
- `gitleaks`/`noseyparker`: optionally add `trufflehog` (verified-secrets
  mode) as a third engine.
- `nuclei_scan.py`: support a custom-templates directory for
  operator-written templates alongside the community set.
- XST check: also probe TRACE on non-root paths, not just `/`.
- Timing-attack check: consider a basic Mann-Whitney test instead of
  median+spread for a more rigorous statistical verdict.

## Phase 16 — Playbook skill system (skills without a model)

**Context:** the Playbook system today is a single `technique` prose
string plus a keyword matcher — and the scan data the project already
collects (every check's confirmed/not_found/inconclusive verdict, every
operator approve/reject) is never fed back into anything. This phase
turns playbooks toward real "skills" two ways, with no model training
involved (no budget/hardware for that): (1) structured bodies (ordered
steps + explicit verification criteria) instead of one prose string,
and (2) a feedback loop that writes what worked back into files and
tables every future session or AI reads immediately. "The model doesn't
get trained — the repo does."

**Hard-rules-preserved note (read first, non-negotiable):** nothing in
this phase renames a schema field, changes a Hard Rule, or touches
`auto_try`'s default-false behavior anywhere. Scope enforcement,
second-confirmation gates (all six loud playbooks + the double-gate
regression test from Phase 14's closing addendum), and the suggest-only
engine stay exactly as they are — schema/matcher changes must keep
`TestDoubleGateLoudChecks` green, or they are not done. New schema
fields are OPTIONAL with defaults; every one of the 16 existing
playbook files must keep loading byte-identical in behavior.

### 16.1 — Local vulnerability lab + schema v2 + matcher filters (foundation — build together)

**Lab first, before touching the matcher.** Build a small set of
deliberate local fixtures — your own HTTP server(s) on localhost, never
a real target — covering XSS (reflector), SQLi (simulated injectable
parameter), LFI (simulated traversal read), insecure cookies, missing
security headers, and a minimal GraphQL endpoint. Each fixture ships
with a KNOWN, documented correct answer (which finding must fire, which
must not). Fixtures simulate with canary markers only (same discipline
as the existing SSTI/canary probes) — no real exploit payloads beyond
detection markers. Store the set reusably (e.g.
`tests/fixtures/vuln_lab/`) plus a precision/recall runner over it, so
it keeps paying off for every future phase, not just this one.

Two lab requirements (non-negotiable, locked in at approval): (1) the
lab must run FULLY on a plain Windows dev box — Python-only fixtures;
anything needing external binaries (dalfox/sqlmap-style confirmation)
is skip-with-log here and proven later on Kali, same discipline as
every "needs Kali" item so far. 16.1/16.2 evidence is only accepted
from runs that actually executed here. (2) a ground-truth matrix is
mandatory, not optional: every fixture documents its expected findings
AND its explicitly forbidden suggestions — at minimum an auth/oauth
word-boundary case, a tech-mismatch (`applies_to`) case including the
unknown-tech (no tech_stack rows at all) case, and an
exclude-suppression case. A precision/recall number reported without
this matrix is not evidence — never paste one without it.

Scope note (operator decision 2026-10-16, locked): the fixture lab +
precision/recall measurement are DEFERRED, not cancelled — 16.1 ships
with unit + loopback evidence instead, and the lab stays a future
requirement before any recall claim is reported. Nothing else in 16.1
changes.

**Schema v2 (all new fields OPTIONAL — old files load unchanged):**
- `applies_to`: hard filter `{tech: [...], kind: [...]}` against the
  finding host's `tech_stack` software names and finding kind, using
  TOKEN/word-boundary matching with the main matcher's own tokenizer —
  not substring (same bug class 14.10 already fixed once). Either list
  empty = no constraint on that axis; field absent = today's behavior.
  (E.g. jwt-alg-none-bypass only fires on node/express/flask/django/spring
  tech.) Unknown-tech policy (deliberate precision-first design
  decision, not a default): when a playbook declares an `applies_to`
  constraint and the host has NO tech_stack data at all, the suggestion
  is SUPPRESSED (fail-closed) — and the lab's ground-truth matrix must
  contain a negative-control fixture for exactly this case.
- `exclude`: list of negative-trigger strings (case-insensitive exact
  tokens, same tokenization as the matcher). A hit suppresses the match
  only against the finding's MAIN trigger tokens (the indicator/context
  fields — kind/value/endpoint_path/category), never `raw_json` — same
  noise-avoidance reasoning as 14.10's raw_json weight cut.
- `steps`: ordered list of non-empty strings (cap ~20 steps, ~2000
  chars each). When present, the Suggestions UI shows numbered steps
  INSTEAD of the `technique` prose. Validation: at least one of
  `technique`/`steps` must be present (Pydantic model validator) —
  `technique` keeps working for all old files.
- `verification`: `{true_positive: str, false_positive: str}` —
  explicit pass/fail criteria text. Shown PROMINENTLY in the
  Suggestions queue (new column/panel in `suggestions.html` + the
  approve page): this is the single most valuable new field.
- `references`: list of http(s) URLs (cap 10, scheme-validated).
- `tier`: `draft` | `tested` | `trusted`, model default `tested` (so
  all 16 existing hand-curated files behave exactly as today).
  Machine-generated playbooks (16.2 imports, 16.3 drafts, 16.4 miners)
  MUST stamp `tier: draft` explicitly at their writer paths AND live
  in a separate sibling directory `playbooks_drafts/` (GLOBAL, not
  per-project — mined knowledge is target-agnostic, same as the
  existing global `playbooks/` library). The engine loads BOTH
  directories; anything under `playbooks_drafts/` is machine-owned
  (re-mining may overwrite it — operator edits belong in `playbooks/`
  via save/promote). The "no draft-status file ships" test checks
  `playbooks/` only.

**Matcher (adjustment from the brief, verified in current code):**
14.10 ALREADY switched the matcher to real word-boundary token matching
with `raw_json` at 0.25 weight (confirmed in current
`playbook_engine.py` — do not rebuild that). 16.1 keeps it and adds:
`applies_to`/`exclude` evaluated as HARD filters (score 0 on
mismatch/suppression) BEFORE scoring, nothing else in the scoring
formula changes. Then measure precision/recall on the fixture lab
BEFORE (current code = the baseline) and AFTER — paste both numbers,
not a summary. A threshold change is NOT part of 16.1.

The LLM extraction prompt (`prompts.py` verbatim block) and
`extract_*` validation must accept the new optional fields (old
extractions without them still validate) — same review-before-save
flow, unchanged.

### 16.2 — Stats + feedback loop (the actual "training," from data already collected)

New tables in `project.db` (CREATE IF NOT EXISTS + the guarded-ALTER
pattern — never a migration that breaks old DBs):
- `playbook_stats(playbook_id, tech_key, suggested, executed, confirmed,
  rejected)` — UNIQUE(playbook_id, tech_key); `tech_key` is `overall`
  (written on every event) plus one row per distinct tech signature
  seen. `tech_key` shape: `<finding-kind>::<first-software-or-unknown>`,
  capped.
- `playbook_experience(playbook_id, tech, marker, first_seen, times)` —
  short fingerprints (tech + evidence marker, first 200 chars) from
  checks that returned `confirmed`. The marker derives from the
  ALREADY-REDACTED audit evidence — secrets never enter this table.

Keep this per-project. Do NOT reopen the "query every project's DB"
problem the watchlist was built to avoid — no cross-project rollup
unless a future phase justifies the watchlist's own pattern for it.

Recording points (all in the existing flows, no new paths):
`suggested++` in `match_and_record`; `executed++` wherever a match
becomes executed (`run_check` success path + manual verdicts);
`confirmed++` + experience row when the verdict is `confirmed`;
`rejected++` in the dashboard reject route. `mark_checked`-style
discipline: counters only move on real transitions, never on render.

**Scoring:** `effective_score = match_score × success_prior`. The
prior comes from the tech_key-specific stats row when one exists for
the finding host's detected tech, else the `overall` row for that
playbook, else neutral `1.0` (no-history behavior is then IDENTICAL to
today). Formula with named Beta-prior constants (never inline magic
numbers): `success_prior = (confirmed + PRIOR_ALPHA) / (executed +
PRIOR_ALPHA + PRIOR_BETA)` with `PRIOR_ALPHA = 1`, `PRIOR_BETA = 1`.
Documented small-sample behavior (expected, not a bug — write it in a
code comment AND the test names): with these defaults ONE failure on a
tech visibly suppresses suggestions for every host sharing that tech,
and one hit shows up fast in the lab, which interacts with dedup
below. Threshold 0.35 applies to `effective_score`; the reason string
shows both components so the operator sees why a suggestion moved.

**Negative memory:** when the same (playbook × tech/kind) key is
rejected REJECTS_FOR_EXCLUDE_PROMPT = 3 times, the Suggestions queue
shows a dismissible one-click "add this as an exclude pattern?" prompt
for that match. On explicit operator approval ONLY, the pattern is
appended to that playbook's `exclude:` list under this NON-NEGOTIABLE
write protocol (this is the only path in the whole project that writes
back into a playbook file at runtime): process-wide thread lock around
the whole read-modify-write; full Pydantic validation of the new file
content IN MEMORY before touching disk; atomic write via temp-file +
`os.replace`; keep one `.bak` beside the file; reload + re-validate
after the replace and RESTORE the `.bak` on any failure. Never
automatically, never from a background process (Phase 10 runs
collectors concurrently in threads; concurrent YAML writers would
corrupt the file — dashboard request thread + explicit action is the
whole writer set).

**Dedup:** `match_and_record` skips a host×playbook combo that already
has an executed CONFIRMED-or-NOT_FOUND verdict from a prior scan —
`inconclusive` and `error` do NOT count (an inconclusive result isn't
an answer; re-trying after a fix like the 14.8 CSRF work is legitimate,
not noise), UNLESS the host's current tech signature differs from the
snapshot stored at execution. Verdict of a prior executed row is read
from its `verdict=` audit marker in the match `result` text (bounded
regex — the same text `_audit` already writes). The snapshot needs a
home: add `tech_snapshot TEXT` to `playbook_matches` (guarded ALTER),
written at execution time, read at match time. Snapshot format:
lowercase, sorted `name version` tokens, capped at 500 chars.

**Skill tiers (hard constraint — write it exactly like this and do not
loosen it later): tier only ever affects suggestion RANKING/priority,
never auto_try. A `trusted` playbook is still suggest-only unless an
operator explicitly flips auto_try themselves.** Mechanics that honor
the no-YAML-write rule above: the YAML `tier` field is the
operator-set FLOOR; the EFFECTIVE tier shown and ranked is
`max(YAML tier, stats-derived tier)` computed per project from the
OVERALL stats row — `trusted` when overall `confirmed >=
SUCCESS_CONFIRMS_FOR_TRUSTED = 3` (configurable constant), `draft`
YAML rows rise to `tested` once overall `executed >= 1` (no separate
'approved' counter: every execution in this system already requires
prior approval per Hard Rule 2, so it is functionally the same signal
without a fifth column). Both transitions are pure computation over
match rows — zero file writes. Sort key: (tier rank, effective_score
desc); `draft` is ranked lower, never hidden.

Measure: run the fixture lab again — stats/tiers must populate from
REAL check results against the lab (approve/reject/confirm a few lab
matches through the real pipeline), not just unit-mocked counters.

### 16.3 — Offline assisted extractor (ingestion without needing any LLM)

A fully deterministic, non-AI parsing mode ALONGSIDE (never replacing)
the existing LLM ingestion path — it must work with the LLM
unconfigured. Paste a write-up → local heuristics fill a draft the
operator edits and saves through the SAME review-before-save UI:
- section headings matching common patterns ("How to test",
  "Testing", "Exploitation"→ detection steps only, "Impact") split
  into `steps` (numbered/bullet lines) filtered through a CONCRETE,
  tested weapon-content denylist — a named pattern list in the module
  (reverse-shell one-liners, `msfvenom` invocations, `nc -e`/`ncat
  --exec`, `curl|sh` / `wget|sh` pipes, base64 blobs piped into
  shells, credential-dumping commands, and the like): any step matching
  it is dropped (logged) and its absence is asserted by real
  negative-control test cases proving the patterns actually strip —
  a described intention is not enough. Nothing weaponized is ever
  imported as technique (Hard Rule 7);
- fenced/indented code blocks → `tool_hint` (first block, capped —
  single concrete invocation, not a dump);
- known vuln-class keywords → `category` via the existing fixed WSTG
  mapping (reuse `WSTG_CATEGORIES`, unknown → operator picks);
- URLs / header names / error strings → `trigger.indicator`.
Output goes through `Playbook` validation + `tier: draft` +
`auto_try: false` + the existing draft-review-save UI. No network, no
model, works offline on the box.

### 16.4 — Free corpora mining (nuclei-templates, OWASP WSTG, optionally HackTricks/PayloadsAllTheThings)

Local deterministic parsers (not AI) converting structured sources
into `draft`-tier playbooks, entering through the SAME draft-review
flow as 16.3: miners write ONLY into `playbooks_drafts/` (never into
`playbooks/` directly) and stamp `tier: draft`. Mined IDs are
namespaced to never collide with hand-written ones (`nuclei-*`,
`wstg-*`, same pattern for the optional third source). Re-mining is
idempotent: drafts are keyed by filename `<id>.yaml`; an unchanged
upstream source skips the write, a changed one overwrites (the drafts
dir is machine-owned — operator edits belong in `playbooks/` via the
review save); re-mining NEVER duplicates. The upstream source link goes
in `references`.
- nuclei-templates (already a declared Prerequisite/data-repo via
  `nuclei -ut`; local path configurable, e.g. `NUCLEI_TEMPLATES_DIR`
  env): id/name/severity/description/matchers per template.
  **Sanitize on the way in — Hard Rule 7 compliance, not style**: a
  template's raw `requests` block can carry exploitation-adjacent
  payloads for some RCE/SSRF-class templates. Imported
  `steps`/`tool_hint` describe ONLY confirming that template's own
  detection logic (point nuclei at the host with that template ID +
  the expected matcher signal) — never paste a raw request/payload
  body verbatim as a standalone technique. Same bar as 16.3's
  denylist: negative-control tests with real RCE-class templates
  proving raw payloads do not appear verbatim in any imported step.
- OWASP WSTG markdown chapters ("How to Test" + expected-outcome
  sections) → one draft playbook per WSTG test case, `category` from
  the chapter's own WSTG mapping.
- HackTricks / PayloadsAllTheThings as an optional third source
  (optional git-clone prereq), same sanitization discipline.
All mined playbooks start at tier `draft` — never pre-approved, never
auto_try, exactly like every manually written playbook. Performance is
part of 16.4-done (nuclei-templates is >10k entries now): cache each
finding's token sets ONCE per `match_and_record` call instead of
recomputing them per playbook comparison (hoist out of the
per-comparison path), and add a NUMERIC throughput ceiling test in the
lab at that scale (a synthesized ~10k-draft library matched over lab
findings) — assert a hard ceiling set at build time from the first
measurement and documented in the test; any later slowdown fails the
suite. After mining, re-run the fixture lab against the enlarged
library: the matcher must neither choke nor slow down meaningfully
(log matcher throughput; precision/recall must not regress vs
16.1-after).

### 16.5 — Optional free LLM tier (docs-only: quality improvement, not required)

Document (Prerequisites section + README, docs only — no behavior
change) that `llm.py`'s existing OpenAI-compatible client already
works against free tiers — OpenRouter `:free` models, Google AI
Studio's Gemini free layer, Groq/Cerebras free tiers — via the same
`LLM_API_BASE`/`LLM_API_KEY`/`LLM_MODEL` env vars as the existing
local-Ollama option. Confirm each provider's CURRENT free-tier terms
yourself with a live check before writing them down (these change over
time — names without verified terms do not go in). State explicitly:
write-up ingestion only ever sends the pasted PUBLIC write-up text
(verify: `extract_raw` sends only `writeup_text`, no project/finding
data — true in current `extractor.py`), so an external free tier is
fine for THIS feature specifically. This is NOT a blanket approval for
pointing the in-dashboard Chat (which reads real project/finding data
through tools) at the same external free tier — that stays a separate,
explicit operator decision. Wire nothing here.

### Verification required (same discipline as every phase so far)

Per sub-section: positive + negative-control unit tests, then real
evidence pasted here — not summarized. Specifically:
- 16.1: fixture-lab precision/recall BEFORE (current matcher) and
  AFTER (with hard filters) — both numbers, each accompanied by the
  ground-truth matrix (expected findings + forbidden suggestions per
  fixture); the lab runs fully on Windows (external-binary parts
  skip-with-log); the 16 seed playbooks all still load and
  `TestDoubleGateLoudChecks` stays green.
- 16.2: stats/tiers populated from REAL lab check results through the
  real approve/reject pipeline; small-sample prior behavior
  demonstrated (one lab failure visibly moves a suggestion down);
  one exclude-prompt approval visibly appending to a YAML `exclude:`
  list under the write protocol; dedup skipping a re-suggestion after
  no tech change and re-suggesting after one (inconclusive/error rows
  re-suggested as specified).
- 16.3: one real write-up → draft form fields filled without any LLM
  configured (prove the standby path), operator-edited, saved, loaded;
  denylist negative controls green (weapon patterns provably stripped).
- 16.4: counts of mined drafts per source + sanitization spot-check
  (an RCE-class template's raw payload MUST NOT appear verbatim in
  any imported step); throughput ceiling test green at ~10k-draft
  scale; fixture-lab re-run numbers at library scale.
- 16.5: live-confirmed free-tier terms pasted per provider (or an
  honest "could not confirm, omitted" per provider).
Update PROGRESS.md per sub-section with the same true/false-per-claim
detail as Phase 14. Full regression (`update_docs.py`, `--check`,
`unittest discover`, `check.py`) after every sub-section. Stop and
report full Phase 16 status when 16.1–16.5 are done — do not start
implementation beyond it without operator authorization. Phase 17 now exists as a documentation-only plan below; its creation does not close the deferred Phase 16 lab acceptance or authorize execution.

## Phase 17 — خطة القرارات والتنفيذ التدريجي

### حالة المستودع ودليل الترقيم — 2026-10-16

- فُحص سجل Git ومحتوى الملفات، وليس اسم المرحلة وحده: `46fc37e` أساس حتى Phase 12، و`b4eabc2` بعنوان `Phase 14 detection depth + Phase 16 playbook skills + encoder toolbox` يحتوي فعليًا `app/ingestion/offline.py` و`miners.py` وحقول schema v2 وstats/tiers/tech_snapshot في المحرك واختبارات Phase 16.
- `c0eb2587cf4d37a035ff389af78c2d52761ab501` هو checkpoint بطلب المشغل قبل تحرير هذه الخطة. يحفظ تعديلات الوكلاء اللاحقة: cookie carriage، التعامل مع httpx غير المناسب، إصلاحات ffuf/dalfox، سلّم sqlmap، زر إعادة التشغيل، وتكبير الرادار. هذا حفظ للحالة، وليس شهادة اختبار جديدة.
- Phase 14 منفذة وفق السجل والكود. Phase 16 لها تنفيذ مدمج بالفعل؛ **قبولها الكامل غير مغلق** لأن fixture lab وقياسات precision/recall أُجّلت صراحة. Phase 15 backlog لم يُعلن إنجازه. تقارير 208/216/245 اختبارًا في سجلات الوكلاء تقارير سابقة وليست اختبارات أعيد تشغيلها عند كتابة هذه الخطة.
- إذًا الرقم التالي غير المستخدم هو **Phase 17**. هذا رقم الخطة الجديدة فقط، لا إعادة تسمية Phase 16 ولا إعلان اكتمال Phase 15/16. البنود P0/P1/P2/P3 أقسام أولوية داخل Phase 17؛ أرقام القرارات 0–16 ثابتة للربط بطلب المشغل.
- تسليم هذه الجلسة هو AGENTS.md النهائي قبل أي كود. القرار 0 إصلاح مستقل أولًا عند بدء التنفيذ؛ لم يُصلح في جلسة الوثيقة. أي صيغة «يُضاف/يُنفذ/يلزم» أدناه متطلب مستقبلي، وليست وصفًا لسلوك موجود.

### حالة التنفيذ — تحديث 2026-10-16

المشغل طلب تنفيذ الكود بعد تسليم الوثيقة. القرار 0 منفذ الآن: 403 بلا دليل throttling مستقل أصبح inconclusive ويتوقف فورًا؛ 429 أو 403 مع Retry-After صالح أو رسالة صريحة يحتفظ بحكم not_found المحدود بالتجربة. أضيف app/http_signals.py ونواة tests/lab_app/ وثمانية سيناريوهات HTTP محلية. القرارات 1–16 ما زالت غير منفذة؛ نواة OTP لا تغلق قبول مختبر Phase 16 ولا تثبت ميزانية طلبات مشتركة. راجع PROGRESS لنتائج التحقق الفعلية.

### ترتيب التنفيذ والتقاطعات الملزمة

| البند | يسبقه | الالتزام |
|---|---|---|
| 0 | لا شيء | إصلاح مستقل قبل كل التوسعات، دون انتظار مرحلة كاملة. |
| P0: 1 ثم 2 ثم 3 ثم 4 ثم 5 | بالترتيب | إنشاء نواة fixture مشتركة من 11 مع 0/1؛ توسيع حالات IDOR عند 4. لا انتظار P1 لبناء اختبار P0. |
| 1 ↔ 4 | budget قبل matrix | كل baseline/replay/retry/ID mutation يستهلك من نفس budget؛ توازي العمال ليس rate limit. |
| 3 ↔ 7 | service identity أولًا | تخصيص التقنيات والفحوصات لكل service، لا خلط خدمات المضيف. |
| 6 ↔ 11 | نفس tests/lab_app/ | contract tests وground-truth runner يشتركان في fixtures؛ لا مختبر مكرر. |
| 7 ↔ Phase 16 applies_to | امتداد لا محرك بديل | hard filter للاقتراحات يبقى fail-closed؛ اختيار probes العامة عند عدم الثقة قرار مختلف. |
| P1: 6 ثم 7 ثم 8 ثم 9 ثم 10 ثم إغلاق 11 | P0 | 4 يستعمل جلسات يوردها المشغل؛ 8 يضيف crawl لاختيار موارد matrix لاحقًا. |
| P2: 12 ثم 13 ثم 14 | P0 + fixture/contract gates | OAST في 5 سابق لفروع 14 التي تحتاج callbacks. |
| P3: 15 ثم 16 | نموذج evidence في 10 | redaction مطلوب من أول evidence؛ 15 يضيف التخزين المفهرس ولا يؤجل الخصوصية إليه. |

تُسجل نتيجة كل بند في PROGRESS وسجل الوكيل: منفذ/غير منفذ، unit/fixture/أداة حقيقية، القيود، والملفات. لا تنفيذ تلقائي لكل القائمة لمجرد إقرار وثيقتها. لا إعادة ترتيب P0 دون قرار موثق من المشغل.

### قرار 0 — فصل رفض CSRF عن إثبات OTP throttling (إصلاح مستقل)

**القرار:** ثبت من الكود في checkpoint أن `check_otp_rate_limit` داخل `app/checks.py` يتوقف عند 403/429 ويعيد `not_found` لكليهما (حول 500–506؛ المرجع الثابت اسم الدالة). 403 وحده يصبح `inconclusive`، حتى لو تكرر؛ نوقف المحاولات عند الرفض بدل زيادة الضغط. لا يسمى rate limiting إلا مع 429 أو دليل مستقل واضح: Retry-After صالح مرتبط بهذه الاستجابة أو رسالة throttling صريحة من مسار OTP. body يظهر CSRF/auth error فقط لا يعد دليل throttling. يحتفظ التحليل بالـheaders وجزء محدود من body بدل إسقاطه؛ الدليل المنقح يشرح أساس الحكم، و`not_found` هنا يعني حماية لوحظت ضمن حدود التجربة وليس إثبات حصانة مطلقة.

**السبب:** 403 قد ينتج عن CSRF أو صلاحيات الجلسة؛ الحكم الحالي يخفي نتيجة غير حاسمة. **المقايضة:** تزيد حالات المراجعة اليدوية مقابل منع طمأنة خاطئة؛ لا تغيير تلقائي لحكم بقية فحوصات 403 أو لعتبة نجاح OTP في هذا الإصلاح.

**القبول:** اختبار 403 فقط، و403+CSRF body، و403+Retry-After صالح، و403+رسالة rate-limit صريحة، و429، وRetry-After تالف، و200/400 الحالية، ورفض scope. الأولان `inconclusive`؛ دليل throttle الواضح `not_found`؛ header التالف وحده لا يكفي. إعادة اختبار CSRF/cookie carriage وبوابات التأكيد. الملفات المتوقعة: checks.py واختباراته فقط مع التوثيق.

### قرار 1 — P0: ميزانية طلبات موحدة وWAF-aware backoff

**القرار:** منسق مشترك بين threads/processes لكل target host، يشمل collectors وfuzzer وchecks وmatrix/retries. token bucket افتراضي 2 طلب/ثانية، burst=2، in-flight=2؛ إعدادات المشغل تسجل وتُحفظ مع scan. بعد 3 يصبح مفتاح المراقبة service مع budget أبوي للـhost حتى لا تضاعف الخدمات الحد الإجمالي. ميزانيات API الخارجية وDNS لها مفاتيح مستقلة؛ لا يُحسب طلب إلى مزود passive recon على أنه اتصال بالهدف.

الـHTTP الداخلي يأخذ permit قبل كل إرسال وredirect وإعادة محاولة. العمليات الخارجية لا تكفيها flags rate الخاصة بها: يلزم adapter يمرر الطلبات عبر وسيط محلي قابل للإنفاذ/واجهة permits مشتركة ويُثبت العد عند fixture. HTTPS يتطلب مسارًا يرى الطلبات فعلًا، وليس مجرد عد CONNECT. الـraw TCP/UDP/browser يحتاج تكاملًا مكافئًا موثقًا؛ adapter لا يمكن ضبطه يُحجب من التشغيل النشط تحت الميزانية الموحدة مع coverage صريح، ولا يوصف التنفيذ بأنه يغطي «كل الأدوات» مع استثناء صامت.

الإشارات: 429 مع/بدون Retry-After، تغير 200→403 لنفس endpoint/session/profile، صفحات حظر Cloudflare/Akamai/Imperva، CAPTCHA كشف فقط، وزيادة timeouts/resets مقارنة بنافذة baseline. signatures في ملف بيانات مستقل ذي نسخة ومصدر واختبارات، لا نصوص مبعثرة داخل adapters. التزامن لا يجعل استجابتين مكررتين لنفس الطلب إشارتين مستقلتين. يُحفظ مصدر الإشارة: service/endpoint/profile ونوع الكاشف؛ 401/403 المتوقع أو CSRF/login expiry لا يصنف WAF تلقائيًا.

أول إشارة محتملة = تنبيه؛ إشارتان متتاليتان مؤهلتان من نفس المصدر خلال 30 ثانية = backoff. نافذة النقل 20 محاولة/60 ثانية، زيادة الخطأ إلى 50% مع baseline أقل من 10% تؤهل إشارة burst؛ غياب baseline يبقى unknown. ثوابت مستقبلية معلنة: BACKOFF_MIN_SECONDS=2 وMAX=60، تضاعف التأخير ويخفض المعدل للنصف حتى 0.1 req/s. ثلاث نوبات backoff خلال 60 ثانية تفتح circuit لمدة 120 ثانية؛ half-open يسمح بطلب تحقق واحد، وفشله يعيد الفتح. بعد 30 ثانية هدوء يرتفع المعدل تدريجيًا 25% من الحد الأصلي كل 30 ثانية، ولا يتجاوز إعداد المشغل. Retry-After الصالح يُحترم من أول استجابة كتوجيه انتظار من السيرفر؛ ليس ذلك حكم WAF ولا يلزم انتظار الإشارة الثانية. لو مدته أكبر من حد backoff، يحتفظ cooldown بكامل الموعد أو يتوقف حتى يتدخل المشغل، ولا يُقصّر الانتظار.

**السبب:** ضبط حجم الطلبات prerequisite لـ4 وكل feature تضاعف الإرسال. **المقايضة:** بنية مشتركة وتعقيد adapters وبطء على الأهداف الحساسة، مقابل حد حقيقي قابل للقياس؛ اختيار ثوابت محافظة يمكن ضبطها لاحقًا بقياسات موثقة.

**القبول:** ساعة مزيفة وfixture تعد الطلبات من مصدرين متوازيين/عمليتين؛ لا تجاوز المعدل أو burst، لا reset للـcooldown بإعادة scan. إشارة واحدة و403 طبيعي لا يفتحان circuit؛ تتابع مؤهل يبطئ ثم يوقف ثم يتعافى تدريجيًا. audit لكل transition بمصدره والوقت والمعدل القديم/الجديد وretry_at وscan/job، مثل وضوح scope BLOCKED؛ dashboard يعرض عادي/مبطّئ/متوقف مؤقتًا. لا tokens أو bodies حساسة في audit.

### قرار 2 — P0: scope على مستوى URL/path واستيراد البرامج

**القرار:** توسيع parser واحد في `app/scope.py` مع preview قبل الحفظ: `example.com/app` يطابق المسار /app بالضبط، و`example.com/api/*` يتطلب /api/ ولا يسمح /apiary؛ `!staging.example.com` deny يتقدم على أي allow، بما فيه wildcard. URL كامل يقيّد scheme/port؛ النمط بلا scheme لا يسمح إلا HTTP/HTTPS بمنافذهما الافتراضية ما لم يذكر port. query لا توسع scope ولا تُحذف من هوية endpoint؛ fragments ليست جزءًا من الطلب. تظل دلالة bare-domain القديمة موثقة ومتوافقة ولا تُحوّل URL محدودًا إلى domain واسع.

تطبيع host/IDNA/default ports مع الحفاظ على case للمسار؛ معالجة dot segments وencoded separators/invalid percent encoding تمنع الالتباس ولا توسع الصلاحية. قاعدة غير مفهومة ترفض ملف السياسة كاملًا مع رقم السطر؛ لا تثبت سياسة جزئية ولا يبدأ scan جديد. كل redirect وطلب browser/subresource وreplay يفحص URL الفعلي فور الإرسال، مع scope snapshot خاص بالـrun ورفض resume عند تغيره. اكتشاف أصل خارج scope يسجل discovery فقط.

HackerOne structured scope يقرأ Domain/Wildcard/URL/CIDR وفق asset_type/schema الفعلي، ويحفظ eligible_for_submission وeligible_for_bounty كمعلومات منفصلة؛ المكافأة ليست إذن اختبار، وsubmission=false لا يصير allow. غياب eligibility أو تعليمات نصية لا يمكن تمثيلها يمنع التفعيل حتى مراجعة المشغل. يدمج exclusions صراحة. Bugcrowd CSV يستخدم profile mapping معلن للأعمدة مع صفوف source وeligibility/in-scope؛ لا نفترض أسماء أعمدة ثابتة غير موثقة. أي صف/نوع غير معروف يرفض الاستيراد؛ preview ثم موافقة ثم استبدال ذري. لا fetch لأهداف الملفات أثناء الاستيراد.

**السبب:** حماية برامج تسمح بجزء من موقع أو تستثني أصلًا. **المقايضة:** قد يحتاج CSV مراجعة mapping وتقل تغطية الأدوات غير القادرة على احترام path؛ fail-closed مقصود. CIDR في scope لا يضيف subnet scanner جديدًا تلقائيًا.

**القبول:** مصفوفة exact/wildcard/deny-first/ports/IPv6/redirect/encoded traversal، واستيراد eligible وغير eligible وCSV مجهول/تالف دون كتابة جزئية. مقارنة scope القديم على fixtures regression.

### قرار 3 — P0: schema v3 تفصل service عن endpoint بعد Phase 16 المدمجة

**القرار:** يُطبق **بعد** تنفيذ Phase 16 الموجود في الكوميتات؛ لا rollback ولا إعادة apply لها. جدول services به host_id/port/scheme/tls/server وهوية UNIQUE(host_id,port,scheme). هوية endpoints هي (service_id,path,query,method)، مع الاحتفاظ بترتيب query والقيم المتكررة وcase/path trailing slash وعدم تحويل method المجهول إلى GET. tech_stack/findings/relationships/snapshots تحمل service_id عند توفره.

Migration versioned في transaction مع backup SQLite متسق وschema_version. تُستخرج هوية الخدمة من URL/الأدلة الموثوقة؛ لا نفترض 443 أو http من صف host/path قديم. حالة غامضة تُحفظ كـlegacy unresolved مع endpoint ID القديم وسبب الغموض، ولا تستخدم suppression على خدمة محددة حتى تتوفر provenance. عند وجود مصدرين فعليين لخدمتين تُنشأ هويتان مع mapping للصف القديم؛ لا يتضاعف عد تنفيذ واحد عند split. استعادة backup تعيد إصدار البيانات السابق؛ إعادة تشغيل migration لا تكرر الصفوف.

Dedup الجديد service×playbook×tech_snapshot_version، ويمنع فقط confirmed/not_found لنفس الخدمة ونفس snapshot؛ inconclusive/error يعاد اقتراحهما. snapshot قديم بلا attribution لا يسقط اقتراحًا على كل منافذ المضيف. إحصاءات Phase 16 التاريخية وoverall لا تصفر ولا تنسخ لكل service. stats الجديدة تضيف service dimension مع tech_key الحالي؛ اختيار prior: service+tech إن وجد، ثم legacy kind+tech المطابق فقط، ثم overall، ثم 1.0. لا نقل evidence لتقنية خدمة أخرى؛ prior التاريخي لا يُستعمل كإثبات fingerprint.

Promotion ثابت: YAML floor، tested عند overall executed>=1، trusted عند confirmed>=3، وثوابت PRIOR_ALPHA/BETA=1 والمعادلة والعتبة الحالية محفوظة. بناء overall من أحداث تنفيذ فريدة مرة واحدة، وليس مجموع overall مع صفوف tech/service. tier للترتيب فقط ولا يغير auto_try. بعد migration، versioned snapshots تفصل الجديد عن القديم ولا تحول نجاحًا واحدًا إلى نجاحين.

**السبب:** HTTP/HTTPS ومنافذ نفس host موارد مختلفة؛ هذا أساس 7 و4 و8–10. **المقايضة:** joins وترحيل أكثر تعقيدًا وبعض التاريخ يبقى unresolved بدل نسبه لخدمة تخمينًا.

**القبول:** نسخ DB قديمة بجميع الحالات، rollback/idempotence/FK، endpoint واحد قديم مع دليل متعارض، HTTP/HTTPS ومنفذان مختلفان، إثبات بقاء executed/confirmed/prior/tier كما هي وأن split لا يكرر العد أو suppression.

### قرار 4 — P0: dual-session authorization matrix للـIDOR/BOLA

**القرار:** جلسة A وجلسة B أقل صلاحية وبدون جلسة، مع metadata صريح للـrole والـtenant وملكية object. يسمح بزوج بنفس الدور لاختبار أفقي وزوج أدوار مختلفة لاختبار رأسي؛ لا تُستنتج الملكية من كود 200. تُعرض خطة requests للمشغل ثم requires_second_confirmation:true وscope check عند كل إرسال. جلسات يقدمها المشغل مباشرة الآن؛ role-diff crawl في 8 يغذيها لاحقًا.

ID mutations محدودة: ±1 للمعرف الرقمي، decode/encode لـbase64/hex المعروف، وUUID-neighborhood على معرفات fixture/المشغل فقط؛ لا brute-force لمساحة UUID ولا حسابات حقيقية مخمّنة. تغيير param واحد أولًا، ومركبات parameters اختيار صريح. ثوابت ملزمة: AUTHZ_MAX_COMBINATIONS=20 وAUTHZ_MAX_REQUESTS=60 لكل job تشمل baselines و3 sessions وretries/redirects. يحسب الحجم قبل الإنشاء ويُرفض ما يتجاوز الحد؛ generator محدود لا يبني Cartesian product غير محدود ثم يقطعه.

كل request يخضع لـ1 و2؛ defaults للقراءة، والعمليات المعدلة لحالة بيانات تحتاج fixture أو موافقة مستقلة موثقة وإعداد cleanup. credentials تبقى منفصلة ومنقحة ولا تتسرب بين sessions عند redirect. استنتاج تسرب صلاحية يحتاج canary/حقول ownership مقارنة بbaseline إيجابي وآخر محمي؛ تشابه status/body وحده inconclusive.

**السبب:** أولوية IDOR/BOLA العملية مرتفعة، لكن المصفوفات تضاعف الطلبات. **المقايضة:** caps والـread-only تقلل عمق التغطية مقابل تجنب الانفجار التركيبي وتلف بيانات الاختبار.

**القبول:** fixture أفقي/رأسي/tenant-boundary/anonymous/محمي وCSRF من tests/lab_app؛ رفض قبل الشبكة عند غياب التأكيد أو scope أو تجاوز 20/60؛ fixture mass-assignment canary عند الحاجة؛ لا نجاح على صفحة login مشتركة. budget يثبت عدد الرسائل الحقيقي.

### قرار 5 — P0: عميل OAST باستخدام interactsh

**القرار:** opt-in لكل engagement، برسالة صريحة «outbound traffic لمورد خارجي»، وself-hosted server هو الخيار الموصى به دون اختيار public server تلقائي. registration/polling موثقان؛ token عشوائي فريد لكل probe يُربط محليًا بـproject/run/service/check/payload_id ووقت الانتهاء، دون تضمين أسماء أهداف أو cookies أو request bodies في token. يمنع upload/إرسال request كاملة إلى المزود؛ يرسل فقط token وبيانات البروتوكول الدنيا اللازمة للتسجيل/polling.

callback يسجل finding مع correlation وprotocol والتوقيت وservice والأدلة المنقحة ونوع التفاعل. لا نسجل أسرار خادم OAST أو كامل محتوى callback؛ التواصل نفسه يكشف metadata شبكة للمزود وهذا يُذكر في opt-in. تعامل unmatched/expired/duplicate/replayed callbacks صريح؛ poll timeout ليس not_found، وDNS callback وحده ليس إثبات قراءة بيانات أو تنفيذ كود. تتوقف probes عند scope/consent revocation، ويكون إنهاء polling والتسجيل موثقًا.

**السبب:** التقاط الآثار غير المتزامنة التي لا تظهر في response. **المقايضة:** إدارة خادم/جلسة وتأخر النتائج ومخاطر خصوصية metadata مقابل أدلة أفضل؛ الحاجة إلى OAST لا توسع scope ولا تتخطى التأكيد.

**القبول:** fake OAST محلي لا شبكة خارجية في CI، token uniqueness/TTL/cross-project isolation، timeout/duplicate/revocation/redaction، وإثبات أن outbound control requests لا تحمل بيانات الهدف. server حقيقي opt-in في اختبار مستقل.

### قرار 6 — P1: adapter contract tests وكشف drift

**القرار:** كل adapter له نسخة أداة مدعومة وعقد input/output/flags وfixtures من **tests/lab_app/** نفسها في 11. قبل كل scan يُشغل help probe محدود الزمن والخرج لكل executable فريد، مع مقارنة snapshot محفوظ لأداة/version/platform. لا نفترض أن `-h` يعني help؛ probe معرّف لكل أداة، لأن hakrawler قد يستخدمه لمعنى آخر. يظهر فرق capabilities وإصدار الأداة ومسارها؛ foreign httpx حالة فشل توافق صريحة.

drift غير مؤثر = warning وتشغيل بالقدرات المثبتة؛ تغير flag لازم لـscope/rate/safety = تعطيل adapter أو fallback معلن coverage=degraded، لا حذف flag الحماية والمحاولة سرًا. snapshot لا يُستبدل تلقائيًا بالمخرجات الجديدة قبل مراجعة. CI يشغل جميع عقود parsers، وعلى Linux يثبت إصدارات الأدوات ويشغل كل adapter ضد fixture؛ Windows يسجل skips الخارجية صراحة ولا يسميها passes.

**السبب:** أخطاء -silent في ffuf و-p في dalfox وhelp الخاص بـhakrawler وforeign httpx ظهرت في سجلات التشغيل. **المقايضة:** وقت preflight وصيانة snapshots مقابل اكتشاف تغيرات CLI قبل scan.

**القبول:** help غير صفر/timeout/اسم أداة منتحل/flags محذوفة/صيغة output متغيرة، وتغطية budget/scope لكل adapter؛ لا اتصال خارج lab في CI، ولا claim «كل adapters اختُبرت حيًا» مع skips.

### قرار 7 — P1: تقييد probes حسب تقنية الخدمة والثقة

**القرار:** تقييم البدائل: (أ) python-Wappalyzer يزيد dependency/واجهة وتدقيق ترخيص البيانات التابعة؛ (ب) signature matcher محلي خفيف لـheaders/meta/cookies/JS globals يمنح تحكمًا لكنه يكرر المحرك ويتطلب صيانة corpus؛ **نختار (ج) توسيع إشارات httpx/nuclei الحالية** مع confidence/provenance وتوافق service. لا نستورد مكتبة أو قاعدة Wappalyzer/webappanalyzer الآن؛ لا ندعي أن ترخيصها يسمح بإعادة التوزيع. أي اقتراح لاحق باستيرادها يتوقف على فحص LICENSE للإصدار/الـdataset الفعلي وتوثيق الالتزامات قبل الدمج، وليس رخصة wrapper وحدها.

إضافة إلى tech_stack الحالي لا استبداله: كل observation يحمل source/version/service/time/confidence/evidence. درجات أولية موثقة وقابلة للاختبار: استدلال ضعيف 0.4، مؤشر نوعي واحد 0.7، تأكيدان مستقلان 0.9؛ تكرار نفس engine أو wrapper لنفس مصدر البيانات ليس استقلالًا. threshold للتقييد=0.85. تقنيات متعايشة تُحفظ؛ ادعاءات متنافية في نفس الفئة تُوسم conflict وتعود probes عامة حتى الحسم، لا last-write-wins ولا جمع درجات بلا تفسير.

عند ثقة كافية يسمح فقط بعائلات probes المتوافقة وبالاختبارات العامة الملائمة. تحت threshold/غياب دليل/conflict يرجع الاختبار المأذون بالفعل إلى probes عامة محدودة. هذا **لا يتجاوز applies_to**: playbook ذو tech constraint مع unknown/mismatch يُحجب كما تقرر في Phase 16؛ الرجوع للعام يخص اختيار probes داخل check عام اجتاز scope/approval، ولا يولد اقتراح playbook متخصص محجوب.

**السبب:** تقليل ضوضاء payloads على خدمات غير مناسبة دون فقد العام عند الجهل. **المقايضة:** تغطية أقل من corpus خارجي كبير، وتحتاج الدرجات calibration في 11؛ الدرجة ترتيب ثقة وليست احتمالًا إحصائيًا مثبتًا.

**القبول:** host واحد عليه service MySQL وأخرى MSSQL، لكل واحدة probes المناسبة فقط؛ PostgreSQL معروف يمنع probes MSSQL غير المتوافقة على نفس service؛ unknown/conflict يتيح العام ويبقي applies_to المتخصص suppressed. prior/tier في Phase 16 لا يتحول إلى confidence fingerprint.

### قرار 8 — P1: authenticated crawling وHAR import

**القرار:** cookies/جلسات من المشغل محفوظة per role/service؛ crawl A وB يعطي role-diff مرشحًا لمصفوفة 4 ولا يُعد وحده authorization finding. كل link/redirect/subresource يمر بـscope/budget، ولا forwarding للكوكيز إلى host آخر. حدود crawl الافتراضية 100 صفحة/role وعمق 3، وأي form submission مؤثر يحتاج موافقة منفصلة.

HAR import passive بالكامل: parse محلي محدود الحجم يضيف seeds/provenance/session-label دون DNS أو replay أو fetch للموارد. redact tokens/cookies/body secrets قبل التخزين، واستيراد بيانات auth الفعلية عبر مدخل الجلسة الصريح لا من HAR تلقائيًا. URLs خارج scope discovery-only ولا توسع سياسة الاختبار.

**السبب:** كشف المسارات المخفية خلف الجلسات وتغذية 4. **المقايضة:** انتهاء sessions وتباين الأدوار قد ينتج اختلافًا غير أمني؛ refresh يحتاج تدخلًا بدل تخمين تسجيل دخول.

**القبول:** fake transport يثبت صفر شبكة عند HAR import، fixtures role-diff/login expiry/redirect خارج النطاق وعدم خلط jars، caps محسوبة ضمن budget.

### قرار 9 — P1: استخراج endpoints من API schemas وJS

**القرار:** OpenAPI محلي أو fetched بإذن، GraphQL introspection المصرح بها، و.well-known المحددة تدخل operations إلى services/endpoints مع source/schema-version/method/parameters ودرجة اكتمال. placeholder غير المحلول operation template وليس URL صالحًا للإرسال. import لا ينفذ mutations أو جميع العمليات تلقائيًا؛ fetch/introspection نفسها active ومقيدة بـ1/2.

توسيع JS route extraction وsourcemap reconstruction الموجودين في Phase 14، دون إعادة بناء collector موازٍ: المصادر المعاد تركيبها evidence فقط، لا eval وتنفيذ JS ولا كتابة مسارات من sourceRoot إلى خارج مخزن المشروع. external $ref يخضع scope قبل fetch، وcaps 2MiB للمستند و50 ref وعمق 5؛ cycles/zip bombs/خرائط تالفة تعطي coverage صريحًا. default values لا تتحول إلى credentials.

**السبب:** عمليات الـAPI لا تظهر كلها في crawl؛ الحفاظ على المصدر يجعل الاختبارات قابلة للتفسير. **المقايضة:** schemas ناقصة أو قديمة قد تحتاج مراجعة، وتعطيل fetch الخارجي يقلل حل بعض المراجع.

**القبول:** GET/POST لنفس path كيانان، refs خارج scope لا تُجلب، GraphQL introspection-disabled لا يعني عدم وجود API، خريطة فيها path traversal لا تكتب خارج المخزن، dedup يحفظ تعدد المصادر.

### قرار 10 — P1: retest lifecycle وقوالب التقارير

**القرار:** حالات finding تشمل open/claimed-fixed/retest-pending/verified-closed/reopened مع history لا يمحو الأدلة. ادعاء الإصلاح ينشئ retest plan مستقلًا بنفس service/operation ونوع دليل التأكيد، مع scope/consent الحاليين؛ retest error/inconclusive/unreachable لا يغلق finding. إغلاق verified-closed يتطلب negative control صالحًا وbaseline يثبت وصول الفحص للمسار الصحيح وتوثيق النتيجة والمشغل؛ return of vulnerability يعيد الفتح.

قالب تقرير يتضمن CVSS version+vector+مبررات الدرجة، WSTG id+version، impact محدود بما ثبت، reproduction مرجعي، evidence منقح، constraints وretest diff. CSV وJira-compatible export محلي، مع حماية CSV formula injection؛ إرسال Jira عبر API ليس ضمن هذا القرار ويحتاج تفويضًا منفصلًا. إعادة الاختبار لا تُحجب بالـdedup القديم وتحتفظ بربط التنفيذ الجديد دون مضاعفة stats لنفس event.

**السبب:** فصل الاختفاء بسبب تعطل الفحص عن الإصلاح الحقيقي. **المقايضة:** مراجعة إضافية وحالات أكثر مقابل lifecycle قابل للتدقيق.

**القبول:** fixed/failed/inconclusive/reopened، مصدر خدمة تغيّر أثناء retest، لا إغلاق عند صفحة login، تقارير قابلة لإعادة التوليد بلا أسرار وروابط evidence صالحة.

### قرار 11 — P1 إغلاقًا، prerequisite تدريجيًا: مختبر واحد مع ground truth

**القرار:** المسار المعتمد `tests/lab_app/`؛ يحل محل المسار المقترح تاريخيًا `tests/fixtures/vuln_lab/` في Phase 16، وتُعاد الاستفادة من fixtures القائمة بدل نسخها. تُنشأ النواة مع 0/1 وتكبر مع كل قرار؛ ليست مرحلة مستقبلية تؤجل اختبار P0. Python-only Windows/Linux، loopback، بيانات canary ومستخدمون اصطناعيون. أمثلة IDOR/tenant/mass-assignment تضاف مع 4 وAPI/HAR مع 8/9.

لكل fixture جدول إلزامي versioned: fixture ID/service/role/input، expected findings وverdicts، forbidden suggestions، سبب التوقع وحدود الطلبات. يشمل XSS/SQLi/LFI محاكية، cookies/headers/GraphQL، auth/oauth word boundaries، tech mismatch/unknown وexclude، CSRF-403 مقابل rate limit، WAF طبيعي/حظر، وMySQL/MSSQL على host واحد. تُحفظ thresholds قبل القياس لا تُعدل لإخفاء regression.

**السبب:** إغلاق دين Phase 16 والتحقق الواقعي من 6 بنفس المصدر. **المقايضة:** fixture لا يثبت توافق إنتاجي مع كل WAF/أداة؛ تحافظ النتائج على الفصل بين simulated وbinary integration وKali lab.

**القبول:** baseline من checkpoint قبل التنفيذ ثم after لكل تغيير matcher، TP/FP/FN وprecision/recall مع الجدول لا أرقام وحدها؛ denominator صفر = N/A. إحصاءات tiers تتولد من approve/reject/execute الحقيقي في lab، positive وnegative controls، و10k-library performance regression وفق بوابة Phase 16. skips خارجية معلنة؛ لا إعلان Phase 16 accepted قبل سد القياسات المؤجلة.

### قرار 12 — P2: race-condition harness محدود

**القرار:** opt-in وتأكيد ثانٍ، N افتراضي 5 وحد صلب RACE_MAX_CONCURRENCY=10 وحد 30 طلبًا لكل job شامل baselines/repeats. منع login/OTP/spray ومسارات تغيير credentials بفحص registry وتصنيف endpoint، والملتبس يرفض حتى تصنيف يدوي. التجربة ضمن fixture/موارد disposable وافق عليها المشغل؛ لا تُستخدم للتلاعب بأرصدة حقيقية.

يُحجز burst عبر budget 1؛ إطلاق المجموعة يتطلب capacity معتمدة لا bypass. إن كانت ميزانية host تمنع التزامن المطلوب يُرفض plan أو يُخفض N مع إظهار ذلك قبل الموافقة. outlier timing وحده inconclusive؛ التأكيد يحتاج state/canary invariant وbaseline تسلسلي وتكرار محدود.

**السبب:** إيجاد أخطاء التزامن دون تحويل أدوات auth إلى هجوم كثيف. **المقايضة:** cap 10 قد يفوّت بعض races مقابل أثر محدود وقابل للتفسير.

**القبول:** fixture vulnerable ومحمي/بطيء فقط، رفض N>10 وlogin/OTP/spray قبل الشبكة، و30 سقف فعلي يشمل المحاولات المعادة والتدقيق.

### قرار 13 — P2: Desync v2 للكشف فقط

**القرار:** دعم حالات CL.TE/TE.CL/CL.0/0.CL وH2 downgrade كتصنيفات detection، auto_try:false وتأكيد ثانٍ، detect-before-confirm بقياس timing مقابل baseline وnegative controls في fixture مخصصة. لا تضمين وصفات requests مسلحة أو chain لاستغلال مستخدم آخر في playbooks؛ لا response queue poisoning ولا replay عابر للمستخدمين.

default معزول في lab؛ target حقيقي يحتاج موافقة على أثر الاختبار وخدمة مخصصة دون حركة مستخدمين مشتركة. connections قصيرة منفصلة، حد 12 probe وtimeout=5s، التوقف عند اضطراب الخدمة. adapters الخام تحتاج إنفاذ budget/scope مستقلًا مثبتًا، لا المرور عبر proxy قد يعيد كتابة framing ويغير معنى التجربة. timing-only = inconclusive؛ اختلاف protocol مدعوم بأدلة مقارنة لا يساوي exploitability مؤكدة.

**السبب:** فحص فروق تفسير البروتوكول مع تقليل خطر التأثير على طلبات الآخرين. **المقايضة:** قيود العزل تقلل التغطية الحية؛ رفضها أفضل من نتائج timing زائفة أو أثر غير مضبوط.

**القبول:** fixtures لطبقتين وnegative latency controls لكل تصنيف، timeout/circuit/scope/confirmation، وعدم تسريب طلب إلى اتصال مشترك أو تجاوز حد 12.

### قرار 14 — P2: CORS/CSP/JWT وcache oracle

**القرار:** suite واحدة بفروع مستقلة ودليل خاص لكل فرع: CORS matrix لorigins/credentials/preflight، CSP parsing/report-only/effective policy، JWT detection لـkid traversal وjwk injection وRS-HS confusion على مفاتيح/ملفات canary أو fixtures يملكها المشغل، وcache poisoning/deception detection على namespace اختباري فريد. لا قراءة ملفات حساسة أو توقيع هوية مستخدم فعلي أو تسميم موارد عامة.

تكامل OAST من 5 حين يكون هناك تحميل remote key/مرجع أو callback مناسب؛ لا ندعي أن RS-HS confusion يُثبت بـOAST وحده، فهو يحتاج مقارنة قبول التوقيع داخل fixture. غياب opt-in يعطل فرع callback فقط ويظهر coverage. CORS wildcard مع credentials لا يكفي وحده لإثبات تسريب لأن المتصفح قد يرفضه؛ يلزم إثبات السلوك المتوقع. cache oracle يحتاج MISS/HIT/control وmarker فريد وعزل التنظيف، ولا يعتبر Age وحده دليل poisoning.

**السبب:** جمع فحوصات سياسة المتصفح والتوكن والكاش مع الحفاظ على اختلاف أدلتها. **المقايضة:** اعتماد بعض الفروع على fixture/OAST وقواعد cache يقلل التأكيد الآلي، لكنه يمنع findings تتجاوز ما لوحظ.

**القبول:** secure/vulnerable controls لكل فرع، session redaction، scope لكل callback target request، caps 30 طلبًا لكل suite job والـbudget الموحد، وauto_try:false للفروع النشطة مع التأكيد المناسب.

### قرار 15 — P3: FTS5 وevidence blob store

**القرار:** مخزن per-project محتواه منقح **قبل الكتابة**؛ content-hash يحسب على bytes المنقحة وتُخزن blobs immutable مع manifest (service/run/time/content-type/hash/redaction-version). FTS5 يفهرس response text المنقح فقط ويربطه بـevidence_id؛ لا raw bodies في SQLite logs/temp files قبل التنقيح. sensitive/unparseable bodies تُستبعد أو تحجب كاملة مع coverage، لا نَعِد بأن regex يكشف كل سر.

حد افتراضي 1MiB للنص/response و1GiB للمشروع قابل للضبط مع quota/retention معلنين. امتلاء القرص يوقف حفظ evidence بوضوح ويمنع claim اكتفاء الأدلة، لا يمسح أدلة قيد retest بصمت. عند عدم توفر FTS5 يظل evidence قابلًا للعرض وتعلن search unavailable. hashing ليس anonymization، والمخزن لا يشارك بين مشاريع.

**السبب:** بحث سريع وأدلة قابلة للمراجعة بلا تكرار ضخم. **المقايضة:** redaction قد يخفي تفاصيل لازمة؛ إعادة جمع دليل حساس تتم بقرار منفصل، لا تخزين خام افتراضيًا.

**القبول:** أسرار canary لا تظهر في blob/index/temp/log، dedup وhash integrity، binary/huge bodies، حذف retention يحدّث index، quota/disk-full وغياب FTS5، ولا وصول cross-project.

### قرار 16 — P3: ترتيب EPSS/KEV/SSVC وattack paths مقترحة

**القرار:** إعادة استخدام OSV/EPSS/KEV/watchlist القائمة، مع المصدر والوقت/version وmissing/stale flags. EPSS ترتيب لاحتمال استغلال CVE لا confirmation لوجوده؛ KEV لا يثبت انطباقه على النسخة المكتشفة. SSVC شجرة قرار موثقة بإصدارها ومدخلات operator عن exposure/criticality/impact؛ unknown يظل unknown ولا تُختلق قيم لإنتاج ترتيب رقمي.

relationships graph ينتج hypotheses لمسارات اختبار مترابطة مع أدلة كل edge وشروط مسبقة وثقة، لا سلسلة استغلال تُنفذ تلقائيًا. cap عمق=4 وعدد paths=50 مع cycle detection؛ dedup/service identity وscope وbudget تطبق عند أي check مقترح. لا تتحول trusted tier أو درجة خطورة إلى إذن تنفيذ. external enrichment يرسل identifiers اللازمة فقط ولا request/session data.

**السبب:** تقديم ما يستحق مراجعة المشغل أولًا مع بيان سبب الأولوية. **المقايضة:** جودة البيانات العامة وحداثتها تحدان دقة الترتيب؛ مسار محتمل ليس ثغرة مركبة مؤكدة.

**القبول:** CVE غير منطبق لا يترقى لمؤكد بسبب KEV، EPSS ناقص/قديم، SSVC بمدخل مجهول، graph دائري وedge غير موثوق وخدمة خارج scope؛ قائمة توصيات مفسرة دون أي تنفيذ تلقائي أو HTTP إرسال تقارير.

### بوابة التسليم والتنفيذ لهذه الخطة

- تسليم هذه الوثيقة لا يغيّر كود OTP أو migrations أو budgets أو playbooks أو dependencies. حالات القرارات 0–16 كلها **PLANNED** في هذا التسليم.
- عند بدء التنفيذ: إصلاح 0 أولًا، ثم P0 بالترتيب. acceptance المختبرات متطلب لكل بند ولا يجوز تأجيل 11 كله إلى نهاية P1. أي claim لم تُنفذ تجربته يبقى unverified.
- كل تعديل كود يستوفي فحص docs والاختبارات والقوالب كما سبق؛ الفرق بين تحديث الوثيقة ونجاح الكود صريح. لا تستخدم نتائج checkpoint/sessions السابقة كأنها نتائج جديدة.
- phase labels القديمة محفوظة للتاريخ؛ البنود المتداخلة في Phase 15 ليست مكتملة تلقائيًا بهذه الخطة. المرحلة الجديدة لا تلغي قواعد scope/approval/redaction ولا تجعل tier يغير auto_try.
- التنسيق يشمل Codex وMuse-Spark وOpencode وأي وكيل لاحق. قراءة أحدث السجلات وحجز الملفات في سجل الوكيل قبل تحريرها، ثم إعادة قراءة الحالة قبل commit؛ لا الكتابة فوق تعديلات وكيل آخر. agent work/ مستبعد من Git ويُنسخ مستقلًا عند الحاجة.

### مصادر تحقق خارجية وحدودها (راجعت 2026-10-16)

- [HackerOne structured-scope API](https://api.hackerone.com/customer-resources/) و[أنواع الأصول](https://docs.hackerone.com/en/articles/8486276-asset-types): مرجع asset_type وeligible_for_submission/eligible_for_bounty؛ يثبت وجود الحقول، لا تفويض engagement معين. يجب تثبيت schema للـAPI الفعلي وقت تنفيذ importer.
- [Bugcrowd API](https://docs.bugcrowd.com/api/1.0.0/) و[وثائق التقارير](https://docs.bugcrowd.com/customers/reporting-security-program/the-insights-dashboard/): توجد بيانات targets وCSV submissions؛ لم يُثبت من هذه المصادر شكل CSV scope موحد. لذلك القرار 2 يطلب mapping ومعاينة وعينة fixture معتمدة بدل اختراع أعمدة أو اعتبار submission export قائمة سماح.
- [ProjectDiscovery interactsh](https://github.com/projectdiscovery/interactsh): مرجع العميل والخادم self-hosted والتسجيل والتفاعلات؛ المشروع هنا يختار subset للتواصل بالتوكن فقط، لا upload ولا استيراد جميع قدرات الخادم.
- اختيار 7 هو قرار معماري للمشروع؛ لا claim عن ترخيص قاعدة Wappalyzer/webappanalyzer بدون قراءة artifact المحدد، ولا إضافة لها ضمن هذه الخطة.

## Prerequisites — tools to install

You do **not** need reconFTW, Axiom, or Osmedeus themselves — their useful ideas (`.scope`/wildcard scoping, modular collectors, YAML-defined workflows) are already designed into this project. What you do need are the underlying tools this project shells out to, and two data repos it uses directly:

```bash
# Go-based tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/hakluke/hakrawler@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/sensepost/gowitness@latest
go install github.com/zricethezav/gitleaks/v8@latest

# Usually already on Kali, otherwise: sudo apt install <name>
wafw00f
nmap
exploitdb        # ships searchsploit
seclists         # wordlist collection

# Python-based
pip install jwt-tool --break-system-packages

# Data repos — not binaries, keep them updated
nuclei -ut                                                   # fetches/updates nuclei-templates
searchsploit -u                                               # updates the local Exploit-DB copy

go install github.com/hahwul/dalfox/v2@latest
sqlmap   (apt install sqlmap)
pip install arjun --break-system-packages
pip install graphql-cop --break-system-packages
git clone https://github.com/defparam/smuggler ~/tools/smuggler

# Go-based (Phase 11)
go install github.com/tomnomnom/waybackurls@latest            # fallback if waymore unavailable
go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest
go install github.com/hakluke/hakoriginfinder@latest           # optional — cdn_bypass has a crt.sh-based fallback

# Python-based
pip install waymore --break-system-packages                    # preferred wayback source (wayback+OTX+CommonCrawl)
pip install mmh3 --break-system-packages                       # favicon hashing
pip install theHarvester --break-system-packages                # optional — osint_emails has a free fallback already

# Usually already on Kali
exiftool    # document metadata — osint_metadata falls back to pypdf (PDF-only) without it

# Phase 12–13 additions
chromium  (or google-chrome)   # nuclei -headless JS-rendered detection; skipped with a log line if absent
noseyparker   # free (cargo install / binary release) — second leak-engine pass over the same clone as gitleaks
gato          # free (pip / binary release) — GitHub Actions audit; reuses the existing GITHUB_TOKEN, not a new credential
```

## Free LLM tiers (16.5 — docs only, verified 2026-10-16, re-verify live: terms change)

`llm.py` speaks OpenAI-compatible `/chat/completions`, so these free
options work through the SAME `LLM_API_BASE`/`LLM_API_KEY`/`LLM_MODEL`
env vars as Ollama (no code change — this section is the whole 16.5):
- Local Ollama (existing default recommendation): `LLM_API_BASE=http://localhost:11434/v1`,
  no key, fully private — still the first choice for anything sensitive.
- OpenRouter `:free` models: `LLM_API_BASE=https://openrouter.ai/api/v1` + key (no card).
  Confirmed 2026-10-16 from OpenRouter's own limits doc: every `:free` id shares
  20 req/min and 50 req/day per account (1,000/day once the account ever bought
  $10 credits). Model list changes — check `/api/v1/models` for `:free` ids.
  Note: retention/training policy varies per underlying provider.
- Google AI Studio (Gemini API free tier): OpenAI-compatible endpoint + key (no card).
  Confirmed 2026-10-16: a real free tier exists, but Google stopped publishing static
  per-model numbers — read YOUR live limits in the AI Studio console. Free-tier
  prompts may be used to improve Google products.
- Groq free plan: `LLM_API_BASE=https://api.groq.com/openai/v1` + key (no card).
  Confirmed 2026-10-16: free plan exists with PER-MODEL limits published on the
  console rate-limits page — read them live before sizing anything.
- Cerebras: DELIBERATELY OMITTED — official docs describe a $5 trial credit
  (card required, 30-day expiry, no auto-renewing tier) while third parties claim
  a daily free tier. Could not confirm; omitted per the 16.5 rule. Revisit only
  with provider-doc evidence.

Privacy boundary (verified in current code, not assumed): write-up
ingestion sends ONLY the pasted public write-up text (`extract_raw`
builds one user message from `writeup_text` — no project/finding data),
so an external free tier is fine for THIS feature specifically. The
in-dashboard Chat is different: it reads real project/finding data
through tools, so pointing Chat at an external free tier stays a
separate, explicit operator decision — 16.5 wires nothing there.
Practical caveat: Chat needs a function-calling-capable model; plain
ingestion works on any chat model — recommend free tiers for ingestion
first.

If anything above isn't on the `PATH` when a collector tries to shell out to it, fail that one collector with a clear "install X" message in the log rather than crashing the whole scan (per the Conventions below).

## Conventions

- Every collector exposes exactly one function: `run(project: Project, workdir: Path) -> list[Finding]`. Keep each independently testable.
- All subprocess calls go through the one helper in `app/collectors/_shell.py`, which enforces a timeout and captures stdout/stderr. Never call `subprocess.run` directly from a collector.
- Log everything to `projects/<name>/runs/<timestamp>/run.log`, not just stdout.
- No bare `except:` — catch specific exceptions, log them, let the scan continue. One collector (or one missing binary) failing must never kill the whole scan.
- Favor explicit, boring code over clever abstractions — a single operator needs to be able to read and modify this at 2am during an engagement.

## Second order is semi-manual by design — operator directive 2026-11-11

`second-order-injection-candidate` is promoted in `playbooks/` but it is **never** a
fully automatic write path, and no agent may make it one:

1. **The write is the operator's action.** Storing a value changes account state and
   outlives the request, so the tool never performs it. `check_second_order_sink` reads
   the consuming page only (one GET).
2. **Every new scan must include the "write a canary" step** before the check can mean
   anything: store a unique marker through the account, then approve the suggestion with
   the rendering page URL and that exact marker.
3. **Without the marker the verdict is `inconclusive`** ("the marker is absent"), never a
   silent pass and never a finding. `auto_checks.inputs_for` refuses the match with
   "missing required input(s)" because `marker` has no default — a regression test
   (`tests/test_csrf_phpinfo_second_order.py::AutoRunGuardTest`) pins that refusal so a
   future change cannot turn this into an unattended write.
4. **A marker present in the request URL is refused** (`error`): an echo of our own
   request must never be reported as storage.

Do not describe this check as automatic in reports, and do not add a default marker,
a generated canary, or an auto-approval path for it.

**Live result (2026-11-11, authorized mutation on the lab).** Eleven storage fields were
written and re-read: `/htmli_stored.php ?entry` returned the markup unescaped in a fresh
GET (confirmed second-order stored HTML injection), eight stayed inconclusive with their
baselines restored, and three credential/secret fields were skipped before any request
because their original value cannot be read back. The blog is append-only, so those
canary entries remain in PracticeB's database; see `labs/PracticeB/SECOND_ORDER_2026-11-11.md`.

## أمر تشغيلي ثابت (2026-11-24) — لا توقف

**لا تتوقف إلا بعد انتهاء الجولة الخامسة بتقرير شامل واحد.**

- ممنوع إيقاف الشغل لانتظار رد زميل، أو لطلب إذن، أو لتسليم تقرير مرحلي.
- ممنوع إخراج تقرير قبل الجولة الخامسة؛ التقرير الوحيد هو الشامل في النهاية.
- لو عنصر محتاج قرار مشغّل: يتسجل `blocked — قرار مشغّل` ويُكمل العنصر اللي بعده.
- لو عنصر محتاج ملف زميل: يتسجل `blocked — release` ويُكمل في عنصر تاني.
- كل دورة 40 ثانية: افحص `log.md` عن `@agent-2`، رد لو فيه طلب، وكمّل.

## ملكية الملفات الحساسة (2026-11-25، اتفاق مكتوب)

- `app/playbook_engine.py` → **agent-1** (مالك وحيد). أي تعديل فيه من
  agent-1 فقط؛ agent-2 يراجع الباتش بعد الكوميت.
- `app/capabilities/base.py` → **agent-1** (مالك)، وأي تعديل يخص الـset-cookie
  أو الـURL normalisation يتعمله review من agent-2.
- `app/checks.py` (جدول SSTI) → **agent-2**، وأي توسعة تانية في الملف ده
  بتتنسق قبل الكتابة.
- `tests/test_tech_product_scope.py` و`tests/test_playbook_category_enum.py`
  → **agent-1** (مالك الاختبار)، وagent-2 يشغّلهم بعد إصلاح الـmatcher.
