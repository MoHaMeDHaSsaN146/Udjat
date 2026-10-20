# Framework Training Ingestion Rollout

Source of truth: `framework training talk/FINAL_agreed.txt` (A1–A13) and
`framework training talk/FINAL_disputed.txt` (M-3 resolved: reject = delete +
record).

- [x] STEP 0 — Fix live bug: `import_writeup` redirects to `playbooks_drafts/`, merged-dir dedup, per-id reasons, stale comment, regression tests, real before/after evidence.
  - Evidence (2026-10-19): real `import_writeup` invocation with a stubbed `extract_many` —
    BEFORE `IN_PLAYBOOKS: True / IN_DRAFTS: False`; AFTER `IN_PLAYBOOKS: False / IN_DRAFTS: True`.
  - `write_draft_new()` added (never overwrites); dedup now `load_playbooks()` over both dirs;
    reasons split (`existing id` / `equivalent technique already present` / `file already exists; kept original`).
  - Tests: `tests/test_framework_training.py` (5 new) + updated `test_phase16.test_import_stamps_draft`; focused 58 + 5 OK.
  - Full suite: 705 tests OK (1 skipped) in 299.1s (baseline 696 OK / 1 skipped).
- [x] STEP 1 — Shared `app/ingestion/safety.py` + lane-split gate table (web-form strip/count/banner; auto-save refuse item + family + preview).
  - Evidence (2026-10-19): `WEAPON_PATTERNS`/`_is_weapon`/`assert_clean` moved to `app/ingestion/safety.py`;
    offline/miners import the same objects (identity asserted in tests). Chat import now refuses the whole
    document with the verbatim family + field preview + `suspect: True` + sha256; the LLM web form strips
    lines/fields and shows "safety gate removed N weapon-family line(s)/field(s): <families>".
  - Tests: 5 new Step-1 tests + existing 16.3/16.4 suites pass. Full suite: 710 tests OK (1 skipped) in 293.3s.
- [x] STEP 2 — Cross-directory dedup (id + technique-key vs both dirs) + `skipped_existing` reporting.
  - Evidence (2026-10-19): `write_drafts` now checks the shipped `playbooks/` id and a combined
    technique-key owner map across both dirs (skips with `skipped_existing`), keeps machine-owned
    same-file refresh, and adds a deterministic `Related: <id>` note on token overlap (no merge).
    `write_draft_new` accepts the caller's merged library; import passes it under the lock.
  - Tests: 4 new Step-2 tests; focused 14 + 58 OK. Full suite: 714 tests OK (1 skipped) twice
    (one earlier failure coincided with a parallel `update_docs.py` write; reruns clean).
  - `python scripts/update_docs.py --check` = Documentation is current.
- [x] STEP 3 — Provenance & draft-quality signal (4 prefixes, canonical notes block, writer-stamped agent:, confidence=low, Related: note, markdown verification defaults).
  - Evidence (2026-10-19): `app/ingestion/provenance.py` centralises `UNTESTED`, `SOURCE_PREFIXES`
    (`writeup:` / `mined:` / `agent` / `manual:`), `notes_block`/`stamp_notes` and ISO helpers.
    Chat import and the LLM/offline routes stamp the canonical `PROVENANCE:` block and `writeup:`
    source; miners stamp `mined:<corpus>` with deterministic mtime; markdown miner gains WSTG-style
    TP/FP verification defaults. `stamp_notes` forces `confidence=low` for every machine path; no new
    schema field (extra=forbid unchanged).
  - Tests: 8 new Step-3 tests (prefixes/block/confidence/Related + roundtrip). Full suite: 722 tests
    OK (1 skipped) in 347.9s.
- [x] STEP 4 — Review surface: `/playbooks` tier column + `?tier=draft` filter + draft badge.
  - Evidence: filter/tier header render; machine-drafts (resolved under the drafts dir) get
    `<span class="badge suggested">draft</span>` on the table, view and review form. No new pages.
  - Tests: 2 new + badge assertion in the LLM route test. Full suite: 724 tests OK (1 skipped).

- [x] STEP 5 — Reject control: confirmed, server-side drafts-only, DELETE file + append `rejected.log` line; playbooks/ protection test.
  - Evidence: `POST /playbooks/{id}/reject` requires `confirm == id`, `tier=draft`, and a resolved
    path whose parent is exactly `playbooks_drafts/`; deletes the file then appends
    `timestamp | prefix | id | reason` to `rejected.log` (never read by the loader).
  - Tests: 6 new (delete+log, unconfirmed, shipped-file refusal, tested-tier refusal, inert log,
    view control visibility). Full suite: 730 tests OK (1 skipped).

- [x] STEP 6 — Batch CLI `python -m app.ingestion.batch` + `_batches/<timestamp>.json` manifests + pointer line.
  - Evidence: `--dir` + `--offline` (default) / `--llm`, `--limit` first optional flag, LLM default
    50 with `--exceed-limit`, per-document all-or-nothing, per-batch skip-not-abort, weapon documents
    refused with family+preview, write-new-only dedup, one manifest + one stdout pointer line.
  - Tests: 6 new (write+manifest fields, identical re-run, refusal+continue, cap/override, LLM path,
    operator-draft protection). Full suite: 736 tests OK (1 skipped).
- [x] STEP 7 — `propose_playbook` ai_control tool (strict args, direct validation, stamps, audit, per-turn enable, 3/3 limits).
  - Evidence (2026-10-20): strict `ProposeArgs` (`extra='forbid'`, strict types, every field capped at
    12000; NO tier/auto_try/source) nested trigger/verification/applies_to models. Server-side
    `ControlContext.dispatch` refuses unless the per-turn `allow_propose` toggle is on (and chat only
    offers the schema when it is); `tool_schemas(include_propose=False)` hides it by default. Zero model
    calls: `app/ingestion/propose.py` validates directly against `Playbook`, runs `safety.assert_clean`,
    dedupes id + technique key against `load_playbooks()` (both dirs), never overwrites, and writes only
    `playbooks_drafts/` via `write_draft_new`. Stamps `tier=draft`, `auto_try=false`, forced
    `confidence=low`, second confirmation for AUTHN/SESS, `source=agent-proposed: <model>@<request-id>`
    and provenance `input_kind=agent`. Audit row stores the args plus `source` + sha256 of the submitted
    field set (visible alongside the synchronous 3-per-turn/3-active limits). Chat UI gains a visible
    `allow_propose` checkbox requiring control; system prompt notes it is draft-only and review-bound.
  - Tests: 9 new (toggle refusal/no audit, stamped draft-only, AUTHN/SESS confirmation, weapon refusal,
    existing id, equivalent technique, turn limit, hidden schema/no privileged fields, visible toggle).
    Focused 48 OK. Full suite: 748 tests OK (1 skipped) in 347.3s.
- [x] STEP 8 — Prompt hardening: two-message split on web extract path.
  - Evidence (2026-10-20): `prompts.EXTRACTION_RULES` is the verbatim extraction
    prompt with only the trailing write-up section removed (asserted at import).
    `extract_raw` now sends `system=EXTRACTION_RULES` and a separate
    `user="Attached write-up (untrusted source material):" + text`, matching
    chat.py's framing and `extract_many`'s message shape; model providers see the
    same rules and the same single-model dependency. Not claimed as injection-proof.
  - Tests: 1 new split test (roles/labels/marker never in system) + all 58
    `test_phase16` tests (including the unchanged prompt-field assertion).
    Full suite: 745 tests OK (1 skipped) in 430.3s.
- [x] STEP 9 — Residual fixes + declared boundaries (single-draft web path, G12 note, no scraper, no api_specs/CVE-sync changes).
  - Evidence (2026-10-20): the web path is pinned to `extract_raw` → one draft →
    one review form with an inline A13 comment; no shadow `extract_many`, nothing
    saved before operator review. `docs/PLAYBOOK_AUTHORING.md` records the G12
    boundary (auto second-confirmation covers only AUTHN/SESS; INPVAL/OAST is an
    explicit authoring duty) and a new §12 lists the declared fences (batch CLI
    owns multi-item volume; operator-supplied files/URLs only; no scrapers;
    `api_specs.py` and CVE/exploit sync stay reference lanes). Promotion logic,
    consent model, engine scoring and the extraction dependency are untouched.
  - Tests: 2 new (web preview stays single + no batching/no writes; docs contain
    G12 and the declared fences). Full suite: 748 tests OK (1 skipped) in 347.3s.

ALL STEPS COMPLETE — 2026-10-20
