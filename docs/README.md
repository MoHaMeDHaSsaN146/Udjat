# Docs index

`docs/` holds design notes, audits and round reports written while building
Udjat. It is **not** the current truth: `PROGRESS.md` and `AGENTS.md` at the
repository root are. Start with the first group, then open a dated report only
when you need its evidence.

## Start here

- `USAGE.md` — end-to-end operator guide.
- `USAGE.ar.md` — نفس دليل الاستخدام بالعربية.
- `PROJECT_PROFILE.md` — الصورة الكبيرة: الهوية، الحدود، التدفق، وأين تبدأ التعديلات.
- `REQUIREMENTS.md` — المتطلبات الوظيفية وغير الوظيفية ومتطلبات الأمان.
- `EDITING_GUIDE.md` — خطوات التعديل والاختبار والـcommit الآمنة.
- `PROGRAM_MAP.md` — what the program does, stage by stage.
- `SYSTEM_MAP.md` — runtime components and data flow.
- `CODE_MAP.md` — module layout and ownership.
- `FUNCTION_INDEX.md` — notable functions and where they live.
- `ARCHITECTURE-REVIEW-2026-11-22.md` — known structural trade-offs.

## Running and operating

- `KALI-SETUP.md` — Python environment, external scanners, browser dependencies and local verification.
- `SERVICE_MIGRATION.md` — moving the dashboard / DB without losing history.
- `ADAPTERS.md` — external tool contracts and the local acceptance gate.
- `GATEWAY-ADMISSION.md` — how commands are admitted and rate-limited.
- `REQUEST_BUDGET.md` — per-host request budgets.
- `COLLECTOR-GATEWAY.md` — collector process boundary.
- `CAPABILITY_GATE_MAP.md` — catalog pattern → `UDJAT_CAPABILITIES` module, session class and preconditions.

## Safety, scope and evidence

- `AUTHORIZATION_MATRIX.md` — what may send traffic, and when.
- `EVIDENCE.md` — what counts as proof for a finding.
- `ASSUMPTION_AUDIT_2026-11-08.md` — assumptions that were checked.
- `AUDIT_2026-11-20.md` — pre-release audit.
- `OAST.md` — out-of-band interaction support.
- `SESSIONS_HAR.md` — session handling and HAR import.

## Playbooks and techniques

- `PLAYBOOK_AUTHORING.md` — writing and promoting a playbook.
- `WRITEUP-PATTERNS-2026-11-23-agent1.md` and `...-agent2.md` — extraction patterns.
- `TECH_CONFIDENCE.md` — confidence rules.
- `TECHNIQUE-RUNNER-EVIDENCE-2026-11-22.md` — runner evidence model.
- `PRIORITIZATION.md` — finding ordering.
- `RETEST_REPORTS.md` — retest lifecycle and reports.
- `CSPT-ALIAS-EVIDENCE-2026-11-23.md`, `MATRIX-ADAPTER-EVIDENCE-2026-11-22.md` — worked evidence examples.

## Check dossiers

`CHECK_DOSSIER_*.md` files are per-check research notes: preconditions, probe,
oracle, controls and false-positive notes. Read the dossier before changing a
check that has one. `CHECK_DOSSIERS_P2_P3.md` and
`CHECK_DOSSIERS_WSTG_BATCH.md` group the earlier batches.

## Dated round reports (archive)

Files with a date or a round name (`FIX-REPORT-*`, `RESEARCH-SOURCES-*`,
`SOURCE-COVERAGE-*`, `PATTERNS_*`, `agent1-audit-of-agent2.md`, …) record what
was true during that round. They are kept for provenance; do not treat their
numbers as current metrics. Generate current numbers with:

```bash
python3 -m app.techniques.classify --coverage
python3 scripts/update_docs.py --check
```
