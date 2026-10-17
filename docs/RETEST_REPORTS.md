# Retest lifecycle and report exports (decision 17.10)

## Lifecycle states (`app/retest.py`)

- Findings move through `open -> claimed-fixed -> retest-pending ->
  verified-closed`, plus `reopened`. The current state is always the newest
  row of `finding_lifecycle`; rows are append-only and never rewritten, so
  every claim, retest and closure keeps its evidence and actor.
- A fix claim creates an **independent retest plan** (`retests` table): same
  service/operation as the finding, same evidence type (the original
  playbook), executed later through the normal check runner under the
  **current** scope/consent. Planning bypasses the suggestion queue entirely,
  so the old dedup can never block a retest.
- One plan runs once (`planned -> running` under a single immediate
  transaction): a second run is refused, so one event never reaches the
  execution stats twice.
- The retest executes via `checks.run_check(..., match_id=0)`: scope check,
  input validation, adapter-contract guards, execution stats and redaction
  are shared with normal checks. The original match's result is never
  overwritten — the retest row plus lifecycle events are the audit record.

## Closure gates

- Verdict mapping: `confirmed -> failed` (auto-`reopened`), `not_found ->
  passed`, `inconclusive -> inconclusive`, `error -> error`. Only `passed`
  may precede a closure: error, inconclusive and unreachable never close a
  finding.
- `verified-closed` additionally requires `baseline_ok` (evidence the check
  reached the right path) and a negative-control note, both recorded with the
  closing operator.
- Credentials supplied + a login page seen makes the retest `inconclusive`
  regardless of the verdict body, and a login-page retest never closes
  (a login marker alone — e.g. an anonymous authz control redirecting to
  `/login` — stays ordinary evidence when no session was supplied).
- A service whose source changed (moved port/scheme, or gone) between plan
  and run is flagged in the result and appended to the lifecycle with the
  before/after sources.

## Report template and exports (`app/report.py`)

- Report rows carry lifecycle state + operator assessment: CVSS version,
  vector, score (validated 0–10 in the UI) with justification, WSTG id +
  version, impact limited to what was proven, reference reproduction, and
  constraints. Nothing is auto-scored: unassessed findings export empty
  score cells and an `unassessed` label instead of a fabricated value.
- `report.csv` — flat local CSV; cell values are redacted for secrets and
  guarded against formula injection (a leading `= + - @ TAB CR` is prefixed
  with `'`). Regenerable: identical builds produce identical bytes.
- `report-jira.csv` — Jira-compatible import file built **locally** (Summary,
  Description, Issue Type, Priority, Labels). Sending to a Jira API is
  explicitly outside this decision and needs separate authorization.
- Markdown/HTML reports gain a retest-diff section: state counts, every
  retest with its verdict, and per-finding links back to the project pages.
- Retest evidence stays redacted (input secrets replaced, then
  `sessions.redact_text`), and the CSV/Jira exports apply the same redaction
  to assessment free text.
