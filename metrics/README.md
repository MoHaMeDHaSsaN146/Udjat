# Technique runs — append-only scorecard ledger

One JSON object per line, one line per run.  This is the data behind the
"Technique Efficiency Card" in `docs/EFFICIENCY-REPORT-2026-11-22.md`.

## Fields

| Field | Meaning |
|---|---|
| `run_id` | stable id: `<phase>-<pack>-<target>-<date>` |
| `pack_id` | technique-pack id (or `authorization-matrix` for a matrix run) |
| `target` | lab/fixture label, never a real hostname |
| `ground_truth` | `vulnerable` / `clean` / `unknown` |
| `verdict` | `confirmed` / `candidate` / `negative` / `inconclusive` / `requires_approval` / `fail` / `pass` |
| `evidence_id` | the id stored by the runner/coverage cell |
| `requests` | real requests sent |
| `controls_passed` / `controls_total` | negative controls that held |
| `retest` | `confirmed` / `candidate` / `negative` / `not_run` |
| `replay` | `same` / `different` / `not_run` (the stored sequence was replayed) |
| `operator_verified` | a human read the evidence |
| `recorded_at` | ISO-8601 with offset |

Never store Cookie, Authorization, tokens, passwords, or response bodies.
Only the evidence id and counters.

## Aggregation

```bash
# precision at the confirmed level, per pack
jq -s 'group_by(.pack_id)[] | {
  pack: .[0].pack_id,
  confirmed: map(select(.verdict=="confirmed")) | length,
  false_positive: map(select(.verdict=="confirmed" and .ground_truth=="clean")) | length
}' metrics/technique_runs.jsonl
```

Promotion rule: a pack reaches `trusted` only with
`precision@confirmed >= 0.8` and `confirmed_survival >= 0.8` over at least
10 runs; otherwise it stays `tested` or `draft`.
