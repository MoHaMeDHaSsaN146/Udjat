# Ordered drill — training-lab fixtures

Revision pin: `b90ace3` (2026-10-19).

Exam lane: **loopback-graded**. This wrapper reuses the existing exam; it
does not add a runner, a schema tree, or a second ground-truth table.

## Run it

From the repository root:

```
python -m unittest discover -s tests -p "test_lab_training_ground_truth.py" -v
```

The single process starts the three lab modes and runs the frozen table
against real code paths. External tools are declared skips and never count
as passes. Do not edit their expectations to make a run green.

## Prerequisites

- `docs/PLAYBOOK_AUTHORING.md` for the gate/consent vocabulary.
- The cards for the checks you are about to read (census cards at
  `../CURRICULUM_INDEX.md`).
- A clean working tree or a written note of what you changed; the baseline
  digest is sensitive to `fixtures[]`.

## Order

Read the table top to bottom; the order below is the teaching order, not a
claim that all rows are equally deep.

### 1. Recon facts (novice)

`reflection-param-miner`, `graphql-introspection-vulnerable`,
`graphql-introspection-secure`, `tech-fingerprint-vulnerable`,
`tech-fingerprint-bare-unknown`, `waf-header-vulnerable`,
`waf-bare-none-detected`.

Debrief focus: a negative control is a fact too. The bare mode exists so
"unknown" is observable, not assumed.

### 2. One active card (novice)

`http-methods-xst`.

Debrief focus: OPTIONS is not permission; TRACE alone is not rated high.

### 3. Confirmation pairs (intermediate)

`session-fixation-vulnerable` / `session-fixation-secure`,
`oauth-open-redirect-vulnerable` / `oauth-open-redirect-secure`,
`auth-boundary-word-boundaries`.

Debrief focus: the secure twin is what makes the vulnerable twin a finding.
Word boundaries decide whether a page is a login page at all.

### 4. Decision layer (intermediate)

`budget-csrf-403-vs-rate-limit-vs-waf`, `matcher-graphql-suggestion`,
`exclude-suppression-and-control`, `dbms-two-services-one-host`,
`dbms-family-conflict`.

Debrief focus: a CSRF 403 is not a WAF block; a 429 is rate limiting;
suppression is a safety feature, not a bug; a DBMS pin is isolated per
service.

### 5. Expert rows (expert)

`perf-10k-matcher-ceiling`, `otp-rate-limit-crossref`,
`authz-matrix-crossref`, then the seven declared-external fixtures.

Debrief focus: timing ceilings are same-host measurements, crossrefs prove
the table points at the existing fixtures, and a declared skip is never a
pass.

## What you must produce

1. A one-page evidence draft per card you touched: claim, signal, what you
   ruled out, limitations, and redactions.
2. Debrief answers for the rows you ran, keyed by fixture id (prose in
   `../debriefs.md`).
3. A sentence naming the exam lane for each row: loopback-graded,
   covered-elsewhere, or declared external.

## Scoring (human)

The drill does not read tier or prior. Score only:

- expected proposals triggered,
- forbidden proposals not triggered (both lists already live in the table),
- verdict reached,
- evidence non-empty and redacted,
- debrief answers present.

`expected_sequence` is a wrapper-doc artifact, not auto-scored: competent
operators legitimately differ in order. See `PROGRESS.md` section "retest
closure" for the closure vocabulary the evidence draft should use.
