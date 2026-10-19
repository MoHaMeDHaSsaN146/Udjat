# Reporting and human scoring

Revision pin: `b90ace3` (2026-10-19).

## PURPOSE

Teach the last mile: turning a bounded check result into a defensible report.
This pack has no playbook members and no runner. You are graded by a human
against `rubric.md`, using verdicts the detection packs actually produced.

The lesson is negative space: learning what a **confirmed** verdict does and
does not license you to claim, and how to write an **inconclusive** or
refused result without laundering it into a finding.

## WHAT "GOOD" LOOKS LIKE

- The claim matches the verdict vocabulary: `confirmed`, `not_found`,
  `inconclusive`, `error`. These are the four statuses the check functions
  return; do not invent a fifth.
- The claim names the exact observation that decided it: a header value, a
  status/body pair, a persisted marker, a parsed hostname. Not "the request
  succeeded".
- The scope line names the target, the authorization, and the one check used.
- The impact line stops where the check stopped. "Stored markup injection —
  script execution not tested" is a good line. "XSS" is not.
- The environment is distinguished from the target: a scope refusal, a
  budget refusal or a refused external tool is reported as an environment
  fact, never as `not_found`.

## FORBIDDEN OUTCOMES

These are the reporting equivalents of the seeded mistakes, and failing an
exercise on any of them is automatic:

1. Claiming execution from reflection (`_mistakes/reflection-is-not-execution.md`).
2. Claiming authorization from a 200 (`_mistakes/http-200-is-not-access.md`).
3. Claiming a trusted-pricing break from a reflected amount
   (`_mistakes/reflected-price-is-not-tampering.md`).
4. Claiming a redirect or a finding from a lookalike host or any single
   differential (`_mistakes/host-and-path-lookalikes.md`).
5. Reporting a guard-page timing difference as enumeration
   (`_mistakes/timing-under-guard.md`).
6. Turning a refused environment gate into a clean negative.
7. Writing a secret, cookie value, token, OTP or password into the report.

## GATES x CONSENT

> Which gate you stand before, and what that gate accepts as authorization.

Reporting stands before no probe gate — you are writing about a result that
already happened. But the report must reproduce the gate chain that justified
the run: base approval (layer 0), any layer 1 flag, any layer 2 checkbox,
any layer 3 OAST double gate, and the payload-class opt-in for
`allow_metadata`.

The gate accepts documentation of what was authorized, not a retroactive
rationale. If a result came from a run that skipped a required layer, the
correct report outcome is "procedure error", not a finding.

## RUBRIC

Score the report against `rubric.md`. It is derived from the same code gates
the checks enforce: the four verdict statuses, the consent layers, the input
caps, and evidence redaction. A passing report must not require the reader to
trust anything the check did not observe.

## DRILLS

- `drills/write-a-report.md` — write one report from a real
  `confirmed` result and one from an `inconclusive` result.
- `drills/spot-the-laundering.md` — mark the forbidden outcome in each
  provided sentence and rewrite it to match the verdict.

Neither drill has an automated grader. Review is human, against the rubric,
and the reviewer must be able to point to the code gate that supports every
score.
