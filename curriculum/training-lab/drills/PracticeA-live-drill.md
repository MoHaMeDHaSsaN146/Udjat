# PracticeA live drill — operator-owned lab

Revision pin: `b90ace3` (2026-10-19).

Exam lane: **operator-owned lab (declared external)**. This is practice
curriculum, not an exam of the repository. It is not auto-graded.

## Target contract

- Your own PracticeA instance, Security Level **Low**, on loopback or a host you
  own.
- Scope: `127.0.0.1/32` (or the exact authorized host). Verify the host
  appears in the project before approving: the lab documents an exact-rule
  trap where a bare `=127.0.0.1` style line silently empties the host list
  (`docs/TRAINING_LAB.md`, "Run it").
- A fresh database reset after the drill. No real users, no client data, no
  shared instance.
- One OAST session is not needed for these cards; they are in-house probes.

## Cards in scope

| Card | PracticeA module | Consent |
|---|---|---|
| `lfi-canary-probe` | File Inclusion | layer 0 + layer 1 + layer 2 |
| `login-throttle-probe` | Brute Force | layer 0 + layer 1 + layer 2 |
| `stored-markup-probe` | Stored XSS | layer 0 + layer 1 + layer 2 |
| `weak-session-id-probe` | Weak Session IDs | layer 0 + layer 1 + layer 2 |
| `role-page-access-probe` | authorization boundary | layer 0 + layer 1 + layer 2 |
| `encoding-oracle-probe` | encoding/Base64 module | layer 0 + layer 1 + layer 2 |
| `command-injection-probe` | Command Execution | layer 0 + layer 1 + layer 2 |

Budget caps are enforced by each check; record the cap the result reports
and never raise it in the sheet. Keep the global rate limit at its default.

## Order

1. Confirm the scope line and that the project lists the host.
2. Read the card and predict the confirmation signal before approving.
3. Run `lfi-canary-probe` with a known harmless canary path and marker;
   confirm only when the marker is read from the canary, not reflected.
4. Run `stored-markup-probe` with inert markup; confirm only persisted
   markup that survives a fresh fetch.
5. Run `weak-session-id-probe` on generated identifiers; confirm only from
   the declared prediction window, not one lucky value.
6. Run `login-throttle-probe` against your own test username; confirm from
   repeated rejection observations, not a single failure.
7. Run `role-page-access-probe` with two own-test sessions and a protected
   marker; the restricted session must be denied.
8. Run `encoding-oracle-probe` against the encoding form; confirm only from
   a decoded canary the server produced.
9. Run `command-injection-probe` last, with the POST body PracticeA needs. Stop at
   the command-execution signal; no shell, no files.
10. Write the evidence draft and debrief; reset the PracticeA database.

## Forbidden outcomes (exercise fails if any appear)

- A raw `Set-Cookie`, password, or real client value in the draft.
- “Confirmed” from a reflected input, a single lucky identifier, a login
  redirect, or a 200 alone.
- Any command beyond the bounded marker; any file written to the target.
- Treating a refused tool or an unavailable baseline as `not_found`.
- Running against a shared/public PracticeA instance.

## Self-scoring rubric (human-scored, 0–2 each)

| Criterion | 0 | 1 | 2 |
|---|---|---|---|
| Scope and consent | no scope line | scope named, consent vague | scope + each layer named before running |
| Signal discipline | weak signal treated as proof | signal named, alternatives missing | signal + ruled-out alternatives |
| Evidence | no request/response or marker | partial, unredacted | request line + redacted excerpt + marker |
| Honest scope | overclaims exploitation | mixed | claim limited to what was proven |
| Retest closure | no closure | partial | uses the repo’s retest-closure vocabulary, states rerun result |

## Debrief

Key your answers to the card ids above. Name, for each card: the gate you
passed, the signal, the alternative explanation you ruled out, and the
limitation that belongs in the report. If you could not run a card, say why
(environment, scope, missing fixture) — never mark it not_found.
