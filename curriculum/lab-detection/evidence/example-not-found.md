# Example outcome — not_found (synthetic, redacted)

Own lab. No file contents or private data appear.

## LFI canary (`lfi-canary-probe`)

- The control request already contained the marker, so the run was refused.
- A later run with a clean control showed the marker only once.
- Result: inconclusive, not not_found — the control was invalid.

## Stored markup (`stored-markup-probe`)

- The POST response echoed `<b>tag</b>`, but the independent GET did not
  contain it.
- Result: inconclusive — reflection, not storage.

## Weak session id (`weak-session-id-probe`)

- Identifiers were UUID-shaped, so the bounded arithmetic detector did not
  apply.
- Result: inconclusive; this says nothing about entropy or unpredictability.

## Login throttle (`login-throttle-probe`)

- 429 on the second attempt; the check stopped.
- Result: inconclusive for higher thresholds (a limit was seen, not a failure
  of the limit).

## Role page (`role-page-access-probe`)

- The restricted session returned 200 but the marker was absent.
- Result: inconclusive for this page; not proof that object-level access is
  safe.

## Encoding oracle (`encoding-oracle-probe`)

- Only one marker appeared as Base64; the second request hit an access gate.
- Result: inconclusive.

## Price tamper (`price-tamper-reflect`)

- The amount did not appear in the tampered body.
- Result: not_found for this parameter — the value is not reflected.

## Debrief prompts

1. Which card needs a cleaner control rather than a new payload?
2. Which inconclusive result did you refuse to write up as a finding?
3. What side effect did you create, and how did you reverse it?
