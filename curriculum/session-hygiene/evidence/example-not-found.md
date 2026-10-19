# Example outcome — not_found (synthetic, redacted)

Own test accounts only.

## Session fixation (`session-fixation-check`)

- The pre-login id rotated at login, and the URL-seeded id was not adopted.
- Result: not_found — the server reissues the session at authentication.

## Stale session (`session-invalidation-replay`)

- The old cookie returned 401 on the protected page after the password
  change; the new session returned the marker.
- Result: not_found — invalidation worked.

## OTP cap (`otp-rate-limit-check`)

- The second wrong guess returned a lockout message and the run stopped.
- Result: not_found for this test — a limit was observed; higher thresholds
  were intentionally untested.

## Timing (`timing-attack-user-enum`)

- Every sample hit a 403 CSRF wall before credential lookup; medians were
  identical.
- Result: inconclusive (guard surface), not not_found.
- A second run with carried CSRF state showed a 40ms gap — also not_found:
  below the 150ms threshold.

## Debrief prompts

1. Which control proved the session was actually authenticated?
2. Why is a gate a stop and not a finding?
3. What must you rotate or expire after a stale-session drill?
