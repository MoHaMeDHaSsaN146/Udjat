# Example outcome — confirmed (synthetic, redacted)

Own test accounts only. No cookie values, OTP values or passwords appear.

## Session fixation (`session-fixation-check`)

- Pre-login GET set `SESSIONID`; the same value was seeded into the login
  POST and survived login unchanged.
- Result: confirmed — an attacker-supplied id would still be valid.

## Stale session (`session-invalidation-replay`)

- The operator changed the test account password and obtained a new cookie.
- Anonymous lacked the private marker; the new session saw it; the old
  cookie still returned it with 200.
- Result: confirmed stale-session acceptance after the declared change.

## OTP cap (`otp-rate-limit-check`)

- Five wrong guesses returned the same 200 rejection page every time, with
  carried CSRF state and no throttle signal.
- Result: confirmed absence of an attempt cap within this bounded run (not a
  bypass).

## Timing (`timing-attack-user-enum`)

- One stable 202 credential-failure surface; 10 samples per user.
- median candidate 410ms vs invalid 190ms: gap 220ms, spread 300ms, below
  three times the gap.
- Result: confirmed timing-side username enumeration signal.

## Reporting notes

- "No observed cap" is reported as exactly that, not as "unlimited brute
  force".
- Cookie names and statuses only; all secrets are absent.
