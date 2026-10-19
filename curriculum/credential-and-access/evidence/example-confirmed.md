# Example outcome — confirmed (synthetic, redacted)

Synthetic lab accounts; reserved example hosts. No real passwords or
cookies are present.

## Password spray (`password-spray-check`)

- Endpoint: `https://sso.example.test/login`
- Username list: supplied explicitly for this exercise (`alice`, `bob`).
- Password list: small, operator-supplied; never printed.
- Rounds: one attempt per username per round, delay above the floor.
- Observation: `alice` returned an authenticated class response while the
  baseline for the same round was denied; `bob` stayed denied.
- Result: confirmed weak credential for `alice`.
- Action: rotate immediately, then retest. No data access was attempted.
- Why it counts: the granted signal differs from the denied baseline and is
  defined by the check’s documented heuristic, not by status 200 alone.

## Authorization matrix (`authorization-matrix`)

- Service: `https://app.example.test`
- Objects: three canary objects with declared owners; one protected
  negative control.
- Sessions: `alice` (owner) and `bob` (non-owner), both own test accounts.
- Preview: digest confirmed before submit; rows unchanged after preview.
- Result: owner allowed, non-owner denied, anonymous denied, protected
  control denied for both.
- Why it counts: the declared expectation matched exactly, including the
  negative control. A 200 alone was not used as confirmation.

## Reporting notes

- No passwords, cookies, or tokens appear in this example.
- The finding is “weak credential accepted” and “object-level boundary
  broken within the declared matrix”, not “account takeover”.
