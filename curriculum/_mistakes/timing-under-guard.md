# Mistake: a timing gap measured under a guard page

**Symptom.** The operator observes a latency difference between two users
and reports username enumeration, without checking what both responses were.

**Code anchor.** `app/checks.py:check_timing_user_enum` runs two gates before
the timing ladder. Guard/denial codes (401, 403, 419, 429, 5xx) or mixed
codes return inconclusive. A single stable 2xx/3xx credential-failure surface
is required, at least 10 samples, a gap above 150ms, and jitter below three
times the gap.

**Correct reading.** If both samples died at a CSRF wall, WAF, or validation
error, the difference measures the guard, not the credential lookup. Fetch
and carry the form state, confirm one stable failure surface, then compare
medians. A gap dominated by jitter is inconclusive; raise samples and rerun.

**Drill question.** What were the exact status codes for every sample, and
did they present one credential-failure surface?

**Related pack card:** `timing-attack-user-enum`.
