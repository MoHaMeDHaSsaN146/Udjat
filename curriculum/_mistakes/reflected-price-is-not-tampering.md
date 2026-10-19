# Mistake: a reflected value is not a trusted-pricing break

**Symptom.** The client page shows the tampered amount, so the operator
reports price tampering. Or a CORS response reflects the canary origin, so
the operator reports authenticated data access.

**Code anchor.** `app/checks.py:check_price_tamper_reflect` never returns
confirmed. Reflection without a declared server total is inconclusive; a
changed declared total is still an inconclusive candidate. Only independent
amounts plus an authoritative operation would establish trusted pricing.
`app/checks.py:check_cors_live_probe` returns confirmed only for the exact
canary origin **with** `Access-Control-Allow-Credentials: true`, and its own
summary says policy observation only.

**Correct reading.** A reflected client value may be display-only. Compare it
with the server-side total, change a second amount independently, and use the
real payment flow. For CORS, a reflected origin without credentials is
not_found: the browser would not send credentialed reads.

**Drill question.** Which server-side value changed, and how did you confirm
it independently of the display?

**Related pack card:** `price-tamper-reflect`, `cors-live-probe`.
