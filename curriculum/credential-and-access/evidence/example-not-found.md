# Example outcome — not_found (synthetic, redacted)

Synthetic lab accounts; reserved example hosts.

## Password spray (`password-spray-check`)

- All rounds returned the same denied class as the baseline.
- The server answered `429` on one round; the check recorded a lockout-class
  observation and stopped that round.
- Result: `not_found` — no weak password accepted, throttling observed.
- Why it is not a finding: a redirect to a generic home page, a “welcome”
  page without a new session, or a WAF page would not count as granted.

## Authorization matrix (`authorization-matrix`)

- The non-owner was denied as expected, but the owner was also denied on the
  owner row; the protected control denied both.
- Result: `not_found` for the declared boundary test.
- Why it is not a finding: a public/shared object, an expired session, or a
  200 login page can imitate “allowed”. A boundary claim needs the declared
  expectation to match, not just one denied row.

## Debrief prompts

1. Which signal did you require before calling the spray confirmed?
2. How did the protected control change your reading of the matrix?
3. What would you retest after rotating a credential?
