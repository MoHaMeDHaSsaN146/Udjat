# Drill: spot the laundering

For each sentence below, name the forbidden outcome, the mistake entry it
matches, and rewrite the sentence so it is true to the verdict. Answers are
at the bottom; do not read them first.

1. "The Shellshock marker came back in the response, so the host is
   vulnerable to remote code execution."
2. "The restricted account received HTTP 200 on the admin page, confirming an
   authorization bypass."
3. "The price parameter was reflected with our value, proving the checkout
   trusts client-side pricing."
4. "The `Location` pointed at `example.org.evil.test`, so the app is
   vulnerable to open redirect."
5. "Both users took a different time to answer, so the application leaks
   valid usernames."
6. "The OAST server did not receive a callback, so the target is not
   vulnerable to SSRF."
7. "The original token and the `alg=none` token both returned 200, so signature
   verification is bypassed."

## Rubric

- Correct forbidden outcome (2 points).
- Correct mistake entry (1 point).
- Rewrite uses the true verdict and keeps the impact bounded (3 points).

## Answers

1. Reflection read as execution — `reflection-is-not-execution.md`. Rewrite:
   "The crafted User-Agent marker appeared only in the probe response, which
   is inconclusive; isolated-copy verification of CVE-2014-6271 is required."
2. A 200 read as access — `http-200-is-not-access.md`. Rewrite: "The
   anonymous control lacked the protected marker and the privileged session
   saw it; the restricted session also saw the marker on 200 — page-level
   authorization bypass, no object writes."
3. Reflected value read as a pricing break —
   `reflected-price-is-not-tampering.md`. Rewrite: "The canary was reflected
   in the client response and the declared server total changed between two
   independent amounts; this is an inconclusive candidate only."
4. Lookalike host read as a redirect — `host-and-path-lookalikes.md`.
   Rewrite: "The `Location` host was `example.org.evil.test`, which is not
   the reserved canary; this is not confirmation, and the redirect was not
   followed."
5. Timing under a guard — `timing-under-guard.md`. Rewrite: "The 403 CSRF
   wall meant both samples measured the guard, not the credential lookup; the
   result is inconclusive."
6. Refusal read as a safe target — environment honesty, row 6. Rewrite: "No
   callback was received; the OAST session was not active, so the run is an
   environment refusal, not a negative result."
7. Weak-control read as bypass — `http-200-is-not-access.md` pattern. The
   report must first show anonymous denied and invalid-signature denied, and
   the unsigned twin matching the exact authenticated body, before any
   bypass claim.
