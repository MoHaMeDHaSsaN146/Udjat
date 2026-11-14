# Shared request budget — Phase 17 decision 1

Default: 2 requests/second, burst 2, 2 in flight per target host across scans/processes. Durable state: projects/.request-budget.sqlite3. Deleting this resets protection/audit; do not delete it during scans. SQLite locking must work on the backing filesystem. Multi-machine VMware shared-folder locking is not yet lab-verified.

## Coverage

- Internal target HTTP: every redirect rechecks scope and obtains a new permit. Responses buffer up to 8 MiB while holding permits; larger responses fail explicitly.
- Passive-provider HTTP: separate provider:host buckets. Cross-host redirects refused.
- Explicit DNS enumeration: dns:resolver-IP charges each dnspython UDP/TCP query, including retries. Ordinary system DNS inside TCP/HTTP remains part of the connection, not a separately measured DNS packet stream.
- Raw TCP/TLS probes: scope checked, permit held for connection lifetime; port-scan threads inherit context.
- External network binaries without a declared loopback transport profile (httpx, nuclei, screenshots, subfinder etc.) are BLOCKED. A tool with a verified profile and gateway audit (sqlmap `--proxy`, ffuf `-x`, dalfox `--proxy` plus its live-acceptance note) is admitted per command; the gateway still charges every request to this shared budget. Help/version/local parsers remain usable. Python fallbacks provide explicitly reduced coverage. Fuzz audit records this.
- AXFR streaming blocked with partial outcome.
- Watchlist enrichment and operator LLM/notification services are outside recon transport coverage.

## Adaptive state

One signal warns; two consecutive same-source signals within 30 seconds back off. Signals: 429, explicit provider-block signatures, CAPTCHA indicators, repeated 403 after a known 200 baseline. CSRF/session-expiry denials alone do not count. These are heuristics, not vulnerability verdicts.

Backoff starts at 2 seconds, doubles to 60, halves rate to floor 0.1. Three backoffs in 60 seconds open a 120-second circuit; one half-open probe allowed. Quiet recovery adds 25% of baseline every 30 seconds. Valid Retry-After honored immediately even beyond the backoff cap. Caller waits at most 125 seconds; longer persisted cooldown refuses that request without shortening cooldown.

Transport-error signal requires an observed <10% baseline and a 20-attempt/60-second window reaching >=50% errors. Missing baseline means unknown. Source/profile hashes exclude raw URLs/bodies/session credentials from audit.

System shows normal/slowed/paused, rate, active permits and retry timestamp. Saving limits never clears cooldown/circuit/permits. Provably exited local-process permits can be reclaimed; unknown/remote owners fail closed. Restart never resets cooldown.

## Verification limits

Fake-clock tests, separate-source isolation, durable Retry-After, four OS processes competing for capacity, real parallel loopback HTTP, DNS query/retry admission, and scope/OTP regressions. No production WAF-accuracy or binary-gateway compatibility claim.
