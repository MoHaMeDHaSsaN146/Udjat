# Reviewed advanced checks

Project → Advanced checks → enter inputs → Preview → separate confirmation. Every completed job has a project-local audit row (operator, run/service, timestamps and redacted result). Reusing the same reviewed job ID never executes it twice. Confirmed jobs become findings; statistics use unique execution events. No autonomous execution or external-target testing was performed during implementation.

## Race / single-use canary

Input example:

```json
{"url":"https://your-test-service/canary/{namespace}","classification":"single-use-canary","disposable":"on","concurrency":"5"}
```

This harness requires an explicitly disposable single-use resource API: POST JSON `{ "canary": "<namespace>" }` returns JSON with that canary and boolean `accepted`; GET returns matching canary and integer `count`; DELETE cleans up that namespace. The unique namespace is freshly generated for each control/group. It is not a general balance/coupon manipulation tool and does not adapt an arbitrary production endpoint automatically.

The sequential control sends two POSTs and must accept exactly one. Two independent concurrent groups repeat the same invariant on fresh resources. Each phase gets a GET state check and DELETE cleanup. Only repeated acceptance/count >1 with valid controls confirms. Slow responses alone never confirm. Any incomplete control, service disturbance, cleanup failure or contradictory result is inconclusive. Login/OTP/spray/session/credential paths and source checks are forbidden, including encoded forms. Missing classification/disposable approval fails before network.

Concurrency defaults to 5 and must be 2–10. Budget burst and in-flight must already permit that number; defaults of 2 intentionally reject a 5-way plan. Adjust host limits explicitly in System only if appropriate. The harness never raises them itself. An atomic shared-budget reservation charges the entire group, with one-use owner/host/profile-bound permits; unrelated processes cannot take reserved slots. Transport releases together only after all workers reach the barrier. Cooldown/circuit or unavailable capacity stops the group. Cancellation releases slots without refunding request tokens.

Total requests are `2*N + 8`, at most 28 with N=10, below the hard 30-send cap including controls and cleanup. No automatic retries or redirects. Session cookie is optional and held in memory. The tests use only a loopback disposable counter with vulnerable, locked and slow-control variants and assert actual request counts, overlap, cleanup and unique-event auditing.

## Decision 13: instrumented desync detection

Select `desync` in Advanced checks. Input example appears below the form. The operator must provide an isolated fixture implementing `udjat-framing-v1`: POST `/udjat-desync/<class>/{baseline,negative,probe}` returns JSON contract, classification, the reflected `X-Udjat-Canary`, and integer front_consumed/back_consumed byte counts. Do not expose this instrumentation on shared public applications. Non-loopback requires dedicated_service=on and impact_approved=on in addition to isolated=on; a second reviewed confirmation is still mandatory.

`app/raw_http.py` opens one fresh direct connection per probe (no environment proxy, no connection pool, no followup request). HTTP/1 requests close the connection; HTTP/2 uses one stream with END_STREAM then closes. TLS verifies certificates and H2 requires ALPN. Shared host budget, scope on every actual URL, admission before socket creation, five-second I/O deadline, 64 KiB response cap and hard 12-send cap are enforced. The current plan sends six probes; disturbances stop immediately. No embedded request or cross-user queue probe is generated.

Evidence is repeated parser byte-consumption disagreement against equal baseline and negative controls. Timing is recorded only as context. CL.TE, TE.CL, CL.0, 0.CL and H2-downgrade have vulnerable/secure/latency fixture twins. The H2 fixture uses real HTTP/2 framing and a downstream HTTP/1 parser model. These are independently evaluated front/back parser models, NOT acceptance tests against commercial proxy chains. A confirmed result means the instrumented fixture showed disagreement; production exploitability and specific proxy compatibility remain unverified. Without the contract evidence the outcome is inconclusive.

Reference: https://www.rfc-editor.org/rfc/rfc9112.html (framing ambiguity and connection closure). HTTP/2 dependency: h2>=4.2,<5.

## Decision 14: independent policy fixture suite

Choose policy in Advanced checks, use the input example there, and review before the separate confirmation. `app/policy_suite.py` supports any subset of cors/csp/jwt/cache. It sends 23 target requests with all branches, or24 with optional JWT callback; transport hard cap30 includes setup, failed sends and cleanup. Redirects are not followed. Every target request uses current scope and shared host budget. Request bodies/tokens/cookies are not persisted as suite evidence.

Fixture contract udjat-policy-v1: POST the unique namespace root with namespace, public_key (ephemeral RSA), kid_secret (base64url), cookie and marker; return201 with contract and namespace. DELETE that root returns200/deleted:true. In that private namespace: /cors returns an authenticated canary marker, /csp returns headers, /jwt verifies synthetic JWTs against the provisioned public key, and /cache/{poison,deception.css} and separate *-control resources implement a cache oracle with X-Cache MISS/HIT. No real account or sensitive file is used. tests/lab_app/policy_lab.py is the reference contract; its kid traversal weakness uses an in-memory virtual canary key only. Real application adapters remain outside this contract and require separate review.

CORS tests authenticated/anonymous/random-origin/null-origin and preflight. Confirmation requires the authenticated canary plus reflected allowed origin and credentials; wildcard+credentials is not a readable result. This models browser response authorization; actual browser SameSite and third-party cookie delivery remain untested. CSP intersects enforced policies (preserving repeated headers), keeps first repeated directive, recognizes nonce/hash handling of unsafe-inline and reports report-only separately. CSP findings mean missing inline-script policy restriction, not executed XSS or full browser policy emulation.

JWT compares valid RSA baseline, wrong-key rejection, injected ephemeral JWK, RS-to-HS acceptance of the public canary key, and virtual kid traversal canary acceptance. Optional oast_session invokes existing project-opt-in OAST correlation for a jku reference. No OAST opt-in disables only that callback branch; an observed callback never proves signature confusion. OAST polling remains the existing explicit workflow.

Cache poisoning and deception run independently on fresh paths. Each requires initial MISS, two HIT observations of the canary in another context, and a marker-free independent MISS/HIT control. Age alone is ignored. Cleanup failure or incomplete suite makes the job inconclusive while preserving individual branch observations. All tests are loopback; production cache/CDN and browser compatibility are not established.
