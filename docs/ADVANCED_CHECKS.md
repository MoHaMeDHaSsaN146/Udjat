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
