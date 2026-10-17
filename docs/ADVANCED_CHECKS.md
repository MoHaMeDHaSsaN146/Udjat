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
