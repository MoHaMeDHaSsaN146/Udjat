MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `limit-overrun-race`

Classification: **critical**
Reason: it spends a quota or redeems a single-use value, which is a real,
persistent state change.

Category: BUSLOGIC
Draft/YAML: not authored
Scope line: a disposable account and a canary resource on a lab you own.

## 1. What would be sent

Two independent shapes, each with a sequential control:

```bash
# A. quota overrun: the same limited action, sent together
#    (the burst count is fixed at 3, then read the quota counter)
#    request 1..3 in parallel, then:
curl -i -sS '<TARGET>/<QUOTA_ROUTE>' -H 'Cookie: <ACCOUNT_A_SESSION>'

# B. single-use redemption: the same code twice, in parallel
#    request 1 and 2 carry the same <CODE>, then read the resource state
curl -i -sS -X POST '<TARGET>/<REDEEM_ROUTE>' \
  -H 'Cookie: <ACCOUNT_A_SESSION>' --data 'code=<CODE>'
```

The parallel part is the check; a shell loop sends them one after another and
proves nothing. Use the smallest count that can overrun the limit (limit + 1,
capped at 3).

## 2. Expected result if the target is weak

- **Quota:** the counter moves by more than the allowed increment, or the action
  succeeds after the quota should be exhausted.
- **Redemption:** the read-back shows two redemptions of one code, or the
  account holds two grants that a single code should produce once.
- The healthy result is one success and the rest rejected with a conflict or a
  quota error, and a counter that matches the limit.

## 3. Distinguishing a false positive

- The quota counter may be eventually consistent; read it twice, five seconds
  apart, before concluding.
- A retry from the client library can duplicate a request that the server
  deduplicated correctly — check for an idempotency key in the response.
- The same action sent sequentially must not overrun; if it does, the limit is
  simply wrong and the race is not the finding.
- Two grants can come from a pre-existing balance; start from a known counter
  and record it.

## 4. Limits and warnings

- At most `limit + 1` requests, capped at 3, one burst.
- Never test on a real coupon, balance or entitlement; create a canary.
- The state change is real: restore the counter or delete the grants afterwards
  and record it.
- Do not repeat the burst after a failure; report the single attempt.

## 5. Raw evidence to keep

- The counter before and after, with the timestamps.
- Each request's status and the read-back of the resource.
- The sequential control.
- The restore step and its confirmation.
