MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `single-packet-race`

Classification: **critical**
Reason: it aims several state-changing requests at one instant; the outcome is a
real state change (a duplicated redemption, an over-issued resource).

Category: BUSLOGIC
Draft/YAML: not authored
Scope line: a disposable canary resource on a lab you own, with a reset path.

## 1. What would be sent

The primitive is timing, not concurrency: the last byte of several requests is
held back, then released together so the server receives them in the same
window. A thread pool cannot produce that window, and a virtual machine's
scheduler adds jitter of the same order as the window.

```
# The operator's client must support:
#   - one connection per request, HTTP/2, headers sent, body withheld;
#   - a barrier that releases the final DATA frame of every request at once;
#   - a canary resource that is created for this test and deleted afterwards.
#
# Sequence (no shell equivalent; use the client described above):
#   1. create N disposable canary resources, capture their identifiers;
#   2. build N requests that each redeem one canary, hold the last byte;
#   3. release the N last bytes inside one scheduling window;
#   4. read back the canaries: how many redemptions did the server accept?
```

`N` is 2 to 10 and is stated before the test. The endpoint must be one whose
repetition is observable (a single-use code, a coupon, a vote) and whose state
can be restored.

## 2. Expected result if the target is weak

- More than one redemption succeeds for the same canary, or the count of
  successful operations exceeds the number of distinct resources.
- A server that serialises the state change (a row lock, a unique constraint)
  answers exactly one success and N−1 conflicts — that is the healthy result.
- The evidence is the read-back after the burst, not the burst's status codes:
  a 200 on every request can still be one real redemption.

## 3. Distinguishing a false positive

- Two successes can come from a retry or a duplicated click; the canary must be
  created inside the test and read once.
- A load balancer that routes the N requests to different backends can produce a
  race that a single backend would not — record the topology, do not generalise.
- Clock skew between your barrier and the server makes the window unknowable;
  if the effect disappears when the same requests are sent sequentially, that is
  the control, and it is required.
- A 5xx on part of the burst is not proof of a race; it is an error.

## 4. Limits and warnings

- N ≤ 10, one burst, one read-back, one sequential control. Never repeat the
  burst to "make sure" — that is the overrun.
- Use a resource created for this test; never a real coupon, balance or vote.
- Restore or delete every canary afterwards, and record the cleanup.
- This primitive is timing-dependent: a result that does not reproduce is not a
  finding, and one that reproduces only on a laptop is reported as such.

## 5. Raw evidence to keep

- The exact release barrier and N, and the client's own timestamps.
- Per-request status and the read-back of every canary.
- The sequential control with the same requests.
- The cleanup confirmation and the topology (single backend or load balanced).
