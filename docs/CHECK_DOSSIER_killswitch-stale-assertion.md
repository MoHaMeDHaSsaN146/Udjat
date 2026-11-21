MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `killswitch-stale-assertion`

Classification: **high** (P1–P2)
Reason: `AUTHN` — the bypass depends on replaying a request that was valid
before a security control was switched off, and the backend still trusting the
claim it carries (`fraud_checked`, `mfa_verified`, `risk_scored`). Replaying a
captured body can approve or create something, so the scanner does not do it.

Category: `AUTHN`
Draft/YAML: `not authored`
Scope line: a target you own or are explicitly authorized to test, with a
disposable account, and an operator who knows whether the control is currently
on or off.

## 1. What would be sent

This is a comparison, not a single request:

1. With the control **enabled**, capture a normal request that carries the
   assertion the control sets (for example a checkout or step-up call).
2. With the control **disabled** by the operator (a kill-switch, a flag, a
   rollback), replay the captured request unchanged.

```bash
curl -i -X POST 'https://TARGET/api/checkout' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: <YOUR_SESSION>' \
  --data '<CAPTURED_BODY_WITH_THE_ASSERTION>'
```

## 2. Expected if the target is weak

The replayed request is accepted while the control is off: the order is placed,
the step-up is skipped, or the risk check is recorded as passed. The response
looks identical to the one from when the control was on.

## 3. How to tell it apart from a false positive

A control that is off *and* whose downstream service re-checks independently
will reject the replay with the same error a fresh request gets. The finding
needs the replay to succeed **and** the fresh request (without the assertion) to
fail. If both succeed, the control was not the only gate; if both fail, the
assertion is not trusted.

## 4. Limits and warnings

- The replay can create an order or a payment. Use the smallest possible
  amount, a test account, and a target you own.
- Timing matters: capture and replay must straddle the actual flag transition.
  A replay hours later proves nothing if the control came back on.
- Do not attempt this on a live fraud or payment system.

## 5. Human sign-off

- [ ] the operator confirmed the flag state before and after
- [ ] the account is disposable
- [ ] any created object can be cancelled
- [ ] the fresh-request control was run as well as the replay
