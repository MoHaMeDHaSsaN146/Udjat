MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `prototype-pollution-server`

Classification: **critical**
Reason: changes process-wide object state; the effect outlives the request and
can reach other users' responses.

Category: CONFIG
Draft/YAML: not authored
Scope line: an isolated lab instance the operator can restart; never a shared
deployment.

## 1. What would be sent

```bash
# baseline: the field with a benign value
curl -i -sS -X POST '<TARGET>/<OBJECT_ROUTE>' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: <operator session>' \
  --data '{"<FIELD>":"udjat-baseline"}'

# probe: the same field, carrying the merge path
curl -i -sS -X POST '<TARGET>/<OBJECT_ROUTE>' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: <operator session>' \
  --data '{"<FIELD>":{"__proto__":{"<INHERITED_KEY>":"udjat-polluted"}}}'
```

Variants: `constructor.prototype`, `constructor[prototype]` (form-encoded),
and a nested object name the merge library is known to walk.

## 2. Expected result if the target is weak

- A later, unrelated request inherits the value: the same key appears in a
  response that never received the probe (process-wide default).
- A settings/health/status endpoint that echoes configuration shows the key.
- A second object created after the probe carries the polluted default.

The signal is the value appearing **outside** the object that was written.

## 3. Distinguishing a false positive

- The key reflected only inside the same object's response is normal field
  storage, not pollution.
- A per-request copy (fresh process per request) never shows inheritance; the
  control request must be a different route or a new object.
- A WAF that rejects the body returns an error page, not the key.
- Restart the instance and confirm the value is gone, then repeat once.

## 4. Limits and warnings

- Side effects: process-wide defaults change until restart; a poisoned default
  can alter authorization or pricing for other requests.
- Restart the lab immediately after the probe; never run this against a shared
  deployment.
- Request budget: 4 requests (baseline, probe, read-back, restart check).
- Do not use a key that the application acts on (roles, limits, prices) — use
  a neutral key that only appears in output.

## 5. Raw evidence to keep

- The probe request and its status.
- The read-back response that shows the inherited key, with its route.
- The post-restart response proving the value disappeared.
