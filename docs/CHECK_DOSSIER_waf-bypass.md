MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `waf-bypass`

Classification: **critical**
Reason: the probe is read-only, but the answer decides whether an edge filter
can be routed around; acting on a gap is a separate, operator-approved step.

Category: CONFIG
Draft/YAML: not authored
Scope line: the operator's own lab instance, or an engagement where the edge
filter is in scope. Never a third-party scrubbing service.

## 1. What would be sent

The marker must be a value the application itself echoes or reports. Establish
that first; without it, every variant below is unreadable.

```bash
# baseline — the marker reaches the app and comes back
curl -i -sS '<TARGET>/<ECHO_ROUTE>?<PARAM>=<MARKER>'

# variant A — parameter name repeated (front-end keyed on the first, app reads the last)
curl -i -sS '<TARGET>/<ECHO_ROUTE>?<PARAM>=<MARKER>&<PARAM>=<MARKER>'

# variant B — the same marker, percent-encoded once more
curl -i -sS '<TARGET>/<ECHO_ROUTE>?<PARAM>=%3C%4D%41%52%4B%45%52%3E'

# variant C — a segment separator the app normalises and the filter may not
curl -i -sS '<TARGET>/<ECHO_ROUTE>/<MARKER>;/..%2f<ECHO_ROUTE>?<PARAM>=<MARKER>'

# variant D — the same body, declared as form, then as JSON
curl -i -sS -X POST '<TARGET>/<ECHO_ROUTE>' \
  -H 'Content-Type: application/x-www-form-urlencoded' --data '<PARAM>=<MARKER>'
curl -i -sS -X POST '<TARGET>/<ECHO_ROUTE>' \
  -H 'Content-Type: application/json' --data '{"<PARAM>":"<MARKER>"}'

# variant E — header case and duplication on the routing header
curl -i -sS '<TARGET>/<ECHO_ROUTE>' -H 'X-<ROUTING-HEADER>: <MARKER>'
curl -i -sS '<TARGET>/<ECHO_ROUTE>' -H 'x-<routing-header>: <MARKER>'
```

Each variant changes **one** thing. `<MARKER>` is a fixed, harmless string (a
word, not a payload). Do not send an attack string in any variant: the question
is whether the request reaches the application, not what it can do there.

## 2. Expected result if the target is weak

- The baseline echoes `<MARKER>`; a variant that reaches the app echoes the same
  marker, or produces the app's own 400/404/500 — i.e. the application answered.
- A variant answered with the edge filter's page (403/406/429 with a block body,
  a challenge page, or a connection reset) is covered by the filter.
- The finding is the **difference between variants**: one encoding/case/duplicate
  reaches the app while the canonical form is blocked. That difference is the
  filter's coverage gap, and it is what a reviewer needs to see.
- A variant that is blocked and one that reaches the app must be recorded as a
  pair, with the same marker, so the difference cannot be explained by content.

## 3. Distinguishing a false positive

- A 400 from the application is **not** a block — it is the app reading and
  rejecting the value. Compare the body with the baseline: a filter page names
  the rule or shows a challenge; the app's error names its own parser or field.
- A 429 is rate limiting, not filtering; wait, and do not treat it as coverage.
- A cached response can hide the difference: send each variant once with a
  cache-busting query value and record the response headers.
- If the baseline does not echo the marker, stop — the route is wrong, not the
  filter.
- A variant rejected for a reason unrelated to the marker (missing auth, wrong
  method) proves nothing; fix the baseline first.

## 4. Limits and warnings

- At most 8 requests (1 baseline + 7 variants), then stop.
- No oversized body, no slow-loris, no repeated retries: only the small marker.
- Do not attempt to defeat the filter with a real attack payload, and do not
  probe a filter that is not in the engagement's scope.
- Rotate any session used here; the requests are read-only but a shared session
  must not be reused for the follow-up test.
- If any variant changes application state (a write route was chosen by mistake),
  stop and restore it.

## 5. Raw evidence to keep

- The exact bytes sent per variant (method, path, headers, body) and the status.
- The response body excerpt showing either the echoed marker or the filter page.
- A one-line table: variant, status, who answered (app / filter / unknown).
