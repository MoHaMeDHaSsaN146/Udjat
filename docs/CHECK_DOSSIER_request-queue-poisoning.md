MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `request-queue-poisoning`

Classification: **critical**
Reason: the next request on the shared connection is consumed by another user's
session — a state-changing, cross-user effect.

Category: CONFIG
Draft/YAML: not authored
Scope line: an isolated lab chain you control end to end (front end plus
backend), never a shared production proxy.

## 1. What would be sent

Only after the framing differential is already established on the **same**
chain. `VICTIM` is a second browser or script you control; `FIRST` is the
tunnelled request prefix.

```bash
# 1. baseline: one normal request, note the exact response and the connection
curl -i -sS --http1.1 '<TARGET>/<ECHO_ROUTE>?<PARAM>=<MARKER>'

# 2. tunnelled probe: a declared length that the front end honours and the
#    backend does not (use the class the differential already showed)
printf 'POST <PATH> HTTP/1.1\r\nHost: <HOST>\r\nContent-Length: 6\r\n'\
'Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET <NEXT_PATH> HTTP/1.1\r\n'\
'Host: <HOST>\r\n\r\n' | openssl s_client -quiet -connect <HOST>:<PORT>

# 3. immediately after step 2, the victim sends one normal request
#    from its own client and the response is inspected
```

Steps 2 and 3 must share the connection the front end keeps to the backend. A
probe that opens a new front-end connection each time proves nothing.

## 2. Expected result if the target is weak

- Step 1 answers normally, and the next request on the poisoned queue gets the
  response that belonged to `<NEXT_PATH>` — the victim sees another route's
  body, or its own request never reaches the app.
- The differential must already be established by the fixture harness: a
  consumed-bytes mismatch between front and back for this exact chain and class.
- A single 400 or a closed connection is not proof; the proof is the **next
  request's** answer changing, reproducibly, with the victim as the control.

## 3. Distinguishing a false positive

- A front end that answers 400 and closes has rejected the framing; the queue is
  intact.
- A load balancer that reuses connections across clients makes the effect look
  random — repeat step 2/3 three times with a fresh victim request each time;
  only a repeatable cross-request effect counts.
- The victim's response changing because of caching, not queueing, is ruled out
  by sending the victim request with a cache-busting value and by checking
  `Age`/`X-Cache`.
- Never infer poisoning from timing alone; timing is context, not evidence.

## 4. Limits and warnings

- This can disrupt every user of the chain. Stop after the first reproduced
  cross-request effect and do not chain it into a second victim.
- One tunnelled prefix, one victim request, three repeats at most.
- Run only on a lab chain you own; do not touch a third-party edge.
- Restore the chain (restart the front end) after the test, and record that you
  did.

## 5. Raw evidence to keep

- The exact bytes of step 2, and the front end's raw response.
- The victim's request and its response, with the timestamp and the connection
  identifier if the client exposes one.
- The framing differential that motivated the test (class and consumed counts).
- The restore step and its confirmation.
