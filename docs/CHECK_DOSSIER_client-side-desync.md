MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `client-side-desync`

Classification: **critical**
Reason: it makes a victim's browser poison its own connection to the site; the
effect lands in another user's session state.

Category: CONFIG
Draft/YAML: not authored
Scope line: a lab you own, with a browser profile you can throw away.

## 1. What would be sent

The mechanism is a request whose body the front end does not fully consume, so
the remainder becomes the start of the **next** request on the browser's own
connection. It needs a page on the target origin that runs a script you control
(or a lab page that does), and a request shape the browser will send with a
body the server under-reads.

```bash
# 1. confirm the server accepts a request with a body it may not consume
curl -i -sS -X POST '<TARGET>/<ECHO_ROUTE>' \
  -H 'Content-Type: text/plain' --data '<MARKER>'

# 2. from the browser console on a page of the target origin, send the same
#    request with fetch and a trailing partial request in the body:
#    fetch('<TARGET>/<ECHO_ROUTE>', {method:'POST', body:'<MARKER>GET <NEXT_PATH> HTTP/1.1\r\nHost: <HOST>\r\n\r\n'})
#    then issue one more ordinary fetch on the same page

# 3. observe the second fetch's response in the browser network panel
```

The trailing text is inert: it names a route on the same origin, not another
host, and it carries no credentials.

## 2. Expected result if the target is weak

- The second fetch returns the response of `<NEXT_PATH>`, or the connection
  stalls and only a reload recovers it — the browser's connection carried a
  request the page never made.
- A `CONNECTION_RESET` on the second fetch, with the first still answered, is
  also consistent with the front end dropping the poisoned remainder; record it
  as inconclusive, not confirmed.
- The server's own parser counts (fixture contract) must already disagree for
  the same shape; without that, the browser test cannot attribute the effect.

## 3. Distinguishing a false positive

- Browser extensions, service workers and cached responses can change the second
  fetch; run in a clean profile with the cache disabled.
- A second fetch that returns the target page's own error is not the other
  route; compare the body with a direct request to `<NEXT_PATH>`.
- HTTP/2 connections do not carry the HTTP/1 framing that makes this work; the
  test must be on an HTTP/1 connection (check the protocol column in the network
  panel).
- Repeat with the trailing request removed: if the second fetch still changes,
  the cause is not desync.

## 4. Limits and warnings

- Use a throwaway browser profile and a lab account; a poisoned connection can
  send the next request with the victim's cookies.
- Do not point the trailing request at a route that changes state — a GET on a
  read-only path only.
- One page, two fetches, one repeat. Clear the profile afterwards.
- Never run this against a third party's site or a shared browser session.

## 5. Raw evidence to keep

- The console script as executed (redact cookies).
- The network panel entries for both fetches: protocol, status, body excerpt.
- The same two requests with the trailing part removed, as the control.
- The fixture's consumed-bytes disagreement for the shape, if you have it.
