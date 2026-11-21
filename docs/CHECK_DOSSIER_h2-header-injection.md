MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `h2-header-injection`

Classification: **critical**
Reason: a CR/LF that survives into the HTTP/1 translation injects a header or a
request line; the effect is a framing change on a shared connection.

Category: CONFIG
Draft/YAML: not authored
Scope line: an isolated lab chain you own; never a shared edge.

## Why this is a dossier and not a fixture detector

Measured on the execution host: the HTTP/2 implementation we use **accepts** a
CR/LF in an outgoing header value, and the same implementation **rejects** it on
receive while parsing the header block (RFC 9113 forbids it). A spec-conforming
HTTP/2 fixture therefore cannot reproduce the differential — the server refuses
the frame before any application parser sees it. Building one would require a
raw HPACK writer that deliberately ignores the protocol's validation, which is
an attack client, not a detector.

So the class stays here, with the exact request an operator can build, instead
of being faked in the fixture.

## 1. What would be sent

```
# The client must write HTTP/2 header blocks without the library's CR/LF
# validation, then downgrade to HTTP/1 at the backend. Shape:
#   :method POST
#   :path   /<ROUTE>
#   x-canary: <MARKER>\r\n<INJECTED-HEADER>: 1
#
# Sequence:
#   1. one normal request to <ROUTE>, record the response;
#   2. one request with the CR/LF in the header value;
#   3. one normal request on the same front-end connection;
#   4. compare the backend's view of step 2's headers (its log or echo route)
#      with what was sent.
```

`<INJECTED-HEADER>` is a name the backend logs and the application ignores, such
as a trace header. No second request line is injected, and no credential is
carried.

## 2. Expected result if the target is weak

- The backend's echo or log shows `<INJECTED-HEADER>` as a real header, or shows
  the value split across two lines — the CR/LF survived the translation.
- Step 3's response changes because the front end treated the injected bytes as
  the start of the next request; that is queue poisoning (see the separate
  dossier) and is recorded separately.
- A 400/`PROTOCOL_ERROR` from the front end, with the backend seeing nothing, is
  the healthy result.

## 3. Distinguishing a false positive

- A backend that logs the raw header value verbatim is not vulnerable; check
  whether the injected name becomes a **separate** header in its parsed view.
- A front end that normalises the value before forwarding (percent-encoding it)
  breaks the injection; the parsed view shows one header, not two.
- HTTP/2 to HTTP/2 chains do not translate to HTTP/1; the class does not apply.
- Repeat with a value that contains a tab instead of CR/LF: if both are treated
  the same, the parser is normalising, not splitting.

## 4. Limits and warnings

- Four requests, one chain, one injected name.
- This can poison the connection for the next user; stop at the first parsed-view
  evidence and do not inject a second request line.
- Only on a lab chain you control; restore the front end afterwards.
- The absence of a spec-conforming server that accepts this is a limitation of
  the test, not evidence that no product behaves this way.

## 5. Raw evidence to keep

- The exact header block sent (redacted) and the client's own framing log.
- The backend's parsed header view, before and after.
- The front end's status for step 2 and the fourth request's response.
- The restore confirmation.
