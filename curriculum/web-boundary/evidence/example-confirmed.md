# Example outcome — confirmed (synthetic, redacted)

Reserved example hosts and canaries. No real cookies, tokens or private
responses are present.

## CORS (`cors-live-probe`)

- Baseline `https://api.example.test/profile` returned 200.
- Canary-origin GET returned 200 with
  `Access-Control-Allow-Origin: https://udjat-canary.invalid` and
  `Access-Control-Allow-Credentials: true`.
- Result: confirmed policy observation. No authenticated data read was tried.

## Open redirect (`open-redirect-probe`)

- `https://app.example.test/login?next=/home` returned 302 for the
  protocol-relative variant with `Location: //example.org/`.
- The redirect was not followed and example.org was never contacted.
- Result: confirmed for the `next` parameter.

## OAuth redirect (`oauth-redirect-uri-check`)

- The foreign-domain variant was accepted: `Location` host `example.org`.
- The other two variants were rejected.
- Result: confirmed — allow-list is not strict for this client.

## Transport hygiene (`transport-hygiene-check`)

- `https://app.example.test/` returned 200 with a session cookie missing
  `HttpOnly`; CSP was enforced; HSTS was present.
- Cookie names only; no values recorded.
- Result: confirmed cookie-attribute gap.

## HTTP methods (`http-methods-xst`)

- `OPTIONS /` returned `Allow: GET, POST, OPTIONS, TRACE`.
- `TRACE /` returned 200 and echoed the request method.
- Result: confirmed XST-relevant TRACE exposure.

## JWT (`jwt-alg-none-bypass`)

- Anonymous: 401. Invalid signature: 401. Original token: 200 with a
  private body.
- The three-segment `alg=none` twin returned the same 200 and the same body.
- Result: confirmed for this token/endpoint; account identity still checked
  by a human.

## GraphQL (`graphql-introspection-exposure`)

- POST returned 200 JSON with `data.__schema.types` containing 42 type names.
- No pagination or mutation was attempted.
- Result: confirmed unauthenticated introspection.

## Weak TLS (`heartbleed-weak-ssl`)

- Port 8443 negotiated TLS 1.0 with a 3DES cipher.
- No vulnerable OpenSSL version was fingerprinted, so Heartbleed was not
  claimed.
- Result: confirmed weak TLS configuration on 8443.

## Reporting notes

- "Policy observation", "weak TLS" and "unsigned token accepted" are separate
  claims. None is upgraded to data access or to Heartbleed in this example.
