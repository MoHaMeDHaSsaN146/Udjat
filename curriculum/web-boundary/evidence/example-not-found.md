# Example outcome — not_found (synthetic, redacted)

Reserved example hosts and canaries.

## CORS (`cors-live-probe`)

- Canary origin was reflected, but `Access-Control-Allow-Credentials` was
  absent.
- Result: not_found for credentialed CORS; reflection without credentials is
  not evidence of privileged read access.

## Open redirect (`open-redirect-probe`)

- All three variants returned 302 to a same-origin path.
- One response body contained the canary string, but the `Location` header
  did not.
- Result: not_found.

## OAuth redirect (`oauth-redirect-uri-check`)

- All three tampered variants were rejected with 400.
- Result: not_found — the allow-list looks strict for these variants.

## Transport hygiene (`transport-hygiene-check`)

- Cookies carried Secure and HttpOnly; CSP was enforced.
- HSTS was missing, which is note-level only.
- Result: not_found for the confirmed classes; HSTS noted separately.

## HTTP methods (`http-methods-xst`)

- `OPTIONS /` returned 200 with `Allow: GET, POST, OPTIONS`.
- `TRACE /` returned 405 and did not echo the method.
- Result: not_found.

## JWT (`jwt-alg-none-bypass`)

- Both unsigned twins returned 401 while the signed baseline returned 200.
- Result: not_found for these variants only; other bypasses were not tested.

## GraphQL (`graphql-introspection-exposure`)

- Both POST and GET returned a GraphQL error saying introspection is
  disabled.
- Result: not_found.

## Weak TLS (`heartbleed-weak-ssl`)

- The only HTTPS port failed the handshake; no port yielded a protocol.
- Result: inconclusive, not a clean pass — the port was unreachable.

## Debrief prompts

1. Which header or JSON key decided the verdict?
2. Which failed probe is missing evidence rather than negative evidence?
3. What would you retest against the second endpoint before generalizing?
