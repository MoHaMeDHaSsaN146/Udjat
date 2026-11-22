# Real-source angles — the swapped section (agent-1's seven categories)

This file is **not** a replacement for the 11-21 corpus. It adds angles that the
11-21 pass did not name, each tied to a source that was opened and checked on
2026-11-22. The scenario body stays abstract: no product, company or live
domain appears in it; the source column is provenance only.

**Honesty about volume.** The 11-21 pass wrote 1,570 scenarios. This file has
28; it does not claim to exceed that volume. The value here is that every angle
comes from a named lab, research paper or advisory that shows the mechanism,
not from inventing another variant of a known pattern.

**Source check.** Every URL below returned HTTP 200 on 2026-11-22, except the
topic pages used as the canonical index for a named lab (the all-labs index and
the OAuth OpenID page). There are 28 angles and 26 unique source URLs. The PortSwigger Academy index itself reports 31 categories / 326 labs;
that count is used in the audit report.

---

## AUTHN

| ID | Angle | Signal | Expected | Source |
|---|---|---|---|---|
| A1 | JWT header carries its own `jwk`; the verifier trusts the embedded public key instead of a configured one. | A token signed with the attacker's private key validates while the header still contains `jwk`. | Authentication bypass with no secret to guess. | https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-jwk-header-injection |
| A2 | `kid` is used as a file path; point it at a path that resolves to an empty key. | A token signed with the empty string validates. | Forge any identity from an empty HMAC key. | https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-kid-header-path-traversal |
| A3 | The social-linking callback has no `state`; an attacker starts the link with their own social account and hands the callback to the victim. | The victim's account ends up bound to the attacker's social identity. | Account takeover through forced profile linking. | https://portswigger.net/web-security/oauth/lab-oauth-forced-oauth-profile-linking |
| A4 | The implicit-flow client trusts a `user_id` (or profile field) posted by the browser instead of deriving it from the access token. | Changing the id returns another user's data. | Impersonation without touching the token. | https://portswigger.net/web-security/oauth/lab-oauth-authentication-bypass-via-oauth-implicit-flow |
| A5 | The reset link is built from `X-Forwarded-Host`; the request itself is legitimate. | The mailed link points at a host the attacker controls. | Reset token theft when the victim clicks. | https://portswigger.net/web-security/host-header/exploiting |

## AUTHZ

| ID | Angle | Signal | Expected | Source |
|---|---|---|---|---|
| Z1 | A multi-step action checks the role on the first step but not on the last one. | The final request is accepted directly, without the earlier steps. | Role or state change with a low-privilege session. | https://portswigger.net/web-security/access-control/lab-multi-step-process-with-no-access-control-on-one-step |
| Z2 | The front controller blocks a path but honours `X-Original-URL` / `X-Rewrite-URL` on the back end. | A request to a permitted path with `X-Original-URL: /admin` returns the admin page. | URL-based access-control bypass. | https://portswigger.net/web-security/access-control/lab-url-based-access-control-can-be-circumvented |
| Z3 | An admin action is restricted by method (POST only) but the handler accepts GET. | A GET to the admin action performs it. | Method-based bypass, and a CSRF primitive. | https://portswigger.net/web-security/access-control/lab-method-based-access-control-can-be-circumvented |
| Z4 | The profile update accepts a role field the form never shows. | The response or a re-read shows the elevated role. | Vertical privilege escalation by mass assignment. | https://portswigger.net/web-security/access-control/lab-user-role-can-be-modified-in-user-profile |
| Z5 | An object read redirects to a URL that embeds the requested user id and leaks data in the `Location` header. | The redirect target contains another user's data. | IDOR without reading the body. | https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-data-leakage-in-redirect |

## INPVAL

| ID | Angle | Signal | Expected | Source |
|---|---|---|---|---|
| I1 | A JSON login accepts an object instead of a string; `{"$ne": null}` matches the first user. | Login succeeds with no valid password. | NoSQL operator authentication bypass. | https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-bypass-authentication |
| I2 | A `$where` value is evaluated as JavaScript; a boolean or time condition is observable. | The response changes with a character-by-character predicate. | Data extraction without a SQL engine. | https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-data |
| I3 | An SVG upload is parsed as XML; the image contains an external entity. | The rendered or stored image contains a local file's content. | File read through an image-processing path. | https://portswigger.net/web-security/xxe/lab-xxe-via-file-upload |
| I4 | A single data value is embedded into a server-side XML document; a full DOCTYPE is impossible, but `xi:include` is honoured. | The included file's content appears in the response. | File read when only one field is controllable. | https://portswigger.net/web-security/xxe/lab-xinclude-attack |
| I5 | A template expression is evaluated in an unknown engine; arithmetic with two random operands identifies it. | The product of the two operands appears in the response. | Template injection, then engine-specific escalation. | https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-in-an-unknown-language-with-a-documented-exploit |

## Server / Network

| ID | Angle | Signal | Expected | Source |
|---|---|---|---|---|
| N1 | The WebSocket handshake authenticates only by cookie and does not check `Origin`. | A handshake with a foreign `Origin` returns 101 and a valid accept digest. | Cross-site WebSocket hijacking: two-way access as the victim. | https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking/lab |
| N2 | The handshake trusts `X-Forwarded-For` for an IP allowlist. | A foreign `Origin` plus a spoofed forwarding header reaches the privileged socket. | Handshake-level access-control bypass. | https://portswigger.net/web-security/websockets/lab-manipulating-handshake-to-exploit-vulnerabilities |
| N3 | The front end routes on `Host`; an internal hostname is reachable through the public listener. | The response is the internal service's page, not the public one. | Routing-based SSRF. | https://portswigger.net/web-security/host-header/exploiting/lab-host-header-routing-based-ssrf |
| N4 | An HTTP/2 front end downgrades to HTTP/1.1 and reuses a header name that the back end treats differently. | A smuggled prefix affects the next request on the connection. | Request queue poisoning; manual/dossier only. | https://portswigger.net/research/http2 |

## Identity / Federation

| ID | Angle | Signal | Expected | Source |
|---|---|---|---|---|
| F1 | The response carries two assertions; the signature covers the first and the service provider reads the second. | The unsigned assertion's identity is accepted while the signed one is ignored. | Signature wrapping, not a broken signature. | https://portswigger.net/research/the-fragile-lock |
| F2 | `redirect_uri` points at a whitelisted page that is itself an open redirect or a proxy page. | The authorization code or token arrives at the attacker's host through the trusted page. | Account takeover without breaking the redirect allowlist. | https://portswigger.net/web-security/oauth/lab-oauth-stealing-oauth-access-tokens-via-a-proxy-page |
| F3 | The OpenID Connect client does not bind the ID token to the request (`nonce`) or to the client (`aud`). | A token minted for another client or request is accepted. | Login CSRF / mix-up between clients. | https://portswigger.net/web-security/oauth/openid |

## Cryptography

| ID | Angle | Signal | Expected | Source |
|---|---|---|---|---|
| C1 | HS256 uses a human-memorable secret; the token is cracked offline, never online. | The secret appears in a wordlist and a re-signed token validates. | Full token forgery. | https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-weak-signing-key |
| C2 | The verifier accepts RS256 and HS256; the public key is used as the HMAC secret. | A token signed with the public key as an HMAC secret validates. | Algorithm-confusion forgery. | https://portswigger.net/web-security/jwt/algorithm-confusion |
| C3 | CBC decryption distinguishes a padding error from a MAC error by response or timing. | One modified block produces a different error class than another. | Padding oracle; byte-at-a-time decryption. | https://www.nccgroup.com/research/cryptopals-exploiting-cbc-padding-oracles |

## Serialization

| ID | Angle | Signal | Expected | Source |
|---|---|---|---|---|
| S1 | A cookie carries a Java serialized stream (`rO0AB`); the class path is user-controlled. | A changed object produces a class-loading or gadget error before any business logic runs. | Deserialization RCE; dossier, no payload. | https://portswigger.net/web-security/deserialization |
| S2 | A cookie carries a PHP serialized object (`O:...`); a magic method runs on wake-up. | A changed property changes a filesystem or include path. | PHP object injection; dossier, no payload. | https://portswigger.net/web-security/deserialization |
| S3 | Two JSON parsers read the same body; one keeps the last duplicate key, the other the first. | A `role` sent twice is `user` to the gate and `admin` to the business logic. | Parser-differential authorization bypass. | https://portswigger.net/web-security/deserialization |

---

## What was deliberately not turned into a probe

- A1/A2/C1/C2: forging or re-signing a token is an authentication bypass. The
  existing `jwt_claims_probe` reviews the header offline; the forgery stays a
  dossier.
- N1 is now `websocket_origin_probe` (two handshakes, no frame). N2 needs a
  spoofed forwarding header and a privileged socket; the handshake is safe, the
  message is not, so the message stays manual.
- F1 is now `saml_wrap_probe` (offline structural review). F2 needs a victim
  browser and a real authorization code; dossier.
- S1/S2 are dossiers: any payload is code execution. S3 needs two real parsers
  in the same request path; the existing `parser_type_confusion_probe` covers
  the observable half.
