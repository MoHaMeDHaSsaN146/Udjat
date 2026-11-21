MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossiers — WSTG batch (21)

One section per row that cannot be a detector. Each has a concrete request, the
one value to change, and the comparison that turns the response into a verdict.
Placeholders: `TARGET`, `ACCOUNT_A`/`ACCOUNT_B` (two disposable accounts),
`SESSION_A`/`SESSION_B`, `TOKEN` (a token issued to your own account).

---

## §1 IDNT-02 — registration abuse

**Send:** `POST /register` twice with the same email, different case
(`a@x.test` then `A@X.TEST`).
**Change:** only the case of the address.
**Compare:** the second response. A second account created, or a "already
registered" that names the address, are both findings (duplicate identity / enumeration).
**Stop:** after the second request. Do not attempt to log in to the duplicate.

## §2 IDNT-03 — provisioning endpoint

**Send:** `GET /scim/v2/Users` and `GET /api/admin/users` with `SESSION_A` (a
non-admin account).
**Change:** nothing; the account is the variable.
**Compare:** 200 with a user list against 401/403. A 200 for a non-admin is a
broken function-level authorization, not a provisioning feature.
**Stop:** one request per path.

## §3 ATHN-02 — default credentials

**Send:** one `POST /login` with the product's documented default pair, then one
with a deliberately wrong password.
**Change:** the password only.
**Compare:** a session issued for the default pair is a finding; both denied is
negative. The wrong-password request proves the endpoint is not accepting
everything.
**Stop:** two attempts. Never loop a credential list: that is a lockout and a
brute force.

## §4 ATHN-08 — security questions

**Send:** start the reset flow for `ACCOUNT_A` and stop at the question page.
**Change:** nothing; read the questions.
**Compare:** the question set. A question answerable from public data (mother's
maiden name, first school) is the finding; a free-text secret is not.
**Stop:** before answering. Answering starts the reset.

## §5 ATHN-09 — password reset token

**Send:** request a reset for `ACCOUNT_A`, capture the link, and read the token.
**Change:** one character of the token, then replay.
**Compare:** a token that still works after a character change, or that works
twice, or that resets `ACCOUNT_B`, is the finding. A token that is a predictable
encoding of the address (base64/hex) is the same finding without the replay.
**Stop:** one mutation, one replay.

## §6 ATHN-10 — alternative channel

**Send:** `POST /login` on the web flow and on the mobile/legacy flow with the
same `ACCOUNT_A`.
**Change:** the endpoint only.
**Compare:** the controls each applies — lockout, MFA, captcha. The weaker
channel is the finding.
**Stop:** one attempt per channel.

## §7 ATHN-11 — MFA

**Send:** log in with `ACCOUNT_A` (MFA enabled) and capture every `Set-Cookie`
before the second factor is submitted.
**Change:** nothing; replay the pre-MFA cookie against a protected page.
**Compare:** a full session before the factor is the finding. A cookie that is
only accepted by the MFA page is not.
**Stop:** one replay.

## §8 ATHN-12 — SAML

**Send:** a SAML response for `ACCOUNT_A` to the assertion consumer, with the
`NameID` changed to `ACCOUNT_B` and the signature left in place.
**Change:** one character inside the signed assertion.
**Compare:** acceptance means the signature is not verified over the assertion
(XSW or no validation). A rejection is negative.
**Stop:** one mutated assertion; never touch a production IdP.

## §9 ATHN-13 — passkeys

**Send:** register a passkey for `ACCOUNT_A`, then authenticate with the
`userHandle` of `ACCOUNT_B` in the assertion.
**Change:** the user handle only.
**Compare:** a session for B means the handle is trusted without binding. A
rejection is negative.
**Stop:** one assertion.

## §10 ATHN-14 — OIDC relying party

**Send:** the authorization request with `redirect_uri` set to a path on your own
listener, and again with the registered one but `state` removed.
**Change:** one parameter per request.
**Compare:** a code delivered to the unregistered URI, or an accepted callback
with no `state`, is the finding.
**Stop:** two requests; never complete the code exchange at the listener.

## §11 ATHZ-05.1 — OAuth authorization server

**Send:** the token request with `grant_type=authorization_code` and a code
issued to a different client.
**Change:** the client identifier only.
**Compare:** a token issued across clients is the finding. Also check whether
`response_type=token` is accepted where only `code` is registered.
**Stop:** two requests.

## §12 ATHZ-05.2 — OAuth client

**Send:** the callback with a `code` for `ACCOUNT_A` and the client's own
`state`, then replay the same code.
**Change:** replay only.
**Compare:** a second token for the same code is the finding; so is a client
that accepts a token without checking `audience`.
**Stop:** one replay.

## §13 SESS-07 — session timeout

**Send:** `GET /account` with `SESSION_A`, note the time, wait past the declared
idle timeout, send the same request.
**Change:** time only.
**Compare:** a 200 after the timeout is the finding. Confirm the declared
timeout first from the response headers or the product's configuration; a
timeout you guessed is not evidence.
**Stop:** one replay after the wait.

## §14 SESS-08 — session puzzling

**Send:** start flow X (e.g. the reset form) with `ACCOUNT_A`'s identifier, then
call a page from flow Y (e.g. the profile) with the same session, without
completing X.
**Change:** the flow, not the session.
**Compare:** a page that renders A's data because X populated a shared session
variable is the finding. A page that asks for authentication again is not.
**Stop:** two requests.

## §15 SESS-11 — concurrent sessions

**Send:** log in twice with `ACCOUNT_A`, keep both cookies, then use the first
after the second login.
**Change:** the login count.
**Compare:** both cookies valid is the finding (no session cap). The first
invalidated is negative.
**Stop:** two logins, two requests.

## §16 INJT-10 — IMAP/SMTP injection

**Send:** a contact/feedback form whose value reaches a mail header, with
`ACCOUNT_A@x.test%0aBcc:ACCOUNT_B@x.test` in the address field.
**Change:** the newline only.
**Compare:** a copy arriving at B is the finding. A rejected address is
negative; a silently dropped Bcc is inconclusive.
**Stop:** one message, to accounts you own.

## §17 INJT-22 — prototype pollution

**Send:** `POST /api/profile` with `{"__proto__":{"json spaces":10}}` and then a
normal `GET` that returns JSON.
**Change:** the extra key only.
**Compare:** a later JSON response that is pretty-printed (or a property you
never sent appearing in it) is the finding.
**Stop:** one write, one read. Restore the profile afterwards.

## §18 BUSL-02 — forged requests

**Send:** a request the UI cannot produce — a quantity of `-1`, a price of `0`,
a step number skipped — captured from the UI flow and edited.
**Change:** one field per request.
**Compare:** acceptance of a value the UI forbids is the finding. A validation
error is negative.
**Stop:** one field per attempt; do not complete a purchase.

## §19 BUSL-03 — integrity checks

**Send:** the same request with a client-supplied total/price/hash changed by one
unit.
**Change:** the integrity value only.
**Compare:** the server recomputing and rejecting is negative; the server
trusting the client value is the finding.
**Stop:** one change.

## §20 BUSL-06 — workflow circumvention

**Send:** the final step of a multi-step flow (confirm/pay) directly, without
the earlier steps, with `SESSION_A`.
**Change:** the step order.
**Compare:** the final step completing is the finding. A redirect to the missing
step is negative.
**Stop:** one request; do not complete a payment.

## §21 BUSL-07 — misuse defences

**Send:** the same one-time action twice (coupon, vote, invite) with
`SESSION_A`, then once with `SESSION_B`.
**Change:** the actor and the repetition.
**Compare:** the action succeeding twice, or once per account with no other
limit, is the finding.
**Stop:** two attempts.

---

## Sign-off (applies to every section)

- [ ] target is in scope for this engagement
- [ ] the accounts are declared test accounts
- [ ] no payment, transfer or real message was completed
- [ ] any created object was cancelled or deleted
- [ ] the comparison control was run alongside the probe
