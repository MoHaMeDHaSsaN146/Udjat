MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `sso-account-linking`

Classification: **critical**
Reason: AUTHN and account state — a federated identity can be mapped onto an
existing account, and the flow issues or replays a session.

Category: AUTHN
Draft/YAML: not authored
Scope line: the operator's own disposable identity provider and two throwaway
accounts on `<target>`; never a real user's address.

## 1. What would be sent

Capture the full authorize request from the browser first, then replay it.

```bash
# baseline: the operator's own second identity, expected to land in its own account
curl -i -sS '<AUTHORIZE_URL>' \
  -H 'Cookie: <operator session>' --data-urlencode 'state=<state>'
```

Variants, one at a time:

1. `redirect_uri` — append a path segment, then a different host, then a
   userinfo/`@` form: `?redirect_uri=<TARGET>/cb/../x`.
2. `state` — remove it; then replay a value captured from a previous flow.
3. `subject`/`email` claim — present an assertion whose address equals an
   existing account's address but whose issuer is the disposable provider.
4. `assertion` — send it unsigned, then with the signature stripped, then with
   the `Signature` element removed entirely.

## 2. Expected result if the target is weak

- The code or the session is issued for the pre-existing account, not for the
  identity that just authenticated (claim collision / linking without consent).
- `redirect_uri` is accepted for a host that is not registered, or matched by
  prefix (`<registered-host>.attacker` passes a `startswith` check).
- A flow with no `state` completes, so a cross-site request can finish it.
- An unsigned or re-signed assertion is accepted (SAML), or the token audience
  is not checked (OIDC).

The signal is an account identifier in the session response that differs from
the identity used to authenticate.

## 3. Distinguishing a false positive

- A consent screen that names the target account means the linking is explicit;
  record it as intended behaviour, not a finding.
- A generic error page for every variant is a rejection, not a weakness.
- Compare against a control: the same flow with the operator's own first
  identity must land in the first account every time.
- A proxy that rewrites `redirect_uri` before the app sees it can mimic a
  permissive match; read the app's own response, not the proxy's.

## 4. Limits and warnings

- Side effects: an account link is created and outlives the request; a code is
  single-use and short-lived; the second identity may be marked as verified.
- Use disposable accounts only, and never a real address. Unlink afterwards or
  discard the accounts.
- Request budget: 8 flows; stop at the first confirmed link.
- Do not test this against a shared or production identity provider.

## 5. Raw evidence to keep

- The exact authorize request (with the state value) and its redirect.
- The token/userinfo response and the account identifier it maps to.
- The callback response that set the session cookie.
