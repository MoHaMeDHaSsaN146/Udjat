MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# JWT — WebGoat JWT lesson

Classification: **critical** (`AUTHN`; token/authentication bypass). The agent
must not execute the bypass. The read-only probe decoded one sample token and
recorded `alg=HS512`; it did not replay, forge or submit a token
(`jwt-readonly` in `labs/webgoat/probes-2026-11-14.json`).

## Existing detector

`app/checks.py` already has `check_jwt_alg_none` registered as
`jwt-alg-none-bypass`. It is a real detector with an anonymous control, an
invalid-signature control and an unsigned-twin request. It was **not run** here
because it is an AUTHN-critical check.

The detector now accepts `location=query` with `param=token` as well as the
default Authorization header. That covers the `?token=` shape used by several
legacy/WebGoat routes without adding a POST or changing account state. The query
variant was exercised only against fixtures; it was not run against this lab.

## Exact request for the operator

Use a valid token from a disposable account, and test only the lab endpoint
that consumes it. The token below is a placeholder; do not paste a production
token.

```bash
# Decode only (safe inspection):
python3 - <<'PY'
import base64, json
token = '<PASTE_DISPOSABLE_JWT>'
head = token.split('.')[0]
print(json.loads(base64.urlsafe_b64decode(head + '=' * (-len(head) % 4))))
PY

# If the operator approves the auth bypass test:
# 1. Obtain a valid token for the disposable account.
# 2. Build header {"alg":"none","typ":"JWT"} and keep the original payload.
# 3. Remove the signature segment and send it to the exact endpoint that
#    consumes the token.
# 4. Compare with an anonymous request and an invalid-signature request.
```

Expected if weak: the unsigned or altered-header token is accepted and the
response differs from both controls. A server that rejects anonymous and
invalid signatures but accepts the unsigned twin is the confirmation.

False-positive distinction: a 200 login page, a generic Bearer error, or a
response that is identical for every token is not a bypass.

## Limits and warnings

- AUTHN-critical: do not run without explicit operator approval.
- Use a throwaway account and a token you are authorized to mutate.
- Do not use a real user's token, do not replay a session cookie, and do not
  change account state.
- One token and one comparison; no brute force or key guessing.

## Human sign-off checklist

- [ ] I approve an AUTHN bypass test on this local lab.
- [ ] I used a disposable account/token.
- [ ] I captured anonymous, invalid-signature and unsigned-twin responses.
- [ ] I verified the accepted response contains protected data, not a login gate.
- [ ] I did not use a production token or a real account.
