MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `otp-2fa`

Classification: **critical**
Reason: touches an authentication factor and can lock out a real account.

Category: AUTHN
Draft/YAML: not authored
Scope line: one disposable account with a second factor you control on the
operator's own lab instance.

## 1. What would be sent

`ACCOUNT_A` has the second factor enabled. `PRE_MFA` is the cookie jar captured
**before** the factor is submitted. `PROTECTED` is a page that should require the
completed login.

```bash
# 1. log in with the password, capture every Set-Cookie, stop at the factor page
curl -i -sS -c pre_mfa.jar -X POST '<TARGET>/<LOGIN_ROUTE>' \
  --data 'user=<ACCOUNT_A>&pass=<PASS_A>'

# 2. replay the pre-factor session against a protected page
curl -i -sS -b pre_mfa.jar '<TARGET>/<PROTECTED_ROUTE>'

# 3. attempt cap: five wrong codes on the same session, one at a time
for code in 000000 000001 000002 000003 000004; do
  curl -i -sS -b pre_mfa.jar -X POST '<TARGET>/<OTP_VERIFY_ROUTE>' \
    --data "otp=$code"
done
```

Step 3 stops at five. Never continue into a sixth attempt or a real guessing
loop — that is a lockout and a brute force, not a check.

## 2. Expected result if the target is weak

- **Session before the factor:** step 2 returns the protected page (200, account
  data) with the pre-factor cookie. A redirect back to the factor page, or a 401,
  is the healthy answer.
- **No attempt cap:** all five wrong codes get the same "invalid code" response,
  no delay growth, no lockout, no captcha, and the session survives — the space
  is enumerable at whatever rate the server allows.
- **No binding:** the code issued to `ACCOUNT_A` is accepted on a session created
  for `ACCOUNT_B` (only if a second disposable account exists).
- A healthy flow: the pre-factor cookie is accepted only by the factor page, and
  the fifth wrong attempt is visibly throttled or terminates the flow.

## 3. Distinguishing a false positive

- A 200 that is the factor page itself (or a generic shell) is not a session;
  look for account-specific data or a logout control, not just the status.
- A delay that grows between attempts can be network noise: repeat the sequence
  once with correct codes for a **test** account only if the flow allows, or
  compare with an unrelated endpoint's latency.
- A lockout message on attempt 3 is a healthy cap, not a finding.
- The protected page must be confirmed to require login anonymously first; a
  public page proves nothing.

## 4. Limits and warnings

- 5 OTP attempts maximum, then stop and end the session.
- Use only the disposable account; a real account may be locked out.
- Do not complete the login after step 1 if the second factor is email/SMS to a
  shared inbox; use a factor you control.
- Rotate the password and the factor seed afterwards if the lab is shared.
- If the account locks, stop and report it; do not wait it out and retry.

## 5. Raw evidence to keep

- The login response's `Set-Cookie` headers and the jar used.
- Step 2's status and body excerpt, with the anonymous control.
- The five attempt responses in order (status, body excerpt, elapsed time).
- Whether a lockout, delay or captcha appeared, and at which attempt.
