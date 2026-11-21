MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `session-fixation`

Classification: **critical**
Reason: the test logs in with an identifier chosen before authentication; it
changes session state and can bind a real account to an attacker-known value.

Category: SESS
Draft/YAML: `playbooks/session-fixation-check.yaml` (seed, `auto_try: false`)
Scope line: one disposable account on the operator's own lab instance.

## 1. What would be sent

`PRE_LOGIN` is the identifier the server issues before authentication (a cookie
or a URL parameter). `ACCOUNT_A` is the disposable account.

```bash
# 1. get a pre-login identifier without authenticating
curl -i -sS -c pre.jar '<TARGET>/<LOGIN_PAGE>'

# 2. log in while sending that identifier, keeping the jar
curl -i -sS -b pre.jar -c post.jar -X POST '<TARGET>/<LOGIN_ROUTE>' \
  --data 'user=<ACCOUNT_A>&pass=<PASS_A>'

# 3. replay the PRE-login value against a protected page
curl -i -sS '<TARGET>/<PROTECTED_ROUTE>' -H 'Cookie: <PRE_LOGIN>'

# 4. if the app accepts an identifier from the URL, offer one before login
curl -i -sS '<TARGET>/<LOGIN_PAGE>?<SESSION_PARAM>=<CHOSEN_VALUE>'
```

Step 3 uses the value from step 1, not whatever step 2 issued. The comparison is
between the two jars: if step 2 rotated the identifier, step 3 must fail.

## 2. Expected result if the target is weak

- The value from step 1 is still accepted after login (step 3 returns the
  account page), and the server never issued a new identifier in step 2.
- The app accepts a client-chosen identifier (step 4) and then authenticates it —
  the operator's own value becomes the logged-in session.
- A session cookie without `HttpOnly`/`Secure` is a contributing observation,
  not the finding on its own.
- A healthy flow: step 2 issues a different identifier, and step 3's value is
  rejected or anonymous.

## 3. Distinguishing a false positive

- A pre-login cookie that only carries a CSRF token or a locale is not a session
  identifier; check that step 3's value actually identifies a session.
- If step 3 returns 200 but an anonymous page, it is not acceptance — compare
  with a request carrying no cookie at all.
- A new `Set-Cookie` in step 2 that keeps the same value is the finding; a
  different name with the same value is also no rotation.
- Logging out between steps resets the evidence; do not log out mid-test.

## 4. Limits and warnings

- One login, one replay, one chosen-value attempt. Do not repeat with the same
  account.
- The replay session lives until logout or expiry: end every session and rotate
  the account afterwards.
- Never test on an account that is not yours; a fixed session can be hijacked.
- If the app binds the session to a device fingerprint, record it rather than
  fighting it.

## 5. Raw evidence to keep

- The identifier before login and after login, with their `Set-Cookie` lines.
- Step 3's status and body excerpt, plus the anonymous control.
- Step 4's response and whether the chosen value was adopted.
- The logout/cleanup confirmation.
