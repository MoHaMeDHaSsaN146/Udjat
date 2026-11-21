MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `password-reset`

Classification: **critical**
Reason: completes an account-recovery flow — it changes account state.

Category: AUTHN
Draft/YAML: not authored
Scope line: two disposable accounts you own on the operator's own lab instance;
never another person's mailbox or account.

## 1. What would be sent

`ACCOUNT_A` is the account under test, `ACCOUNT_B` a second account you own.
`TOKEN` is the value from the link delivered to your own mailbox.

```bash
# 1. request the reset for A
curl -i -sS -X POST '<TARGET>/<RESET_REQUEST_ROUTE>' \
  --data 'email=<ACCOUNT_A>'

# 2. use the untouched token once
curl -i -sS '<TARGET>/<RESET_CONFIRM_ROUTE>?token=<TOKEN>'

# 3. one character of the token changed, same length
curl -i -sS '<TARGET>/<RESET_CONFIRM_ROUTE>?token=<TOKEN_ONE_CHAR_CHANGED>'

# 4. replay the untouched token after it was already used
curl -i -sS '<TARGET>/<RESET_CONFIRM_ROUTE>?token=<TOKEN>'

# 5. the token read as an encoding of the address
printf '%s' '<ACCOUNT_A>' | base64 -w0; printf '%s' '<ACCOUNT_A>' | xxd -p
```

Step 2 and step 3 must be separated by a fresh reset request: a token spent in
step 2 cannot answer step 3.

## 2. Expected result if the target is weak

- **Predictable token:** `TOKEN` equals base64/hex/url-encoded `ACCOUNT_A`, or a
  hash of it with no secret — the link can be built without the mailbox.
- **No integrity check:** the mutated token in step 3 is accepted, or returns a
  different error than a random string of the same length (a distinguishing
  signal).
- **Reusable:** step 4 succeeds after step 2.
- **Cross-account:** a token requested for A, with the address changed to B in
  the confirm request, resets B.
- A healthy flow: one use, opaque random token, identical rejection for mutated
  and random values, B untouched.

## 3. Distinguishing a false positive

- A 200 on the confirm page is not proof by itself — the page often renders the
  form before validating. Check whether the password actually changed by
  attempting a login with the new value, then restore.
- Compare the mutated token's response with a **random** token of the same
  length: a distinct message for the mutated one is the signal; the same message
  is healthy.
- A redirect to login after step 2 does not prove single-use; step 4 decides it.
- URL-encoded/base64 tokens can look predictable; decode before calling it a
  finding, and confirm the server accepts the decoded form.

## 4. Limits and warnings

- 3 emails at most, all to accounts you own; 6 HTTP requests total.
- Never target a real user's mailbox; never leave a changed password in place —
  restore `ACCOUNT_A` and rotate it afterwards.
- The reset invalidates other sessions; warn anyone else using the lab account.
- Do not brute-force the token space. One mutation, one random control.
- Stop on the first confirmed signal; the remaining steps are not needed.

## 5. Raw evidence to keep

- The request for the reset and the timestamp of the delivered mail.
- The token value (redact the rest of the link) and its decoded forms.
- Status and body excerpt for steps 2–4 plus the random-token control.
- Whether a login with the new password succeeded, and the restore step.
