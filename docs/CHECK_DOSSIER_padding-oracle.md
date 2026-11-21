MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `padding-oracle`

Classification: **critical** (P1)
Reason: `CRYPT` — a working oracle decrypts or forges a token, which is an
account takeover. It also needs hundreds to thousands of mutated requests, which
a scanner cannot send without becoming a load source, and a wrong guess can
invalidate the session it is testing.

Category: `CRYPT`
Draft/YAML: `not authored`
Scope line: a target you own or are explicitly authorized to test, with a token
issued to your own disposable account.

## 1. What would be sent

Take your own token, flip one bit in the ciphertext, and read the error shape:

```bash
TOKEN='<YOUR_TOKEN>'
# decode, flip the last byte of the first block, re-encode, resend
python3 - <<'PY'
import base64, binascii
raw = bytearray(base64.urlsafe_b64decode('<YOUR_TOKEN>'.split('.')[-1] + '=='))
raw[-1] ^= 0x01
print(base64.urlsafe_b64encode(bytes(raw)).decode().rstrip('='))
PY

curl -i 'https://TARGET/api/me' -H 'Cookie: session=<MUTATED_TOKEN>'
```

Three outcomes matter: a distinct error message for a padding failure, a
different HTTP status, or a measurable timing gap against a valid-but-wrong
token.

## 2. Expected if the target is weak

A stable, repeatable difference between "padding wrong" and "padding right but
content wrong". With that difference, CBC decryption is a byte-at-a-time
exercise and the token can be forged.

## 3. How to tell it apart from a false positive

A single different error is not an oracle. Send the same mutation ten times: a
real oracle is deterministic. Then send a mutation that keeps the padding valid
but changes a plaintext byte — if both cases return the same generic error, the
application is not distinguishing them and there is no oracle. Rate limiting or
a WAF that answers before the crypto layer also hides the difference.

## 4. Limits and warnings

- This is a high-volume technique. Cap it at a few hundred requests, and stop if
  the target shows load.
- A failed guess can invalidate the token. Use a token you can reissue.
- Never run this against a production authentication endpoint.

## 5. Human sign-off

- [ ] the token belongs to my own disposable account
- [ ] the operator approved a bounded number of requests
- [ ] the error/timing difference was reproduced ten times
- [ ] a valid-padding control was sent alongside the invalid one
