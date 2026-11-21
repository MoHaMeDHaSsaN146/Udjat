MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `json-parser-differential`

Classification: **high** (P1–P2)
Reason: `INPVAL` — a duplicate or disguised key can pass a validator with one
value and reach the handler with another, which is an authorization or price
decision, not a reflection. The probe needs a POST body on an endpoint that may
persist it, so nothing here runs from the scanner.

Category: `INPVAL`
Draft/YAML: `not authored`
Scope line: a disposable account on a target you own or are explicitly
authorized to test. Never a shared or production account, and never an endpoint
whose body creates an order, a payment or a user.

## 1. What would be sent

Take the endpoint's normal body and add one variation at a time — never two:

```bash
# duplicate key: validator sees "user", handler may see "admin"
curl -i -X POST 'https://TARGET/api/profile' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: <YOUR_SESSION>' \
  --data '{"role":"user","role":"admin"}'

# case variant: Go-style case-insensitive key matching
curl -i -X POST 'https://TARGET/api/profile' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: <YOUR_SESSION>' \
  --data '{"role":"user","Role":"admin"}'

# escaped key: the same name after decoding
curl -i -X POST 'https://TARGET/api/profile' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: <YOUR_SESSION>' \
  --data '{"role":"user","\u0072ole":"admin"}'
```

Then read the object back with a GET and compare what was stored with what the
validator accepted. Variants worth one attempt each: trailing data
(`{...}{...}`), a number above 2^53 in an amount or identifier field, and a
`NaN`/`Infinity` value where the schema expects a number.

## 2. Expected if the target is weak

The write is accepted, and the read-back shows the value the validator should
have rejected — a role that was never granted, an amount that differs from the
one submitted, or an identifier that belongs to another object.

## 3. How to tell it apart from a false positive

A parser that rejects the document outright is not vulnerable: the error proves
one parser, not two. The finding needs a *disagreement* — the response says the
request was accepted, and the stored value is the other one. If both the
validator and the handler keep the first value, the duplicate key is noise.

## 4. Limits and warnings

- The POST may create or modify an object. Use a disposable account and a field
  you can restore.
- A WAF may reject the body before the application sees it; that is a control,
  not a parser difference.
- Never send this to a payment, refund or transfer endpoint.

## 5. Human sign-off

- [ ] target is in scope for this engagement
- [ ] the account is a declared test account
- [ ] the object can be restored or deleted afterwards
- [ ] the read-back was compared with the submitted value
