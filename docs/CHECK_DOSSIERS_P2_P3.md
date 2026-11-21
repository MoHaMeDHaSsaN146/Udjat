MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossiers — P2/P3 batch (2026-11-21)

Seven new sections. Each has one request, the value to change, and the
comparison. Placeholders: `TARGET`, `SESSION`, `CART`, `QUOTE`.
No application or vendor name appears here.

---

## §22 Stale pricing state

**Why manual:** the probe would have to mutate the cart, and a cart mutation is
a state change; the final step is a checkout.

**Send:** create a quote for a two-item cart, then change one quantity through
the normal cart action, then request the same quote again with the same session
identifier.

**Change:** the cart quantity only. Never edit a `price` field.

**Compare:** the second total against the first. A total that still reflects the
old basket (or a quote identifier that stays valid after the change) is the
finding. Then check whether the order created from that quote uses the stale
total — that step is the checkout and needs its own sign-off.

**Stop:** before checkout.

## §23 SSRF → instance metadata, root only

**Why manual:** the server makes a request to a link-local address. Even without
credentials that is a real SSRF action, not a simulation.

**Send:** point the SSRF at `http://169.254.169.254/latest/meta-data/` and at a
path that cannot exist, `http://169.254.169.254/latest/meta-data/udjat-nope`.

**Change:** the path only.

**Compare:** the root returns a directory listing and the control returns 404 —
that proves the request reached the metadata service. Anything else is
inconclusive.

**Forbidden:** `iam/security-credentials/`, `identity`, token endpoints, or any
path that returns a credential. Never retrieve or use a key.

**Stop:** after the listing. One request per path.

## §24 XSLT injection

**Why manual:** the `document()` function reads local files, and extension
functions can run code.

**Send:** a style sheet that outputs `system-property('xsl:vendor')` in a field
the application transforms.

**Change:** one element of the style sheet.

**Compare:** the vendor string in the output proves the processor ran the style
sheet. Do not add `document()` until that is confirmed, and never point it at a
file outside the engagement's scope.

**Stop:** after the vendor string.

## §25 SOAP / thread-local authorization leak

**Why manual:** it needs two identities and a specific order of requests.

**Send:** an authenticated SOAP call, then the same call with the session cookie
removed, from the same connection if the client allows it.

**Change:** the presence of the session only.

**Compare:** the second call returning data is the finding — the server reused
the previous caller's security context. A 401 is negative.

**Stop:** two calls.

## §26 Rate-limit bypass by header rotation

**Why manual:** it sends many requests and consumes counters.

**Send:** the limited action with `X-Forwarded-For`, `X-Real-IP` and
`Forwarded` set to different values, one per request.

**Change:** the header value only.

**Compare:** if the limit resets per header value, the control keys on a
client-supplied address. If the limit holds, negative.

**Stop:** ten requests maximum, and only on a target you own.

## §27 Integer overflow, rounding and currency

**Why manual:** each variant needs a real transaction to observe the balance.

**Send:** a quantity near `2147483647`, an amount with more decimals than the
currency supports, and a refund requested in a different currency from the
payment.

**Change:** one numeric field per attempt.

**Compare:** the server-side stored total and both account balances — not the
rendered page. A wrapped negative total, a cent that appears in one account
without leaving the other, or a refund larger than the payment is the finding.

**Stop:** sandbox payments only; never a live card.

## §28 Coupon stacking

**Why manual:** redemption is a state change.

**Send:** apply coupon A, then coupon B, then A again, on a cart you own.

**Change:** the coupon code and the order of application.

**Compare:** the discount line after each step. Two discounts on one line, or a
discount larger than the cart, is the finding. A rejection or a replaced coupon
is negative.

**Stop:** before checkout; remove the coupons afterwards if the cart persists.

---

## Already covered elsewhere

- SAML assertion handling: `CHECK_DOSSIERS_WSTG_BATCH.md` §8.
- Webhook forgery and approval/capture confusion: same file, §21 area
  (BUSL-07 misuse defences) plus the payment notes.
- Workflow step skipping: same file, §20.
- Encoded-`?` truncation, JSON parser differentials, padding oracle,
  kill-switch replay, routing-cookie SSRF: the five earlier dossiers.

## Sign-off

- [ ] target is in scope
- [ ] no credential was retrieved from a metadata service
- [ ] no payment, refund or transfer was completed
- [ ] the control request was run alongside the probe
