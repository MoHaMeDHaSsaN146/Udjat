# Phase B — business-logic complex scenarios

## price-quantity-tampering (30)

1. [CHAINED] The price tamper needs a coupon that removes the server-side reprice. Expected: the coupon is the enabler.
2. [CHAINED] A race between the quote and the checkout keeps the old price. Expected: timing plus tampering.
3. [MULTI] Add, quote, change the currency, then checkout. Expected: a four-step state sequence.
4. [MULTI] The price is cached per session; a second tab reuses it. Expected: a stale-state step.
5. [BYPASS] The server reprices lines but trusts a `total` field. Expected: the unvalidated field.
6. [BYPASS] Repricing happens on `POST /cart` but not on `PATCH`. Expected: the unguarded verb.
7. [TRAP] The price field is ignored and recomputed. Expected: negative — verify by changing it.
8. [TRAP] The tampered order is rejected at payment. Expected: no financial impact — record as defence in depth.
9. [COMBO] Price tamper plus negative quantity. Expected: the total goes negative.
10. [COMBO] Price tamper plus coupon stacking. Expected: a double discount.
11. [CHAINED] An IDOR reveals another cart's line id at a lower price. Expected: the id is the prerequisite.
12. [MULTI] The tamper needs a locale change so the parser reads a comma decimal. Expected: a parsing step.
13. [BYPASS] The server validates the unit price but not the line total. Expected: quantity × price mismatch.
14. [BYPASS] The validation runs on the first line only. Expected: the second line is trusted.
15. [TRAP] The UI shows the tampered total but the charge is correct. Expected: display-only, no finding.
16. [COMBO] Price tamper plus cache poisoning: the tampered quote is cached for others. Expected: mass mispricing.
17. [CHAINED] A subdomain takeover hosts a page that posts to the cart cross-origin. Expected: CSRF plus tamper.
18. [MULTI] The tamper requires two carts merged after login. Expected: a merge step.
19. [BYPASS] The server clamps the quantity but not the price. Expected: the unclamped field.
20. [TRAP] The order is flagged for manual review. Expected: no automatic loss — record.
21. [COMBO] Price tamper plus workflow skip: the order jumps to paid. Expected: no reprice at all.
22. [CHAINED] An open redirect delivers the victim to a tampered checkout link. Expected: the redirect is the delivery.
23. [MULTI] The price is set by a webhook the attacker can trigger. Expected: an out-of-band step.
24. [BYPASS] The API accepts both `price` and `unit_price`; only one is validated. Expected: the unvalidated twin.
25. [TRAP] The tampered price applies only to a draft that cannot be paid. Expected: no impact.
26. [COMBO] Price tamper plus refund abuse: the refund is computed from the tampered price. Expected: profit.
27. [CHAINED] A source disclosure reveals the unvalidated field name. Expected: discovery then tamper.
28. [MULTI] The tamper needs a bulk-tier threshold reached by adding then removing items. Expected: a two-step.
29. [BYPASS] The server reprices on checkout but the invoice is generated from the quote. Expected: a mismatch.
30. [TRAP] The server recomputes and the response says "price updated". Expected: negative.

## coupon-abuse (30)

1. [CHAINED] The coupon abuse needs a second account created with a disposable email. Expected: account creation is the enabler.
2. [CHAINED] A race applies the same single-use code twice. Expected: timing plus reuse.
3. [MULTI] Apply, remove the item, apply again. Expected: a three-step state sequence.
4. [MULTI] Apply in the anonymous cart, then merge after login. Expected: a merge step.
5. [BYPASS] The code is case-sensitive in the check but normalised on redemption. Expected: a case variant.
6. [BYPASS] The single-use flag is checked at preview but not at checkout. Expected: the unguarded step.
7. [TRAP] The coupon applies but the order is rejected by a minimum-spend rule. Expected: no impact.
8. [TRAP] The code is single-use per account and the second attempt fails. Expected: negative.
9. [COMBO] Coupon plus negative quantity: the discount base goes negative. Expected: a credit.
10. [COMBO] Coupon plus price tamper: the discount applies to the tampered price. Expected: compounding.
11. [CHAINED] An IDOR reveals another user's coupon code. Expected: discovery then abuse.
12. [MULTI] The coupon requires a referral signup that is confirmed by email. Expected: an out-of-band step.
13. [BYPASS] The limit is per session, not per account. Expected: a new session resets it.
14. [BYPASS] The code is validated against a list that includes expired entries. Expected: a stale entry.
15. [TRAP] The coupon is applied but the total is recomputed without it. Expected: negative.
16. [COMBO] Coupon plus cache poisoning: the discounted price is cached. Expected: mass discount.
17. [CHAINED] A subdomain takeover hosts a page that applies the coupon via CSRF. Expected: the write lands.
18. [MULTI] The coupon is applied by a webhook after payment. Expected: a post-payment step.
19. [BYPASS] The stack limit counts distinct codes, not applications. Expected: the same code twice.
20. [TRAP] The discount is capped at the cart value. Expected: no negative total — record.
21. [COMBO] Coupon plus refund: the refund is computed pre-discount. Expected: profit per order.
22. [CHAINED] An open redirect delivers a link that auto-applies the code. Expected: distribution plus CSRF.
23. [MULTI] The code must be applied before a currency switch. Expected: an order dependency.
24. [BYPASS] The minimum-spend check runs before a line removal. Expected: a post-check change.
25. [TRAP] The code is valid but the campaign excludes the product. Expected: no impact.
26. [COMBO] Coupon plus API versioning: v1 has no stack limit. Expected: the downgrade is the bypass.
27. [CHAINED] A source disclosure reveals the coupon generation pattern. Expected: enumeration.
28. [MULTI] The coupon requires a cart of two items, then one is removed. Expected: a two-step.
29. [BYPASS] The code is bound to an email that is not verified. Expected: any email.
30. [TRAP] The discount is applied but the payment fails and the code is consumed. Expected: customer harm only.

## workflow-step-skipping (30)

1. [CHAINED] The skip needs a valid object id from an IDOR. Expected: the id is the prerequisite.
2. [CHAINED] A race between two steps produces a state the workflow forbids. Expected: timing plus skip.
3. [MULTI] Create, approve, cancel, re-open, approve again. Expected: a five-step sequence.
4. [MULTI] Two sessions at different steps both complete. Expected: a concurrency step.
5. [BYPASS] The step token is a counter the client can set. Expected: a forged step.
6. [BYPASS] The state machine validates the previous state only on the UI route. Expected: the API path.
7. [TRAP] The final step validates the prior state and returns 409. Expected: negative.
8. [TRAP] The skipped step is cosmetic (a confirmation screen). Expected: no impact.
9. [COMBO] Workflow skip plus payment: the order reaches paid without a charge. Expected: goods free.
10. [COMBO] Workflow skip plus coupon: the discount applies after the order is closed. Expected: a credit.
11. [CHAINED] An open redirect delivers the victim to the final step with a prefilled body. Expected: a CSRF-style skip.
12. [MULTI] The step requires an email confirmation that can be replayed. Expected: a replay step.
13. [BYPASS] The approval endpoint accepts a request from the requester's own session. Expected: no separation of duties.
14. [BYPASS] The idempotency key is client-chosen; a replay with a different body is accepted. Expected: a mismatch.
15. [TRAP] The order is created but flagged for review. Expected: no automatic fulfilment.
16. [COMBO] Workflow skip plus race: two final submissions create two orders. Expected: duplication.
17. [CHAINED] A subdomain takeover hosts the page that posts the final step. Expected: origin trust.
18. [MULTI] The skip needs a draft saved under a different user. Expected: an IDOR step.
19. [BYPASS] The cancel endpoint works in any state. Expected: cancel after shipment.
20. [TRAP] The state machine rejects unknown states but allows a documented shortcut. Expected: verify intent.
21. [COMBO] Workflow skip plus cache poisoning: the final response is cached. Expected: a second victim.
22. [CHAINED] A source disclosure reveals the step token format. Expected: discovery.
23. [MULTI] The step requires a captcha solved once and reused. Expected: a token replay.
24. [BYPASS] The step order is enforced by a hidden field. Expected: a forged order.
25. [TRAP] The skipped step is a legal notice with no state effect. Expected: no finding.
26. [COMBO] Workflow skip plus excessive data exposure: the final step returns the full record. Expected: read via skip.
27. [CHAINED] An XSSI read reveals the workflow state names. Expected: discovery.
28. [MULTI] The skip needs the object to be in a draft state created by another endpoint. Expected: a precondition.
29. [BYPASS] The approval count is incremented before the check. Expected: a single actor reaching two.
30. [TRAP] The final step requires a second factor. Expected: not skippable.

## race-conditions (30)

1. [CHAINED] The race needs a valid single-use token from another flow. Expected: the token is the prerequisite.
2. [CHAINED] A cache-poisoning step widens the race window. Expected: poisoning plus timing.
3. [MULTI] Two requests must arrive in the same TCP packet. Expected: a transport-level step.
4. [MULTI] The race needs a warm connection and a specific keep-alive. Expected: a connection setup.
5. [BYPASS] The lock is per process; two instances bypass it. Expected: a deployment-level bypass.
6. [BYPASS] The idempotency key is checked after the write. Expected: a late check.
7. [TRAP] A unique constraint rejects the second write. Expected: negative.
8. [TRAP] The race window is too narrow to hit reliably; the test is inconclusive. Expected: record as unproven, not confirmed.
9. [COMBO] Race plus coupon: two redemptions. Expected: a discount leak.
10. [COMBO] Race plus workflow: two final steps. Expected: duplication.
11. [CHAINED] An IDOR gives the second object id needed for the pair. Expected: discovery.
12. [MULTI] The race needs a slow downstream call to widen the window. Expected: a timing dependency.
13. [BYPASS] The rate limiter increments after the handler. Expected: a burst passes.
14. [BYPASS] The lock TTL expires during the operation. Expected: a lock-expiry race.
15. [TRAP] The operation is idempotent by design. Expected: no impact.
16. [COMBO] Race plus balance: double spend. Expected: a negative balance.
17. [CHAINED] A subdomain takeover hosts a page that fires both requests. Expected: origin trust.
18. [MULTI] The exploit needs a login to two sessions first. Expected: a session setup.
19. [BYPASS] The counter is in a cache with a read-modify-write. Expected: a lost update.
20. [TRAP] The second request returns a conflict but the first is rolled back. Expected: no net effect.
21. [COMBO] Race plus refund: two refunds for one payment. Expected: profit.
22. [CHAINED] A source disclosure reveals the lock key format. Expected: targeted contention.
23. [MULTI] The race needs a specific interleaving of three requests. Expected: a three-way race.
24. [BYPASS] The database isolation level allows a phantom read. Expected: a phantom.
25. [TRAP] The operation is serialised by a queue. Expected: negative.
26. [COMBO] Race plus rate limit: the burst exceeds the limit. Expected: brute force.
27. [CHAINED] An open redirect delivers a page that fires the pair. Expected: the redirect is the delivery.
28. [MULTI] The race requires a token refresh between the two requests. Expected: a state step.
29. [BYPASS] The lock is advisory and the second writer ignores it. Expected: a lock bypass.
30. [TRAP] The duplicate is detected and merged afterwards. Expected: no impact — record.

## rate-limit-bypass (30)

1. [CHAINED] The bypass needs a valid session to key the counter. Expected: auth first.
2. [CHAINED] A username enumeration step identifies the target before the spray. Expected: discovery plus bypass.
3. [MULTI] The bypass paces requests just under the window. Expected: a timing strategy.
4. [MULTI] The counter resets after a successful login; the attack alternates. Expected: a two-state pattern.
5. [BYPASS] The counter is per IP and the attacker rotates `X-Forwarded-For`. Expected: a header bypass.
6. [BYPASS] The counter is per account and the attacker rotates case variants. Expected: a normalisation bypass.
7. [TRAP] The limit is enforced by the WAF and the origin also checks. Expected: negative.
8. [TRAP] The 429 is returned but the attempt is still counted. Expected: no bypass — verify.
9. [COMBO] Rate bypass plus username enumeration: a full spray with no lockout. Expected: credential discovery.
10. [COMBO] Rate bypass plus OTP: a full code space. Expected: 2FA bypass.
11. [CHAINED] An open redirect delivers the victim to a page that fires requests. Expected: a distributed source.
12. [MULTI] The bypass needs two IPs (a proxy pool) to stay under the limit. Expected: infrastructure.
13. [BYPASS] The limit counts only 200s; failures are free. Expected: unlimited guessing.
14. [BYPASS] The limit is applied after the expensive work. Expected: resource exhaustion.
15. [TRAP] The limit is global and shared; the attacker only slows everyone. Expected: DoS, not bypass.
16. [COMBO] Rate bypass plus CSRF: many forged requests from one page. Expected: a burst.
17. [CHAINED] A subdomain takeover hosts the page that fires the requests. Expected: origin trust.
18. [MULTI] The bypass needs a cookie cleared between attempts. Expected: a session reset.
19. [BYPASS] The limit is per connection and keep-alive is off. Expected: a connection bypass.
20. [TRAP] The account locks after N failures regardless of IP. Expected: no bypass.
21. [COMBO] Rate bypass plus cache poisoning: the 429 is cached for others. Expected: DoS.
22. [CHAINED] A source disclosure reveals the counter key. Expected: targeted rotation.
23. [MULTI] The bypass needs a window boundary (fixed window). Expected: a timing step.
24. [BYPASS] The limit is per tenant and tenants are free to create. Expected: a tenant bypass.
25. [TRAP] The limit is enforced by a captcha after N attempts. Expected: not a bypass.
26. [COMBO] Rate bypass plus workflow skip: many final steps. Expected: duplication.
27. [CHAINED] An IDOR reveals the victim's username. Expected: discovery.
28. [MULTI] The attack needs a login to a second account to reset the IP counter. Expected: a second identity.
29. [BYPASS] The limit is keyed on a header the client controls (`X-Client-Id`). Expected: a header bypass.
30. [TRAP] The endpoint is read-only and the limit is advisory. Expected: no impact.

## payment-manipulation (30)

1. [CHAINED] The manipulation needs a coupon to lower the amount below the gateway minimum. Expected: the coupon is the enabler.
2. [CHAINED] A race between capture and refund. Expected: timing plus payment.
3. [MULTI] Authorise, change the currency, capture. Expected: a three-step sequence.
4. [MULTI] The callback arrives twice with different amounts. Expected: a replay step.
5. [BYPASS] The signature covers the body but not the headers that carry the amount. Expected: an unsigned field.
6. [BYPASS] The signature is verified but the event id is not deduplicated. Expected: a replay.
7. [TRAP] The gateway reconciles the amount server-side. Expected: negative.
8. [TRAP] The forged callback is rejected by an IP allowlist. Expected: no finding.
9. [COMBO] Payment plus workflow: the order is marked paid by a skipped step. Expected: goods free.
10. [COMBO] Payment plus refund: refund without capture. Expected: credit.
11. [CHAINED] An open redirect on the return URL delivers the victim to a fake success page. Expected: the UI lies but the backend is correct — verify.
12. [MULTI] The exploit needs a pending order created by another endpoint. Expected: a precondition.
13. [BYPASS] The idempotency key is client-chosen and reused with a different amount. Expected: a mismatch.
14. [BYPASS] The amount is in a signed token but the token is not bound to the order. Expected: a swap.
15. [TRAP] The charge is correct and only the receipt is wrong. Expected: low impact.
16. [COMBO] Payment plus cache poisoning: the success page is cached. Expected: a false confirmation for others.
17. [CHAINED] A subdomain takeover hosts the return URL. Expected: code or token interception.
18. [MULTI] The manipulation needs a partial refund followed by a full one. Expected: a two-step.
19. [BYPASS] The callback accepts a test-mode signature in production. Expected: a forged event.
20. [TRAP] The gateway blocks amounts below the minimum. Expected: no underpayment.
21. [COMBO] Payment plus race: two captures for one authorisation. Expected: double charge or double goods.
22. [CHAINED] A source disclosure reveals the webhook secret format. Expected: forgery.
23. [MULTI] The exploit needs a currency conversion round trip. Expected: an arbitrage step.
24. [BYPASS] The refund destination is a stored instrument the user can change. Expected: theft.
25. [TRAP] The order is cancelled when the callback fails. Expected: no goods.
26. [COMBO] Payment plus excessive data exposure: the callback response includes card metadata. Expected: disclosure.
27. [CHAINED] An IDOR reveals another order's id for the callback swap. Expected: discovery.
28. [MULTI] The exploit needs the victim to start a payment first. Expected: a victim step.
29. [BYPASS] The signature uses `==` on a hex string (timing) — verify practicality.
30. [TRAP] The payment is verified by a server-to-server query. Expected: no forgery.

## negative-value (30)

1. [CHAINED] The negative quantity needs a coupon to keep the total above zero and pass a check. Expected: the coupon is the enabler.
2. [CHAINED] A race applies the negative line after the total check. Expected: timing.
3. [MULTI] Add a positive line, add a negative line, remove the positive one. Expected: a three-step.
4. [MULTI] The negative value is applied only at checkout, not at preview. Expected: a state step.
5. [BYPASS] The validator checks `> 0` on the integer but not on the decimal. Expected: `-0.01`.
6. [BYPASS] The validator runs on the string form and the parser reads a different value. Expected: a parser differential.
7. [TRAP] The server clamps negatives to zero. Expected: negative.
8. [TRAP] The negative line is rejected at payment. Expected: no impact.
9. [COMBO] Negative quantity plus refund: the refund exceeds the payment. Expected: profit.
10. [COMBO] Negative plus coupon: the discount base flips. Expected: a credit.
11. [CHAINED] An IDOR reveals a cart that accepts negative lines. Expected: discovery.
12. [MULTI] The negative value needs a currency with three decimals. Expected: a precision step.
13. [BYPASS] The minimum check is on the subtotal, not the total. Expected: a negative shipping line.
14. [BYPASS] The API accepts a negative `quantity` in JSON but not in a form. Expected: a format bypass.
15. [TRAP] The negative value is displayed but normalised before charge. Expected: no finding.
16. [COMBO] Negative plus cache poisoning: the negative price is cached. Expected: mass mispricing.
17. [CHAINED] A subdomain takeover hosts the page that posts the negative line. Expected: CSRF plus negative.
18. [MULTI] The exploit needs a bulk tier reached first. Expected: a threshold step.
19. [BYPASS] The type check accepts `-1` as a string. Expected: a coercion.
20. [TRAP] The negative is allowed only on a draft that cannot be paid. Expected: no impact.
21. [COMBO] Negative plus workflow skip: the order reaches paid with a negative total. Expected: credit.
22. [CHAINED] A source disclosure reveals the numeric fields. Expected: targeted input.
23. [MULTI] The negative needs a locale where the minus sign is a Unicode character. Expected: an encoding step.
24. [BYPASS] The validator strips a leading `-` but not a Unicode minus. Expected: a normalisation bypass.
25. [TRAP] The gateway rejects a negative amount. Expected: no charge.
26. [COMBO] Negative plus rate limit: many small negatives accumulate. Expected: a slow drain.
27. [CHAINED] An open redirect delivers a link that pre-fills the negative line. Expected: the redirect is the delivery.
28. [MULTI] The exploit needs a second account to absorb the credit. Expected: a second identity.
29. [BYPASS] The negative is accepted in a `PATCH` but not in a `POST`. Expected: the unguarded verb.
30. [TRAP] The total is recomputed server-side from the catalogue. Expected: negative.

## integer-rounding (30)

1. [CHAINED] The overflow needs a quantity that passes a max check written in a different type. Expected: the type mismatch is the enabler.
2. [CHAINED] A race applies two large lines before the total check. Expected: timing plus overflow.
3. [MULTI] Add many lines to reach the overflow. Expected: a bulk step.
4. [MULTI] The rounding is applied per line, then the total is rounded again. Expected: a two-stage rounding.
5. [BYPASS] The validator checks `<= MAX_INT` on a float that is larger. Expected: a type bypass.
6. [BYPASS] The overflow happens in the tax calculation, not the subtotal. Expected: the unguarded field.
7. [TRAP] The server uses decimals. Expected: negative.
8. [TRAP] The total is recomputed and the overflow is caught. Expected: no finding.
9. [COMBO] Overflow plus coupon: the discount base wraps. Expected: a credit.
10. [COMBO] Rounding plus refund: the refund rounds up. Expected: profit per order.
11. [CHAINED] An IDOR reveals a cart with a large quantity already. Expected: discovery.
12. [MULTI] The overflow needs a currency with a high exponent. Expected: a currency step.
13. [BYPASS] The truncation happens in the display, not the charge. Expected: verify which value is charged.
14. [BYPASS] The float comparison fails at equality. Expected: a branch bypass.
15. [TRAP] The value is stored as a string and parsed with a big-decimal library. Expected: negative.
16. [COMBO] Overflow plus rate limit: many requests each adding a fraction. Expected: accumulation.
17. [CHAINED] A subdomain takeover hosts the page that posts the value. Expected: origin trust.
18. [MULTI] The overflow needs two fields multiplied. Expected: a two-field step.
19. [BYPASS] The points balance is an int32 and the accrual is a float. Expected: a wrap.
20. [TRAP] The gateway charges the correct amount. Expected: no impact.
21. [COMBO] Rounding plus coupon stacking: each discount rounds up. Expected: a compounded gain.
22. [CHAINED] A source disclosure reveals the numeric limits. Expected: targeted input.
23. [MULTI] The exploit needs a specific locale decimal separator. Expected: a parsing step.
24. [BYPASS] The negative zero passes an `=== 0` check. Expected: a branch bypass.
25. [TRAP] The app uses integer cents everywhere. Expected: negative.
26. [COMBO] Overflow plus workflow skip: the total is never recomputed. Expected: a large credit.
27. [CHAINED] An open redirect delivers the victim to a crafted checkout. Expected: the delivery step.
28. [MULTI] The overflow needs a batch of 1000 lines. Expected: a volume step.
29. [BYPASS] The max check is on the line, not the sum. Expected: the sum overflows.
30. [TRAP] The database column is `DECIMAL(38,2)`. Expected: negative.
