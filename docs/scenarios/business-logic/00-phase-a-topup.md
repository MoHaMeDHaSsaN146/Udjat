# Phase A — business-logic top-ups

## price-quantity-tampering (31-40)

31. **Price from a hidden `data-` attribute posted back.** Signal: the server trusts the attribute. Expected: arbitrary price.
32. **Quantity from a slider with a server-side max only in the UI.** Signal: a manual value above the slider is accepted. Expected: stock abuse.
33. **Tier price selected by `tier=` parameter.** Signal: a lower tier accepted. Expected: bulk pricing for one unit.
34. **Price in a replayed quote token.** Signal: the token encodes the amount. Expected: an old price.
35. **Currency symbol stripped client-side.** Signal: the numeric value is posted without the currency. Expected: the wrong currency applied.
36. **Discount line posted as a negative item.** Signal: the line reduces the total. Expected: an underpayment.
37. **Cart line id swapped between carts.** Signal: the line from another cart is priced. Expected: a cheaper item charged for an expensive one.
38. **Price recalculated only when the cart changes.** Signal: a stale total is accepted at checkout. Expected: an old price.
39. **Bulk threshold counted before a line removal.** Signal: the bulk price survives the removal. Expected: a discounted single unit.
40. **Negative control.** Every line is repriced from the catalogue at checkout. Signal: a tampered field changes nothing. Expected: no finding.

## coupon-abuse (31-40)

31. **Coupon applied to the tax line.** Signal: the tax drops. Expected: an underpayment.
32. **Coupon stacking across a bundle and its parts.** Signal: both discounts apply. Expected: double discount.
33. **Coupon transferred with the cart after login.** Signal: the anonymous discount survives the merge. Expected: reuse across accounts.
34. **Coupon with a case-insensitive duplicate row.** Signal: two rows for one code. Expected: double application.
35. **Coupon expiry checked in the user's timezone.** Signal: a future date passes. Expected: an expired code works.
36. **Coupon limited by count, not by account.** Signal: a second account redeems it. Expected: mass redemption.
37. **Coupon bound to an email that is not verified.** Signal: any email passes. Expected: unlimited new accounts.
38. **Coupon refunded but not re-credited.** Signal: the discount stays consumed. Expected: customer harm — a trust issue, not a gain.
39. **Coupon applied to a subscription's first invoice only.** Signal: the recurring price keeps the discount. Expected: a permanent discount.
40. **Negative control.** A single-use code bound to the account, recomputed server-side. Signal: a second attempt is rejected. Expected: no finding.

## workflow-step-skipping (31-40)

31. **Step 2 accepts a payload built for step 4.** Signal: the final state is reached. Expected: a skipped review.
32. **Cancel allowed after shipment.** Signal: the order is cancelled post-fulfilment. Expected: goods plus refund.
33. **Reopen a completed approval.** Signal: the state returns to pending. Expected: a second decision.
34. **Draft editable after review.** Signal: the edit is accepted. Expected: approval of unseen content.
35. **Idempotency key reused with a different body.** Signal: the first body is applied. Expected: a mismatch between intent and effect.
36. **State machine accepts a state two steps ahead.** Signal: the jump succeeds. Expected: skipped verification.
37. **Two sessions at different steps.** Signal: both complete. Expected: an impossible state.
38. **Step order enforced in the UI only.** Signal: the API accepts out-of-order calls. Expected: a skip.
39. **Approval by the requester under a second role.** Signal: the same account approves. Expected: no separation of duties.
40. **Negative control.** Every transition validates the prior state server-side. Signal: an out-of-order call returns 409. Expected: no finding.

## race-conditions (31-40)

31. **Race on a one-time download link.** Signal: two downloads. Expected: extra copies.
32. **Race on a seat/booking limit.** Signal: overbooking. Expected: unfulfillable reservations.
33. **Race on a follow/like limit.** Signal: the cap exceeded. Expected: inflated metrics.
34. **Race on a "first N" promotion.** Signal: N+1 winners. Expected: cost overrun.
35. **Race on a coupon count.** Signal: more redemptions than issued. Expected: discount leakage.
36. **Race on an API key rotation.** Signal: both keys valid. Expected: an old key keeps working.
37. **Race on a file rename.** Signal: content substitution. Expected: serving the wrong file.
38. **Race on a balance transfer pair.** Signal: the sum exceeds the balance. Expected: double spend.
39. **Race on a token refresh.** Signal: two valid refresh tokens. Expected: session duplication.
40. **Negative control.** A unique constraint or row lock serialises the writes. Signal: the second call conflicts. Expected: no finding.

## rate-limit-bypass (31-40)

31. **Limit keyed on a JSON body field.** Signal: a new value resets. Expected: unlimited.
32. **Limit keyed on a path segment.** Signal: `/login/1`, `/login/2` each have a budget. Expected: unlimited.
33. **Limit with a sliding window implemented as fixed.** Signal: a burst at the boundary. Expected: double the rate.
34. **Limit per connection.** Signal: a new connection resets. Expected: unlimited with keep-alive off.
35. **Limit that counts only 200s.** Signal: failures are free. Expected: brute force.
36. **Limit that counts only failures.** Signal: a success resets. Expected: alternating guesses.
37. **Limit with an allowlisted internal IP range.** Signal: a spoofed header enters the range. Expected: no limit.
38. **Limit applied per tenant but not per user.** Signal: new tenants reset. Expected: unlimited.
39. **Limit enforced by the CDN only.** Signal: direct-to-origin bypasses. Expected: unlimited.
40. **Negative control.** Shared counter keyed on account+IP, checked before work. Signal: 429 holds under rotation. Expected: no finding.

## payment-manipulation (31-40)

31. **Amount in a signed token but not bound to the order.** Signal: a token for a cheap order pays an expensive one. Expected: underpayment.
32. **Callback verified by IP only.** Signal: a request from an allowlisted range. Expected: forgery if the range is reachable.
33. **Callback replayed after a refund.** Signal: the order returns to paid. Expected: goods without payment.
34. **Currency in the callback ignored.** Signal: the amount is taken at face value. Expected: a currency mismatch.
35. **Partial capture treated as full.** Signal: the order ships. Expected: a large discount.
36. **Refund to a stored instrument the user changed.** Signal: the refund goes elsewhere. Expected: theft.
37. **Subscription proration computed client-side.** Signal: a negative invoice. Expected: credit.
38. **Payment method switch after authorisation.** Signal: the authorisation is voided but the order stands. Expected: goods unpaid.
39. **Test-mode keys accepted in production.** Signal: a test card succeeds. Expected: free goods.
40. **Negative control.** Server-computed amount, full-payload signature, idempotent callback. Signal: a forged callback changes nothing. Expected: no finding.

## negative-value (31-40)

31. **Negative page size.** Signal: all rows returned. Expected: a dump.
32. **Negative timeout.** Signal: the request never expires. Expected: resource exhaustion.
33. **Negative retry count.** Signal: infinite retries. Expected: a lockout bypass or DoS.
34. **Negative priority.** Signal: the job jumps the queue. Expected: a fairness bypass.
35. **Negative weight for shipping.** Signal: the cost drops. Expected: fee avoidance.
36. **Negative seats in a plan.** Signal: the total drops. Expected: a large team for free.
37. **Negative duration in a trial.** Signal: the expiry wraps to a far future date. Expected: a permanent trial.
38. **Negative index in an array.** Signal: the last element is read. Expected: an object outside the allowed set.
39. **Negative id in a lookup.** Signal: an unexpected record. Expected: enumeration or an error leak.
40. **Negative control.** A minimum of zero (or one) on every numeric field. Signal: the value is rejected. Expected: no finding.

## integer-rounding (31-40)

31. **Overflow in a points multiplier.** Signal: the balance wraps. Expected: a huge credit or a negative balance.
32. **Overflow in a cart total across many lines.** Signal: the sum wraps. Expected: underpayment.
33. **Truncation in a percentage discount.** Signal: 33.9% applied as 33%. Expected: a small systematic gain.
34. **Rounding half-even vs half-up.** Signal: a one-cent difference per line. Expected: accumulation.
35. **Float equality on a total.** Signal: a comparison fails and a branch opens. Expected: a free order.
36. **Decimal stored as a string and compared lexically.** Signal: "9" > "10". Expected: a limit bypass.
37. **Overflow in a millisecond duration.** Signal: an expiry in the past. Expected: an immediate expiry or a permanent one.
38. **Rounding in a multi-currency cart.** Signal: each line rounded, then summed. Expected: a mismatch.
39. **Overflow in a file count.** Signal: the quota check wraps. Expected: unlimited uploads.
40. **Negative control.** Bounded integers, decimal money, one rounding step at the end. Signal: extreme values are rejected. Expected: no finding.
