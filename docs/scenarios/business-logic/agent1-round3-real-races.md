# Business logic — round 3 (sourced)

> Each entry comes from a disclosed report, advisory or Academy topic. The text
> is abstract; the reference is the real report. All of these mutate state and
> stay **dossiers**.

1. **Gift card redeemed in parallel.** The balance check and the redemption
   write are separate; eight concurrent redemptions all pass the check. Signal:
   more credited value than the card held. Expected: free balance. Source:
   <https://hackerone.com/reports/759247>

2. **Retest payment duplicated.** Confirming the same retest in parallel pays
   the researcher once per request. Signal: duplicate payout records for one
   retest. Expected: platform loses money. Source:
   <https://hackerone.com/reports/429026>

3. **Email activation replay.** Activating the same address concurrently grants
   the one-time reward more than once. Signal: the reward counter increases per
   parallel request. Expected: unlimited in-game currency. Source:
   <https://hackerone.com/reports/509629>

4. **Invitation limit bypass.** The member-count check runs before the insert;
   parallel invites exceed the plan limit. Signal: more members than the plan
   allows. Expected: paid tier bypass. Source:
   <https://hackerone.com/reports/115007>

5. **Coupon stacked by race.** The same coupon is applied to several carts at
   once and the usage counter is incremented after the discount. Signal: one
   coupon, several discounted orders. Expected: arbitrary discount. Source:
   <https://hackerone.com/reports/157996>

6. **Promotion redemption limit exceeded.** A code with a redemption cap is
   redeemed more times than the cap when requests arrive together. Signal: the
   redemption table has more rows than the limit. Expected: unlimited use of a
   limited promotion. Source: <https://hackerone.com/reports/1717650>

7. **2FA reset left active after cancellation.** Several reset requests are
   started; cancelling one leaves the others scheduled. Signal: a pending reset
   survives the cancellation. Expected: 2FA removed after the delay. Source:
   <https://hackerone.com/reports/2598548>

8. **Verification race against an email change.** The old address is verified
   while the account is being moved to a new one, so the new owner inherits a
   verified account. Signal: a verified flag on an address the attacker chose.
   Expected: account takeover. Source:
   <https://hackerone.com/reports/3020733>

9. **Workflow step skipped.** A later step of a multi-page flow is requested
   directly; the server trusts the client to have completed the earlier steps.
   Signal: the final action succeeds without the prerequisite state. Expected:
   an order or approval completed out of order. Source:
   <https://portswigger.net/web-security/logic-flaws>

10. **Rounding below the linear total.** A fractional quantity is priced with
    integer rounding, so the total is less than quantity times unit price.
    Signal: the quote is lower than the linear expectation. Expected: a small
    but repeatable discount. Source:
    <https://portswigger.net/web-security/logic-flaws> (rounding is covered in
    the Academy's business-logic topic; the quote-only check is
    `rounding_probe`).
