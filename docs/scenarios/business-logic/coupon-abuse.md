# Coupon / discount abuse

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. الإثبات الآمن في
> preview/quote؛ الاستهلاك الفعلي dossier.

1. **Stacking two percent coupons.** Each applies to the already-discounted total. Signal: the combined discount exceeds either alone. Expected: a deeper discount than allowed.
2. **Same coupon twice.** The cart accepts the code twice. Signal: two identical lines. Expected: double discount.
3. **Case variation of the same code.** `SAVE10` and `save10` treated as different. Signal: both accepted. Expected: double application.
4. **Whitespace variation.** `SAVE10 ` accepted and counted separately. Signal: a second line. Expected: the same.
5. **Coupon reuse after removal.** Remove, re-add, discount persists. Signal: the discount counter does not decrement. Expected: unlimited reuse.
6. **Coupon reused across accounts.** A single-use code works for many accounts. Signal: the second account also gets it. Expected: mass abuse.
7. **Coupon with no expiry check.** An expired code is accepted. Signal: the preview shows the discount. Expected: expired campaigns still redeemable.
8. **Expiry checked client-side only.** Signal: the API accepts it. Expected: the same.
9. **Minimum-spend checked before a removal.** Add an item, apply the coupon, remove the item. Signal: the discount stays. Expected: a discount on a smaller cart.
10. **Coupon applied to gift cards.** Signal: the discount reduces a stored-value purchase. Expected: cash-equivalent at a discount.
11. **Coupon on an already-free item.** Signal: the discount spills onto other lines. Expected: a larger effective discount.
12. **Percent coupon with a negative quantity line.** Signal: the discount base becomes negative. Expected: the total increases (refund angle) or the discount doubles.
13. **Fixed-amount coupon larger than the cart.** The balance goes negative and is credited. Signal: a credit balance appears. Expected: free money.
14. **Coupon code enumeration.** Codes are sequential or short. Signal: a valid code found by trying a range. Expected: discount discovery.
15. **Coupon leaked in the HTML.** Unreleased codes in a comment or a JS bundle. Signal: the string in the source. Expected: early access to campaigns.
16. **Referral code self-redemption.** A user refers themselves with a second account. Signal: both sides credited. Expected: free credit.
17. **Referral credit on cancellation.** The credit stays after the order is cancelled. Signal: balance unchanged. Expected: repeatable credit.
18. **Discount applied twice via two endpoints.** `/cart/apply` and `/checkout/apply` both discount. Signal: the total drops twice. Expected: double discount.
19. **Coupon transferred between carts.** A coupon bound to one cart is accepted in another session. Signal: the preview accepts it. Expected: sharing codes.
20. **Coupon bound to a product, applied to the cart.** Signal: the discount applies to everything. Expected: a wider discount.
21. **Coupon with a rounding exploit.** A 1% coupon on a 0.01 item rounds up to a free item. Signal: the line total becomes 0. Expected: free units at scale.
22. **Stacking with a price match.** The price-match refund plus the coupon exceeds the price. Signal: the net is negative. Expected: profit from buying.
23. **Coupon in a URL.** `?coupon=` applies automatically. Signal: a link applies a code. Expected: distribution outside the intended channel, plus CSRF-style application.
24. **Bulk coupon generation predictable.** Codes derived from a timestamp. Signal: two codes differ by one. Expected: generation of valid codes.
25. **Coupon race.** The same single-use code applied concurrently to two carts. Signal: both orders succeed. Expected: double redemption.
26. **Refund keeps the discount.** Refund at the pre-discount price. Signal: the refund exceeds the payment. Expected: profit per order.
27. **Partial refund ignores the coupon.** Signal: the refunded amount is higher than the paid share. Expected: the same, at smaller scale.
28. **Loyalty points redeemed twice.** Points are spent but not decremented under a race. Signal: the balance stays. Expected: unlimited redemption.
29. **Discount on a subscription renewal.** The one-time coupon applies to every renewal. Signal: the recurring price stays low. Expected: permanent discount.
30. **Negative control.** The server validates the code, binds it to the account, applies once, and recomputes totals. Signal: stacking and reuse are rejected. Expected: no finding.
