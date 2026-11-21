# Price / quantity tampering

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. كل ما هنا
> state-changing: الإثبات في quote/preview، والتنفيذ الكامل dossier.

1. **Price field accepted from the client.** The cart posts `price=100` and the server charges it. Signal: the quote total equals the posted price. Expected: pay what you choose.
2. **Hidden field edited.** The form carries `unit_price` hidden; the server trusts it. Signal: the total follows the field. Expected: the same.
3. **Quantity accepted as a float.** `quantity=0.001` charges a fraction. Signal: the total scales below one unit. Expected: near-zero payment for a full unit.
4. **Quantity as a string.** `quantity=1e3` parsed by one layer, ignored by another. Signal: the total differs from the displayed quantity. Expected: price/quantity mismatch.
5. **Quantity capped in the UI only.** The server accepts 9999. Signal: the quote accepts it. Expected: stock exhaustion or a bulk discount applied per unit.
6. **Price in a cookie.** The cart stores the price client-side. Signal: editing the cookie changes the total. Expected: arbitrary price.
7. **Price in a JWT without a signature check.** Signal: a modified claim changes the total. Expected: arbitrary price, plus a hint of a wider auth flaw.
8. **Currency switch after pricing.** The item is priced in a strong currency, the payment in a weak one. Signal: the total keeps the numeric value while the currency code changes. Expected: a large discount.
9. **Discount applied before the line price.** Order of operations gives a bigger discount than intended. Signal: the total is lower than price×qty−discount. Expected: a systematic underpayment.
10. **Bundle price recalculated per item.** A bundle priced as one unit is charged per item at the bundle rate. Signal: the total is a fraction of the bundle. Expected: cheap bulk purchase.
11. **Free-shipping threshold bypass.** The threshold checks the pre-discount subtotal. Signal: the total drops below the threshold but shipping stays free. Expected: fee avoidance.
12. **Tax applied after a discount the server did not apply.** Signal: tax on the discounted amount while charging the undiscounted price. Expected: inconsistent totals that favour the buyer in refunds.
13. **Price from a referral parameter.** `?price=` or `?tier=` changes the unit price. Signal: the parameter is reflected in the total. Expected: arbitrary pricing.
14. **Price from a header.** `X-Price` or `X-Currency` trusted. Signal: the header changes the total. Expected: the same.
15. **Cart merge duplicates a line at the old price.** Merging an anonymous cart with a logged-in cart keeps the cheaper price twice. Signal: two lines, one price. Expected: double quantity at a stale price.
16. **Quantity changed after the quote.** The quote is priced for 1, the order is placed for 10. Signal: the order total is 10× the quote. Expected: the reverse — a quote for 10, an order for 1 at the bulk price.
17. **Preview endpoint trusted.** `/cart/preview` computes the total; `/cart/order` trusts the preview id. Signal: a tampered preview id carries the price. Expected: arbitrary price.
18. **Rounding on the line vs the total.** Line rounding down, total rounding up. Signal: a one-cent differential per line. Expected: a small but repeatable gain, or a loss for the merchant.
19. **Negative shipping.** Shipping is a line item that accepts a negative value. Signal: the total drops. Expected: a discount larger than the order.
20. **Gift wrap price.** A paid option accepts a negative quantity. Signal: the total drops. Expected: the same.
21. **Minimum order bypass.** The check runs before a line is removed. Signal: the final total is below the minimum. Expected: an order that should not exist.
22. **Coupon applied to the shipping line.** Signal: the discount exceeds the item subtotal. Expected: an underpayment.
23. **Price stored per session.** Two tabs, one old price. Signal: the older tab checks out at the old price after a price change. Expected: buying at a stale price.
24. **Bulk tier computed on the pre-edit quantity.** Change 10→1 after the tier applies. Signal: the unit price stays at the bulk tier. Expected: one unit at the bulk rate.
25. **API accepts both `amount` and `total`.** One is validated, the other is charged. Signal: the two disagree. Expected: the unvalidated one wins.
26. **Order created from a template.** The order copies a stored template with a price field. Signal: editing the template changes future orders. Expected: persistent mispricing.
27. **Price with a thousands separator.** `1,000` parsed as `1`. Signal: the total is three orders of magnitude low. Expected: near-free purchase.
28. **Locale decimal comma.** `10,50` parsed as `1050` or `10`. Signal: the total swings. Expected: either overcharge (refund abuse) or undercharge.
29. **Unit vs total confusion.** The client sends the total in the unit field. Signal: the total becomes qty×total. Expected: overcharge, then a refund/chargeback angle.
30. **Negative control.** The server recomputes every line from its own catalogue and ignores client prices. Signal: a tampered field changes nothing. Expected: no finding.
