# Integer overflow / rounding abuse

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **32-bit quantity overflow.** `quantity=2147483648` wraps to a negative. Signal: the total flips. Expected: a credit or a free order.
2. **Price × quantity overflow.** A large quantity pushes the line total past 2^31. Signal: the line is negative. Expected: the cart total drops.
3. **Sum overflow across lines.** Many large lines overflow the total. Signal: the total wraps. Expected: underpayment.
4. **Signed/unsigned mismatch.** A negative in a uint field becomes huge. Signal: a giant quantity. Expected: stock or price corruption.
5. **Integer division truncation.** Points converted at 1:100 truncate to zero. Signal: the credit is zero. Expected: lost value (customer harm) or a free conversion.
6. **Rounding half-up on the line, half-down on the total.** Signal: a one-cent gap per line. Expected: accumulation.
7. **Rounding a percentage discount up.** 1% of 0.01 rounds to 0.01. Signal: the line becomes free. Expected: free units at scale.
8. **Rounding a currency conversion twice.** Signal: a profit per conversion. Expected: arbitrage.
9. **Float representation error.** `0.1 + 0.2` stored as `0.30000000000000004`. Signal: the total differs from the display by a fraction. Expected: reconciliation gaps, refund abuse.
10. **Decimal stored as float.** Large values lose precision. Signal: the last digits change. Expected: a mismatch between charged and recorded amounts.
11. **Scientific notation accepted.** `1e3` parsed as 1000 in one layer and as a string in another. Signal: the totals disagree. Expected: price manipulation.
12. **Leading zeros.** `0100` parsed as octal 64 in one layer. Signal: the total is 64. Expected: a discount.
13. **Hex input.** `0x64` parsed as 100 by a lenient parser. Signal: accepted. Expected: bypass of a string-based filter.
14. **Very long digits.** `999…9` truncated by a column. Signal: a different value stored. Expected: mismatch between payment and record.
15. **Negative zero.** `-0` displayed as 0 but compared as negative. Signal: a branch takes the negative path. Expected: a logic bypass.
16. **NaN from a division.** `quantity=0` causes a division by zero in a unit-price calculation. Signal: NaN in the total. Expected: the order proceeds at zero or crashes.
17. **Infinity from a large exponent.** Signal: the total is `Infinity`. Expected: a bypass of a maximum check.
18. **Overflow in a timestamp.** A duration in milliseconds overflows. Signal: the expiry is in the past or far future. Expected: an entitlement that never ends.
19. **Overflow in a counter.** The view counter wraps to negative. Signal: a negative count. Expected: ranking manipulation.
20. **Overflow in a file size.** The size check wraps. Signal: an oversized upload accepted. Expected: storage exhaustion.
21. **Overflow in a batch total.** Signal: a negative batch sum. Expected: a credit.
22. **Rounding in tax.** Tax rounded per line vs per invoice. Signal: a gap. Expected: small systematic gain.
23. **Rounding in a split payment.** Three-way split leaves a remainder. Signal: the sum differs from the total. Expected: an unallocated cent, or a mismatch that fails reconciliation.
24. **Rounding in points accrual.** Points rounded down per order. Signal: the user loses fractions. Expected: customer harm; also a complaint vector.
25. **Negative rounding on refunds.** The refund rounds up. Signal: the refund exceeds the payment. Expected: profit per refund.
26. **Truncation in a percentage.** `discount=33.333` truncated to 33. Signal: a mismatch between advertised and applied. Expected: consumer-protection issue, or an underpayment.
27. **Integer keys in JSON.** A 64-bit id loses precision in JavaScript. Signal: the id changes in the client. Expected: operating on the wrong object.
28. **Overflow in a pagination offset.** `offset=2^31` wraps to negative. Signal: the first page or an error. Expected: enumeration or a bypass.
29. **Overflow in a rate-limit window.** A very large window value wraps. Signal: the limit never applies. Expected: brute force.
30. **Negative control.** Values are bounded, stored as decimals, and totals are recomputed with a single rounding step. Signal: extreme values are rejected. Expected: no finding.
