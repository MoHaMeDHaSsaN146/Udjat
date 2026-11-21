# Negative value exploitation

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. القيمة السالبة
> تحوّل "خصم" إلى "إضافة" أو "شراء" إلى "استرداد".

1. **Negative quantity in the cart.** `quantity=-1` reduces the total below zero. Signal: the total flips sign. Expected: a credit balance or a free order.
2. **Negative quantity in a quote.** Signal: the quote total is negative. Expected: an order that pays the buyer.
3. **Negative price.** `price=-100`. Signal: the line total is negative. Expected: the same.
4. **Negative shipping.** Signal: the total drops. Expected: a discount larger than the order.
5. **Negative tax.** Signal: the tax line is negative. Expected: underpayment.
6. **Negative discount.** A "discount" field with a negative value adds. Signal: the total rises (overcharge) or the discount becomes a credit.
7. **Negative tip.** Signal: the tip reduces the total. Expected: underpayment.
8. **Negative points redemption.** `points=-500` adds points. Signal: the balance grows. Expected: unlimited points.
9. **Negative transfer.** A transfer of -100 moves money the other way. Signal: the recipient loses, the sender gains. Expected: theft by reversal.
10. **Negative deposit.** Signal: the balance grows. Expected: free money.
11. **Negative refund.** A refund of -50 becomes a charge, or a credit. Signal: the direction flips. Expected: either double charge (customer harm) or credit (fraud).
12. **Negative invoice line.** Signal: the invoice total is lower than the sum of the positive lines. Expected: underpayment.
13. **Negative quantity in a return.** Signal: the return credit is larger than the purchase. Expected: profit.
14. **Negative weight/size for shipping.** Signal: the shipping cost drops. Expected: fee avoidance.
15. **Negative duration subscription.** Signal: the expiry moves backwards or wraps. Expected: a long entitlement.
16. **Negative seats.** Signal: the per-seat total drops. Expected: a large team for free.
17. **Negative page/limit in pagination.** `limit=-1` returns everything. Signal: the full table. Expected: mass data exposure.
18. **Negative offset.** Signal: an error or a full dump. Expected: data exposure.
19. **Negative id.** Signal: an unexpected object or an error revealing the query. Expected: enumeration or injection.
20. **Negative amount in a donation.** Signal: the "donation" debits the receiver. Expected: theft.
21. **Negative count in a bulk action.** Signal: the action applies to a computed set. Expected: unintended deletions or credits.
22. **Negative value in a stock adjustment.** Signal: stock increases beyond the real count. Expected: oversell.
23. **Negative in a currency conversion.** Signal: the converted amount flips. Expected: profit per cycle.
24. **Negative in an exchange rate field.** Signal: the rate is accepted. Expected: arbitrary conversion.
25. **Negative in a percentage field.** Signal: the percentage adds instead of subtracts. Expected: profit.
26. **Negative in a time zone offset.** Signal: a date shifts into a privileged window. Expected: a schedule bypass.
27. **Negative in a retry count.** Signal: an infinite retry loop or zero retries. Expected: DoS or a bypass of a lockout.
28. **Negative in a batch size.** Signal: the batch processes everything. Expected: resource exhaustion.
29. **Negative in a file size limit.** Signal: the limit is bypassed. Expected: oversized upload.
30. **Negative control.** Every numeric field is validated against a minimum of zero (or one) and the server recomputes totals. Signal: a negative value is rejected. Expected: no finding.
