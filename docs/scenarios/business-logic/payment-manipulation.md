# Payment manipulation

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. كلها state-changing:
> dossier، والفحص الآمن يقتصر على شكل الطلب وترتيب الحالة.

1. **Amount from the client.** The checkout posts `amount` and the gateway charges it. Signal: a lower amount is accepted. Expected: pay less than the price.
2. **Currency from the client.** `currency=XXX` with a strong-currency amount. Signal: the charge is in the wrong currency. Expected: a large discount.
3. **Order id from the client.** The callback accepts any order id. Signal: a paid order for a cheap item marks an expensive one paid. Expected: free goods.
4. **Callback without signature.** The payment webhook has no HMAC. Signal: a forged POST marks the order paid. Expected: free goods.
5. **Signature checked but not the amount.** Signal: a valid signature over a different amount. Expected: underpayment.
6. **Signature checked but not the merchant.** Signal: a signature from another merchant account. Expected: cross-merchant fraud.
7. **Replay of a valid callback.** The same event delivered twice. Signal: two fulfilments. Expected: double goods.
8. **Callback accepted from any IP.** Signal: a request from the tester's host. Expected: forgery.
9. **Status set by the client after redirect.** `?status=success` drives the UI and the backend. Signal: the order becomes paid. Expected: free goods.
10. **Payment method downgrade.** Switch to "cash on delivery" after the card step. Signal: the order ships unpaid. Expected: goods without payment.
11. **Partial capture not enforced.** Capture 1% of the authorised amount. Signal: the order is fulfilled in full. Expected: 99% discount.
12. **Refund without capture.** Signal: the refund succeeds. Expected: credit without a charge.
13. **Refund to a different instrument.** Change the destination account. Signal: the refund goes elsewhere. Expected: theft.
14. **Double refund.** Two refunds for one payment. Signal: the total exceeds the charge. Expected: profit.
15. **Refund after a chargeback.** Signal: both succeed. Expected: double recovery.
16. **Trial without a payment method.** The trial grants paid features indefinitely. Signal: no expiry. Expected: free service.
17. **Subscription downgrade keeps the entitlement.** Signal: the higher tier remains. Expected: pay low, use high.
18. **Proration error on upgrade.** The credit exceeds the charge. Signal: a negative invoice. Expected: credit balance.
19. **Invoice editable.** The invoice line items accept edits. Signal: the total changes. Expected: a falsified invoice for reimbursement.
20. **Payment link reusable.** A single-use link works again. Signal: a second payment. Expected: double charge, or a free second order if the link implies payment.
21. **Payment link not bound to the order.** Signal: link A pays order B. Expected: confusion and fraud.
22. **Payment link without expiry.** Signal: months later it still works. Expected: stale links used.
23. **Amount in the link.** `?amount=1`. Signal: the charge follows the parameter. Expected: arbitrary price.
24. **Gateway test mode in production.** Test keys accepted. Signal: a test card succeeds. Expected: free goods.
25. **Idempotency key absent.** A retried request charges twice. Signal: two charges. Expected: customer harm, or a refund exploit.
26. **Idempotency key client-chosen.** Reuse a key with a different amount. Signal: the first amount is charged, the second order is fulfilled. Expected: mismatch.
27. **Rounding on currency conversion.** Convert, round down, convert back. Signal: a profit per cycle. Expected: arbitrage.
28. **Fee borne by the merchant on negative amounts.** Signal: a negative charge credits the buyer. Expected: profit.
29. **Chargeback without delivery proof.** Signal: the dispute is accepted. Expected: goods plus refund.
30. **Negative control.** The server computes the amount, verifies the callback signature over the full payload, binds the event to one order, and is idempotent. Signal: a forged or replayed callback changes nothing. Expected: no finding.
