# Workflow step skipping

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. كلها state-changing:
> الإثبات في dossier، والفحص الآمن يقتصر على ترتيب الخطوات المعلن.

1. **Direct hit on the final step.** The multi-step form's last endpoint accepts a POST without the earlier steps. Signal: the order/report is created. Expected: skipped verification.
2. **Step token absent.** The wizard passes a `step=3` parameter; the server trusts it. Signal: `step=3` accepted from the start. Expected: skip to the end.
3. **Step token static.** The same token for every session. Signal: replay works. Expected: skip from any session.
4. **Backward navigation re-opens a completed step.** Go back to "verify email" after skipping it. Signal: the step is re-enterable and can be marked done. Expected: the gate is bypassed.
5. **Parallel steps.** Submit step 3 while step 2 is in progress. Signal: both accepted. Expected: a state the workflow forbids.
6. **Duplicate submission.** Replay the final POST. Signal: two orders/reports. Expected: double effect, or a bypass of a one-time gate.
7. **Verification skipped by a flag.** `verified=true` in the body. Signal: the server accepts it. Expected: skip the check.
8. **KYC step skipped.** The account becomes active without the document step. Signal: the status changes after the later step. Expected: an unverified account with full limits.
9. **Payment step skipped.** The order moves to "paid" without the payment callback. Signal: the status is set by the client. Expected: goods without payment.
10. **Cart step skipped.** Checkout accepts line items directly. Signal: the order contains items never added through the cart. Expected: price/tier bypass.
11. **Approval step skipped.** A two-person approval is bypassed by calling the action endpoint. Signal: the action executes once. Expected: single-actor approval.
12. **Email confirmation skipped.** The account is usable before confirming. Signal: login succeeds. Expected: registration with unowned addresses.
13. **Phone verification skipped.** The number is marked verified without the code. Signal: the flag flips. Expected: bypass of SMS gating.
14. **Onboarding skipped.** The feature unlocks before the required setup. Signal: the API returns data. Expected: access to a half-provisioned tenant.
15. **Step order swapped.** Step 4 before step 2. Signal: both succeed. Expected: inconsistent state, often a privilege change.
16. **Draft state editable after submission.** Edit a submitted request. Signal: the edit is accepted. Expected: approval of content the reviewer never saw.
17. **Status set directly.** The client posts `status=approved`. Signal: the status changes. Expected: self-approval.
18. **Reviewer action on own request.** No separation of duties. Signal: the same account approves. Expected: fraud.
19. **Cancel after ship.** The cancel endpoint works in any state. Signal: the order is cancelled after fulfilment. Expected: goods plus refund.
20. **Return without delivery.** A return is accepted for an undelivered order. Signal: the refund proceeds. Expected: free goods.
21. **Re-open a closed ticket.** Signal: the state returns to open. Expected: SLA and audit confusion, sometimes a re-run of side effects.
22. **Retry a completed job.** The job endpoint re-runs a finished task. Signal: duplicate side effects. Expected: double credits or double mail.
23. **Skip a captcha step.** The form accepts a submission without the captcha field. Signal: accepted. Expected: automation.
24. **Skip a terms-acceptance step.** Signal: the account is created without it. Expected: compliance gap, sometimes a legal bypass.
25. **Skip a quota step.** The plan upgrade step is bypassed and limits lift. Signal: the higher limits apply. Expected: free upgrade.
26. **Two tabs, two steps.** Tab A at step 2, tab B at step 4. Signal: both complete. Expected: an impossible combination.
27. **Idempotency key reused.** The same key for different payloads. Signal: the second payload is accepted or silently dropped. Expected: replay or lost update.
28. **State machine accepts unknown states.** `status=shipped` from "new". Signal: accepted. Expected: skipping payment/verification.
29. **Refund step before capture.** A refund is issued for an uncaptured payment. Signal: the refund succeeds. Expected: credit without a charge.
30. **Negative control.** Every step validates the prior state server-side and rejects out-of-order calls. Signal: a skipped step returns 409. Expected: no finding.
