# Race conditions (classic and advanced)

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. كلها state-changing
> وتحتاج تنفيذ متزامن → dossier. الإشارة القابلة للرصد الآمن: endpoint بلا قفل
> ولا idempotency.

1. **Single-use coupon, two carts.** Two parallel checkouts with the same code. Signal: both orders confirm. Expected: double redemption.
2. **Balance withdrawal.** Two parallel transfers from one balance. Signal: the sum exceeds the balance. Expected: negative balance or double spend.
3. **Gift card redemption.** The same card redeemed twice concurrently. Signal: two credits. Expected: free balance.
4. **Vote/like limit.** Parallel votes beyond the cap. Signal: the counter exceeds the limit. Expected: inflated counts.
5. **One-time token.** The reset token used twice in the same second. Signal: both succeed. Expected: two password changes.
6. **Inventory oversell.** The last unit sold to two buyers. Signal: stock goes negative. Expected: unfulfillable orders.
7. **Referral bonus.** The bonus credited twice for one signup. Signal: two credits. Expected: free money.
8. **Limit overrun (single packet).** The entire request repeated in one TCP packet so the server parses them back-to-back. Signal: both processed within the same handler window. Expected: a race that is otherwise hard to hit.
9. **Limit overrun on a file upload quota.** Two uploads at once exceed the quota. Signal: storage above the limit. Expected: quota bypass.
10. **Race on "first login" bonus.** Two logins at once. Signal: the bonus applied twice. Expected: duplicate credit.
11. **Race on a password reset.** Two resets, the older token still valid. Signal: both tokens work. Expected: an attacker keeps access.
12. **Race on account deletion.** Delete while a session is active. Signal: the session still works after deletion. Expected: a zombie account.
13. **Race on role change.** Downgrade while an action runs. Signal: the action executes with the old role. Expected: privilege retention.
14. **Race on 2FA enrollment.** Enable while a login is in flight. Signal: the login completes without the factor. Expected: bypass.
15. **Race on email change.** Change the email while a reset is in flight. Signal: the reset goes to the old address and the change succeeds. Expected: takeover.
16. **Race on the withdrawal fee.** Two withdrawals each below the fee threshold. Signal: the fee charged once or not at all. Expected: fee avoidance.
17. **Race on a refund.** Refund twice in parallel. Signal: the refund total exceeds the payment. Expected: profit.
18. **Race on a "one per customer" item.** Two orders. Signal: both accepted. Expected: limit bypass.
19. **Race on the cart merge.** Merge twice. Signal: duplicated lines. Expected: quantity inflation at a fixed price.
20. **Race on an approval count.** Two approvals needed; one actor sends both. Signal: the count reaches two. Expected: single-actor approval.
21. **Race on the rate-limit counter.** Parallel requests before the counter increments. Signal: more requests than the limit. Expected: brute-force window.
22. **Race on the OTP attempt counter.** Signal: more attempts than allowed. Expected: OTP brute force.
23. **Race on the file-rename step.** Two renames to the same target. Signal: one file overwrites the other. Expected: content substitution.
24. **Race on the cache write.** Two responses for one key. Signal: the wrong body served later. Expected: cache poisoning via timing.
25. **Race on a database upsert.** Two inserts create duplicates. Signal: two rows for a unique key. Expected: duplicated side effects.
26. **Race on a lock file.** The lock is created after the check. Signal: two workers hold it. Expected: duplicate job execution.
27. **Race with a slow downstream.** The check passes, the downstream is slow, the state changes. Signal: the stale check is used. Expected: a time-of-check/time-of-use gap.
28. **Race across regions.** Two regions accept the same write. Signal: divergent state. Expected: double spend in a distributed system.
29. **Race on a soft delete.** Restore and delete in parallel. Signal: the record is both. Expected: an object that should not be reachable.
30. **Negative control.** A unique constraint or a row lock serialises the operations. Signal: the second request gets a conflict. Expected: no finding.
