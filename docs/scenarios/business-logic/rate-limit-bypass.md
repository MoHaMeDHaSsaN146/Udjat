# Rate limit bypass

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Per-IP limit only.** Rotating `X-Forwarded-For` resets the counter. Signal: the 429 disappears with a new header value. Expected: unlimited attempts.
2. **Per-account limit only.** Rotating the username (case, whitespace) resets it. Signal: `User`, `user`, `user ` counted separately. Expected: spray across variants.
3. **Limit keyed on a cookie.** Clearing the cookie resets. Signal: no cookie, new window. Expected: unlimited.
4. **Limit keyed on a header the client controls.** `X-Client-Id`. Signal: a new id resets. Expected: unlimited.
5. **Limit on the endpoint, not the action.** `/login` limited, `/api/login` not. Signal: the second path works. Expected: bypass.
6. **Limit per host header.** Changing `Host` resets. Signal: a new counter. Expected: bypass.
7. **Limit per HTTP method.** POST limited, PUT not. Signal: PUT accepted. Expected: bypass.
8. **Limit per content type.** Form limited, JSON not. Signal: JSON accepted. Expected: bypass.
9. **Limit reset by a successful request.** One success clears the counter. Signal: alternate success/failure. Expected: unlimited failures.
10. **Limit with a coarse window.** 10 per minute, window aligned to the clock. Signal: 20 in two seconds across the boundary. Expected: double the rate.
11. **Distributed nodes without a shared counter.** Round-robin hits different nodes. Signal: the limit never triggers. Expected: N× the rate.
12. **Counter stored in a cache that evicts.** Filling the cache resets. Signal: the counter disappears under load. Expected: bypass under pressure.
13. **Negative counting.** A malformed request decrements the counter. Signal: the limit recedes. Expected: unlimited.
14. **Integer overflow in the counter.** Signal: after many requests the counter wraps. Expected: bypass (rare, but real).
15. **Limit bypassed by parallel requests.** All arrive before the increment. Signal: the burst exceeds the limit. Expected: the same as race.
16. **Limit applied after the expensive work.** The check runs late. Signal: CPU rises while the response is 429. Expected: resource exhaustion.
17. **OTP resend limit absent.** The resend button has no limit. Signal: unlimited SMS. Expected: cost and harassment.
18. **Password reset limit absent.** Signal: unlimited reset mails. Expected: mail bombing.
19. **Login lockout bypassed by case.** `Admin` vs `admin` on a case-insensitive backend. Signal: the lockout applies per string. Expected: continued guessing.
20. **Lockout bypassed by Unicode.** A homoglyph in the username. Signal: a new counter. Expected: the same.
21. **Lockout bypassed by a trailing dot in the email.** `user@example.com.` Signal: a new key. Expected: the same.
22. **Lockout bypassed by plus-addressing.** `user+1@example.com`. Signal: a new key, same inbox. Expected: the same.
23. **Lockout on the account, not the IP.** A distributed attack avoids it. Signal: one attempt per IP. Expected: no lockout, full spray.
24. **Lockout releases on any success.** A known-good account resets the IP counter. Signal: alternate a valid login. Expected: unlimited attempts on the target.
25. **Rate limit on a GET but the action is a POST.** Signal: the POST is unlimited. Expected: bypass.
26. **Rate limit on the HTML form, not the API.** Signal: the API accepts a burst. Expected: bypass.
27. **Rate limit with an allowlisted IP range.** Spoofing a trusted header puts you in the range. Signal: no 429. Expected: bypass.
28. **Rate limit reset by logout.** Signal: a new session, a new counter. Expected: unlimited.
29. **Rate limit per tenant.** Creating tenants resets. Signal: a new tenant id. Expected: bypass.
30. **Negative control.** The counter is keyed on the account and the IP, shared across nodes, and checked before the work. Signal: the 429 holds under rotation and parallelism. Expected: no finding.
