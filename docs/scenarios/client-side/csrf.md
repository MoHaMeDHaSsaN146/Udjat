# CSRF

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. كل ما هنا
> state-changing: التنفيذ في dossier، والفحص الآمن يقتصر على قراءة الشكل.

1. **No token, cookie-only auth.** A transfer form posts only the amount and account. Signal: no hidden token, cookie `SameSite` absent or `None`. Expected: a cross-site form submits and moves money.
2. **Token present, not validated.** The hidden field exists but the server accepts a request with it removed. Signal: the same action succeeds with the field deleted. Expected: the token is decoration; CSRF works.
3. **Token not bound to the session.** A token minted in one session is accepted in another. Signal: replaying a token from a second account succeeds. Expected: an attacker mints a token and ships it to the victim.
4. **Static token.** The same token value appears for every user. Signal: two accounts return an identical token. Expected: one leaked page compromises everyone.
5. **Token only in the URL.** The token is a query parameter. Signal: it appears in access logs and in the `Referer` sent to third parties. Expected: leak → replay.
6. **Double-submit without a signature.** Token in cookie and in body, compared literally. Signal: the server does not sign the cookie. Expected: the attacker sets the cookie via a sibling subdomain or a header injection and forges the pair.
7. **SameSite=Lax with a GET state change.** A delete endpoint accepts GET. Signal: `SameSite=Lax` still sends the cookie on top-level navigation. Expected: a link click deletes the object.
8. **SameSite=None without a token.** Cross-site embedding is required by design. Signal: `SameSite=None; Secure` and no token. Expected: any site can post.
9. **Method override.** `_method=DELETE` or `X-HTTP-Method-Override` is honoured on a GET/POST. Signal: the override header changes the effective verb. Expected: a simple form performs a destructive action.
10. **JSON endpoint accepts text/plain.** The API parses the body regardless of content type. Signal: `Content-Type: text/plain` with a JSON body is accepted. Expected: no preflight, so a cross-site form can send it.
11. **JSON endpoint accepts form encoding.** Same idea with `application/x-www-form-urlencoded`. Signal: the API accepts both. Expected: a plain HTML form works cross-site.
12. **CORS `*` with credentials.** `Access-Control-Allow-Origin: *` plus `Allow-Credentials: true`. Signal: the browser would reject the pair, but a misconfigured proxy reflects the origin. Expected: the attacker reads the response, which turns CSRF into data theft.
13. **Login CSRF.** The login form has no token. Signal: a cross-site POST logs the victim into the attacker's account. Expected: the victim's later actions land in the attacker's account.
14. **Logout CSRF.** Logout is a GET. Signal: an image tag logs the user out. Expected: denial of service, and a setup step for other attacks.
15. **Password change CSRF.** The change form lacks a current-password field or a token. Signal: only the new password is required. Expected: full account takeover.
16. **Email change CSRF.** The email update has no re-authentication. Signal: the form accepts a new address with the session cookie alone. Expected: password reset goes to the attacker.
17. **2FA disable CSRF.** The disable endpoint takes no token. Signal: a single POST turns 2FA off. Expected: the second factor is removed silently.
18. **OAuth `state` missing.** The authorize request has no `state`. Signal: the callback accepts any code. Expected: login CSRF / account linking to the attacker's identity.
19. **Referer check bypassed by absence.** The server blocks only when `Referer` is present and wrong. Signal: a request with no `Referer` (via `rel=noreferrer` or a data: page) passes. Expected: the check is optional.
20. **Origin checked only when present.** Same pattern with `Origin`. Signal: omitting the header bypasses. Expected: cross-site request succeeds.
21. **Origin prefix match.** The check is `origin.startsWith("https://trusted")`. Signal: `https://trusted.evil.com` passes. Expected: a lookalike domain forges the request.
22. **Token bound to a non-HttpOnly cookie.** The token is readable by JS. Signal: the cookie lacks `HttpOnly`. Expected: any XSS turns into CSRF without reading the page.
23. **Token survives logout.** The token is not rotated on login/logout. Signal: the same value works before and after. Expected: a leaked token stays valid.
24. **Predictable token.** The token is a timestamp or a counter. Signal: two tokens differ by one. Expected: forgery without a leak.
25. **Token in a GET form.** The form uses `method=get`. Signal: the token lands in the URL and in `Referer`. Expected: leak to analytics and third parties.
26. **Multipart upload CSRF.** The upload form has no token. Signal: a cross-site multipart form is accepted. Expected: an attacker-chosen file lands in the victim's account.
27. **GraphQL over GET.** The endpoint accepts queries in the query string. Signal: a `mutation` is accepted via GET. Expected: a link performs a write.
28. **WebSocket without Origin check.** The socket authenticates by cookie only. Signal: a cross-site page opens the socket and sends a frame. Expected: actions run as the victim.
29. **Basic-auth intranet.** The browser attaches credentials automatically. Signal: no token, no custom header. Expected: a page on the internet reaches the intranet host (with DNS rebinding if needed).
30. **State-changing GET on an admin route.** `/admin/user/delete?id=…`. Signal: the route changes state on GET. Expected: an image tag or a prefetch performs it.
31. **Token in a meta tag, API also accepts a query token.** The UI is protected, the API is not. Signal: `?csrf_token=` is accepted. Expected: the weaker path is used.
32. **Payment confirmation CSRF.** The confirm step has no token and no re-auth. Signal: the POST is accepted with the session cookie alone. Expected: an unintended charge.
33. **Invite/role-change CSRF.** An admin action lacks a token. Signal: the action succeeds from a cross-site form. Expected: privilege escalation performed by the admin's browser.
34. **CSRF via a sibling subdomain.** A sibling hosts user content. Signal: the target trusts all subdomains for `Origin`. Expected: user content on the sibling forges requests to the app.
35. **Token checked only on POST, not on PUT/PATCH.** Signal: the same action via `PUT` skips the check. Expected: a form with method override, or fetch with `no-cors`, performs it.
