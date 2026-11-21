# XSSI (Cross-Site Script Inclusion)

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Bare JSON array.** `/api/me` returns `[{…}]` with no prefix. Signal: the body starts with `[` and no anti-XSSI token. Expected: an attacker page includes it as a script and reads the array.
2. **Bare JSON object.** `{…}` at the top level is a block, not an expression — but a `with`/`this` trick can still capture it in some engines. Signal: no prefix, no `nosniff`. Expected: limited; verify per browser.
3. **Array with sensitive fields.** The array contains tokens. Signal: token fields in the JSON. Expected: direct theft.
4. **`callback=` JSONP.** The endpoint supports JSONP. Signal: `?callback=alert` wraps the body. Expected: arbitrary JS execution.
5. **JSONP without a callback whitelist.** Signal: any function name accepted, including `alert`. Expected: XSS.
6. **JSONP with a dot-path callback.** `callback=a.b.c`. Signal: the path is accepted. Expected: calling a deep function with the data.
7. **`angular.callbacks._0` JSONP.** The Angular convention is accepted. Signal: the response calls it. Expected: interaction with an Angular app's global.
8. **JSONP over HTTPS only.** Signal: the endpoint is HTTPS but the attacker page is HTTP → blocked. Expected: no finding in that case; note the condition.
9. **`Content-Type: text/html` on JSON.** Signal: the response is HTML-typed. Expected: the browser executes it as a script when included.
10. **Missing `nosniff`.** Signal: no `X-Content-Type-Options`. Expected: sniffing turns JSON into a script.
11. **`Content-Disposition: inline` on JSON.** Signal: the header. Expected: the browser may render/execute it.
12. **Array with `__proto__` keys.** Signal: the parsed object pollutes when assigned. Expected: client-side prototype pollution.
13. **CSRF token in the JSON.** Signal: a token field. Expected: an attacker reads the token via XSSI and forges requests.
14. **Email address in the array.** Signal: PII. Expected: user enumeration.
15. **Pagination metadata with counts.** Signal: totals in the JSON. Expected: business intelligence.
16. **Error responses as bare JSON.** A 401 returns `{"error":…}` without a prefix. Signal: the shape. Expected: a login-state oracle for any site.
17. **Authenticated JSONP.** The callback endpoint requires a session cookie. Signal: cookies sent on script include. Expected: cross-site reads of private data.
18. **`SameSite=Lax` JSONP.** Signal: the cookie is sent on top-level navigation but not on subresource includes. Expected: the attack fails — record the mitigation.
19. **Cacheable JSON with `Vary` missing.** Signal: no `Vary: Cookie`. Expected: a cached private response served to another user.
20. **Negative control.** JSON responses start with `)]}'` or `while(1);`, carry `nosniff`, and no JSONP exists. Signal: the prefix breaks script inclusion. Expected: no finding.
