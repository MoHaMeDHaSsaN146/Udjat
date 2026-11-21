# CORS misconfiguration

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Origin reflected with credentials.** The response echoes `Origin` and sets `Allow-Credentials: true`. Signal: `ACAO` equals the sent origin. Expected: any site reads authenticated responses.
2. **`*` with credentials.** `ACAO: *` plus `Allow-Credentials: true`. Signal: the pair (browsers reject it, proxies may not). Expected: a misconfigured layer still leaks.
3. **Null origin allowed.** `Origin: null` is echoed. Signal: `ACAO: null`. Expected: a sandboxed iframe reads responses.
4. **Suffix match.** `evil-trusted.example` accepted because the check ends with `trusted.example`. Signal: the reflected origin. Expected: a lookalike domain reads data.
5. **Prefix match.** `trusted.example.evil.example` accepted. Signal: reflected origin. Expected: same.
6. **Subdomain wildcard.** Any `*.trusted.example` accepted, and one subdomain hosts user content. Signal: the reflected subdomain origin. Expected: user content reads the API.
7. **HTTP origin accepted on HTTPS API.** `http://trusted.example` allowed. Signal: reflected. Expected: a network attacker injects a page on the same host.
8. **Preflight allows all methods.** `Access-Control-Allow-Methods: *`. Signal: the preflight response. Expected: destructive verbs from any origin.
9. **Preflight allows all headers.** `Allow-Headers: *` with credentials. Signal: the preflight. Expected: custom auth headers accepted cross-origin.
10. **Preflight cache too long.** `Max-Age: 86400`. Signal: the header. Expected: a policy change does not take effect for a day.
11. **Origin allowlist with a regex bug.** `^https://trusted\.example` unescaped dots. Signal: `https://trustedXexample` accepted. Expected: a registered lookalike.
12. **Port ignored.** `https://trusted.example:8443` accepted. Signal: reflected. Expected: a service on another port on the same host reads data.
13. **Scheme ignored.** `ws://trusted.example` accepted for an HTTP API. Signal: reflected. Expected: a websocket-origin page reads data.
14. **Credentials on a public endpoint.** `Allow-Credentials: true` on a static JSON. Signal: the header. Expected: low impact alone, but a foothold for chained attacks.
15. **Vary missing.** `ACAO` reflected but no `Vary: Origin`. Signal: a cache stores the first response. Expected: cache poisoning of CORS headers → another origin gets the wrong ACAO.
16. **Error responses CORS-open.** 401/500 carry `ACAO: *`. Signal: the header on errors. Expected: an attacker distinguishes valid users.
17. **GraphQL endpoint CORS-open.** Signal: `ACAO` reflected on `/graphql`. Expected: cross-origin queries with the victim's session.
18. **Internal admin API CORS-open.** Signal: reflected on `/admin/api`. Expected: an admin visiting a malicious page leaks data.
19. **File download CORS-open.** Signal: `ACAO: *` on a document endpoint. Expected: cross-origin reads of private files.
20. **Redirect follows with CORS.** A 302 to another origin keeps the ACAO. Signal: the header on the redirect. Expected: the browser applies it to the final origin in some flows.
21. **`Access-Control-Expose-Headers: *`.** Signal: the header. Expected: tokens in custom headers readable cross-origin.
22. **Origin from a header.** The app trusts `X-Forwarded-Host` to build ACAO. Signal: a forged header changes the response. Expected: full bypass.
23. **Case-insensitive origin compare.** `HTTPS://TRUSTED.EXAMPLE` accepted. Signal: reflected in a different case. Expected: a bypass of a naive allowlist.
24. **Trailing dot origin.** `https://trusted.example.` accepted. Signal: reflected. Expected: DNS-level tricks.
25. **IDN homograph.** A punycode origin passes a Unicode check. Signal: the reflected punycode. Expected: a lookalike domain reads data.
26. **Wildcard subdomain plus user subdomain takeover.** Signal: a dangling subdomain in the allowlist. Expected: an attacker hosts content on an allowed origin.
27. **Credentials with a wildcard reflected from a proxy.** Signal: two layers disagree. Expected: an edge case that still leaks in some clients.
28. **Preflight bypass via simple request.** A JSON API also accepts `text/plain`. Signal: no preflight needed. Expected: the CORS policy is irrelevant; CSRF applies.
29. **WebSocket origin unchecked.** The upgrade accepts any `Origin`. Signal: a cross-site socket connects. Expected: real-time data theft.
30. **Negative control.** ACAO echoes only exact allowlisted origins, credentials only where needed, `Vary: Origin` present. Signal: a foreign origin gets no ACAO. Expected: no finding.
