# Missing security headers

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **No CSP.** Signal: neither `Content-Security-Policy` nor report-only. Expected: any injection executes; no defence in depth.
2. **No `X-Content-Type-Options`.** Signal: header absent. Expected: MIME sniffing turns an uploaded text file into HTML/JS.
3. **No `X-Frame-Options` and no `frame-ancestors`.** Signal: both absent. Expected: clickjacking.
4. **No HSTS.** Signal: no `Strict-Transport-Security` on an HTTPS response. Expected: SSL-strip downgrade.
5. **HSTS without `includeSubDomains`.** Signal: the directive missing. Expected: a subdomain serves HTTP and sets cookies for the parent.
6. **HSTS with a short `max-age`.** Signal: `max-age=300`. Expected: a narrow protection window.
7. **No `Referrer-Policy`.** Signal: header absent; default leaks full URLs cross-origin. Expected: tokens in URLs leak to third parties.
8. **`Referrer-Policy: unsafe-url`.** Signal: explicit. Expected: full URL leakage.
9. **No `Permissions-Policy`.** Signal: absent. Expected: embedded frames use camera/mic/geolocation without restriction.
10. **CSP with `unsafe-inline`.** Signal: the directive. Expected: inline injection executes.
11. **CSP with `unsafe-eval`.** Signal: the directive. Expected: `eval`-based DOM XSS works.
12. **CSP with `*` in `script-src`.** Signal: wildcard. Expected: any host serves the payload.
13. **CSP missing `object-src`.** Signal: no `object-src 'none'`. Expected: plugin/Flash-era vectors, PDF embedding.
14. **CSP missing `base-uri`.** Signal: absent. Expected: `<base>` injection re-points relative scripts.
15. **CSP missing `form-action`.** Signal: absent. Expected: a form posts credentials to the attacker.
16. **CSP missing `frame-ancestors`.** Signal: absent. Expected: framing allowed even with a strict `script-src`.
17. **CSP report-only only.** Signal: `Content-Security-Policy-Report-Only`. Expected: nothing is blocked.
18. **CSP nonce static.** Signal: the same nonce across responses. Expected: injected scripts reuse it.
19. **CSP hash list stale.** Signal: hashes for old inline scripts, current ones missing (so `unsafe-inline` was added). Expected: weakened policy.
20. **Cache-Control on authenticated pages.** Signal: no `no-store`. Expected: back-button and shared-cache exposure.
21. **`X-XSS-Protection: 1; mode=block`.** Legacy header that can introduce issues in old browsers. Signal: present. Expected: mostly noise; note it, do not rely on it.
22. **Server banner with version.** Signal: `Server:`/`X-Powered-By:`. Expected: version targeting.
23. **`X-Powered-By` present.** Signal: framework version. Expected: CVE lookup.
24. **No `Cross-Origin-Opener-Policy`.** Signal: absent. Expected: `window.opener` access (tabnabbing, Spectre-class isolation).
25. **No `Cross-Origin-Resource-Policy`.** Signal: absent. Expected: cross-origin embedding of authenticated resources.
26. **No `Cross-Origin-Embedder-Policy`.** Signal: absent. Expected: no isolation; side-channel risk.
27. **CORS headers on HTML pages.** Signal: `ACAO: *` on a document. Expected: cross-origin reads of the DOM? No — but it signals a blanket policy; verify with the API.
28. **Header only on the root, not on subpaths.** Signal: `/` has CSP, `/app/*` does not. Expected: the real app is unprotected.
29. **Header set by the CDN only.** Signal: the origin response lacks it; the edge adds it. Expected: direct-to-origin requests bypass the policy.
30. **Negative control.** CSP with nonce, HSTS with a year and subdomains, nosniff, frame-ancestors none, referrer strict-origin. Signal: all present. Expected: no finding.
