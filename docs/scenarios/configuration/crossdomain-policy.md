# Crossdomain / clientaccesspolicy misconfiguration

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **`allow-access-from domain="*"`.** Signal: a wildcard rule in `/crossdomain.xml`. Expected: any Flash/Silverlight client reads this host's responses.
2. **`<domain uri="*">` in clientaccesspolicy.** Signal: the Silverlight wildcard. Expected: the same for Silverlight.
3. **Wildcard with `secure="false"`.** Signal: `secure="false"` on an HTTPS host. Expected: a plaintext page reads the HTTPS responses.
4. **Wildcard in `allow-http-request-headers-from`.** Signal: header wildcard. Expected: cross-origin requests carry arbitrary headers (including auth).
5. **Wildcard on an authenticated API host.** Signal: the policy is on `api.example`. Expected: any origin reads private API responses with the user's cookies.
6. **Policy listing internal hosts.** Signal: named internal domains in the file. Expected: internal topology disclosure.
7. **Policy served with a wrong content type.** Signal: `text/html` instead of `cross-domain-policy`. Signal: some clients ignore it, some sniff it. Expected: inconsistent enforcement; verify per client.
8. **Policy behind a login.** Signal: 302 to login. Expected: clients fail, but the file may still be readable at a second path.
9. **Policy cached forever.** Signal: a long `max-age`. Expected: a tightened policy does not reach clients.
10. **Policy at the root only, app under a path.** Signal: `/app/crossdomain.xml` missing while `/crossdomain.xml` is wildcard. Expected: scope confusion.
11. **`site-control permitted-cross-domain-policies="all"`.** Signal: the master policy allows any policy file. Expected: a permissive policy can be placed by a subdomain.
12. **Meta-policy allowing `by-content-type`.** Signal: `permitted-cross-domain-policies="by-content-type"`. Expected: any served file becomes a policy.
13. **Two policies disagree.** Signal: `crossdomain.xml` restrictive, `clientaccesspolicy.xml` wildcard. Expected: the weaker one governs for its client.
14. **Policy on a CDN origin.** Signal: the edge serves a stale wildcard file. Expected: the policy outlives the app.
15. **Negative control.** Both files absent or list explicit origins only. Signal: 404, or named domains without wildcards. Expected: no finding.
