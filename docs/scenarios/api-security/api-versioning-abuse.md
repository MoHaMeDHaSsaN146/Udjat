# API versioning abuse

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **`/v1` still live.** The current API is `/v3`; `/v1` answers. Signal: 200 on `/v1/…`. Expected: an older, weaker surface.
2. **`/v1` without auth.** The old version skipped the middleware. Signal: 200 anonymously. Expected: unauthenticated access.
3. **`/v1` without rate limits.** Signal: no 429 under load. Expected: brute force.
4. **`/v1` returns more fields.** The old serializer is richer. Signal: extra keys. Expected: data exposure.
5. **`/v1` accepts a weaker token.** Signal: an expired/unsigned token works. Expected: auth bypass.
6. **Version in a header.** `Accept-Version: 1`. Signal: the header selects the old behaviour. Expected: the same.
7. **Version in a query.** `?version=1`. Signal: the parameter is honoured. Expected: the same.
8. **Version in a cookie.** Signal: the cookie downgrades. Expected: the same, harder to spot.
9. **Version negotiation fallback.** An unknown version falls back to the oldest. Signal: `v99` returns v1 behaviour. Expected: an accidental downgrade.
10. **Version prefix in the host.** `v1.api.example`. Signal: the host resolves. Expected: an unmaintained deployment.
11. **Beta version exposed.** `/v4-beta` reachable. Signal: 200 with new fields. Expected: unreleased surface with weaker controls.
12. **Internal version exposed.** `/internal/v1`. Signal: 200. Expected: staff endpoints.
13. **Old version skips authorization.** The check was added in v2. Signal: v1 returns another user's object. Expected: BOLA.
14. **Old version skips input validation.** Signal: a payload rejected by v3 is accepted by v1. Expected: injection.
15. **Old version returns stack traces.** Signal: verbose errors. Expected: internals.
16. **Old version uses a deprecated auth scheme.** Basic auth accepted. Signal: `Authorization: Basic` works. Expected: credential replay.
17. **Old version ignores CORS policy.** Signal: `ACAO: *` on v1 only. Expected: cross-origin reads.
18. **Old version caches differently.** Signal: v1 responses cached without `Vary`. Expected: cache poisoning or cross-user leakage.
19. **Version alias.** `/latest` points at an old build. Signal: the response differs from `/v3`. Expected: a stale surface.
20. **Version in the path with a trailing slash.** `/v1//admin` bypasses a rule keyed on `/v1/admin`. Signal: 200. Expected: access-control bypass.
21. **Case variation.** `/V1/admin`. Signal: routed to v1. Expected: rule bypass.
22. **Encoded version.** `/v%31/admin`. Signal: decoded to v1. Expected: rule bypass.
23. **Old version with a different JSON parser.** Signal: duplicate keys accepted. Expected: parser-differential attacks.
24. **Old version without pagination caps.** Signal: all rows returned. Expected: mass export.
25. **Negative control.** Only the current version is routed; old versions return 410. Signal: a clear retirement response. Expected: no finding.
