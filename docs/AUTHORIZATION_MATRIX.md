# Authorization matrix

Select the authorization-matrix suggestion, provide two distinct test session cookies and matrix JSON, then review the request table. The first submit sends no target requests. Confirm the exact displayed matrix separately. A changed cookie, matrix or scope invalidates the preview digest. AI tools return the operator approval page for this check.

Each matrix uses GET by default on one exact HTTP service. A known query endpoint may declare `method: "POST"` with `read_only: true` (empty body); both fields and all session rows are bound to the approval digest. The preview displays each method. The operator must establish that the endpoint does not change state. Each matrix is bounded, with 3–20 object combinations and at most 60 total sends. Redirects are returned as inconclusive, never followed with credentials. A fresh HTTP opener is used for every request; cookies are supplied separately for A and B, and never to anonymous requests. Both sessions require an owned object that proves their session is working. Include a protected negative control. Only exact known canary, owner and tenant fields qualify as leakage. Shared login pages, failed baselines and CSRF denials are inconclusive. Verdict evidence stores counts and observed per-row object/session/method/status/expected access and canary-match flags, not bodies or cookies. Failed owned-object baselines name the affected session so expired or rotated cookies can be corrected.

Example metadata (replace URLs, field names and canaries with your authorized test data):

```json
{
  "sessions": {
    "A": {"role":"user","tenant":"one","user_id":"alice"},
    "B": {"role":"user","tenant":"one","user_id":"bob"}
  },
  "objects": [
    {"url":"https://example.test/item?id=1","owner":"A","allowed_sessions":["A"],"canary":"unique-test-canary-1","owner_field":"owner","tenant_field":"tenant","canary_field":"canary","negative_control":false},
    {"url":"https://example.test/protected?id=2","owner":"A","allowed_sessions":["A"],"canary":"unique-test-canary-2","owner_field":"owner","tenant_field":"tenant","canary_field":"canary","negative_control":true},
    {"url":"https://example.test/protected?id=3","owner":"B","allowed_sessions":["B"],"canary":"unique-test-canary-3","owner_field":"owner","tenant_field":"tenant","canary_field":"canary","negative_control":true}
  ]
}
```

An object may add `mutation` with `parameter`, `encoding`, `value`, and `known_values`. Decimal changes are restricted to ±1. Base64/hex decode and encode operator-known strings. UUIDs are selected only from the explicit known list; no UUID enumeration. Only one query parameter changes, and duplicate parameter occurrences are rejected. The displayed URL is the final mutated URL and is scope checked again. Every mutated object still requires its own known canary and ownership metadata.

State-changing methods, automatic object enumeration and compound parameter mutations are not enabled. Those require a separately reviewed fixture/cleanup workflow. This implementation does not claim mass-assignment coverage. The low request cap and denial of redirects deliberately limit coverage.
