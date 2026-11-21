# Phase B — api-security complex scenarios

## graphql (25)

1. [CHAINED] The introspection result reveals a mutation that needs an IDOR to exploit. Expected: schema then object access.
2. [CHAINED] A batching flaw brute-forces an OTP issued by another flow. Expected: the OTP flow is the enabler.
3. [MULTI] Enable introspection via a header, then query the schema. Expected: a two-step discovery.
4. [MULTI] The alias amplification needs a warm connection to matter. Expected: a transport step.
5. [BYPASS] Introspection is off but field suggestions are on. Expected: schema reconstruction one typo at a time.
6. [BYPASS] The depth limit counts fields, not fragments; a fragment bomb passes. Expected: a limit bypass.
7. [TRAP] Introspection is on but the schema is public by design. Expected: no finding.
8. [TRAP] The endpoint requires an auth token for every query. Expected: no anonymous surface.
9. [COMBO] GraphQL plus IDOR: `node(id:)` returns another user's object. Expected: BOLA.
10. [COMBO] GraphQL plus excessive data: a nested type returns the full entity. Expected: mass exposure.
11. [CHAINED] A subdomain takeover hosts the GraphQL client that sends the query. Expected: origin trust.
12. [MULTI] The exploit needs a persisted query id that is enumerable. Expected: an id step.
13. [BYPASS] The cost limit ignores fragments. Expected: an unbounded query.
14. [BYPASS] The rate limit is per request, not per field. Expected: one request, many operations.
15. [TRAP] The depth limit rejects the payload. Expected: negative.
16. [COMBO] GraphQL plus CSRF: a GET query mutates state. Expected: a cross-site write.
17. [CHAINED] An XSSI read reveals the operation names. Expected: discovery.
18. [MULTI] The mutation needs a second query to read the effect. Expected: a two-query sequence.
19. [BYPASS] The allowlist hashes the query string; a comment changes the hash. Expected: an allowlist bypass.
20. [TRAP] The server disables suggestions and introspection. Expected: negative.
21. [COMBO] GraphQL plus cache poisoning: a query response is cached by URL. Expected: cross-user data.
22. [CHAINED] A source disclosure reveals the schema file. Expected: discovery.
23. [MULTI] The alias attack needs several rounds to stay under the rate limit. Expected: a pacing step.
24. [BYPASS] The auth check runs on the operation name; an alias renames it. Expected: a name bypass.
25. [TRAP] The endpoint is a mock with static data. Expected: negative.

## excessive-data-exposure (25)

1. [CHAINED] The exposed field is a token used against another service. Expected: disclosure to access.
2. [CHAINED] An IDOR returns another user's full object. Expected: BOLA plus over-fetch.
3. [MULTI] The extra fields appear only on the detail endpoint. Expected: a route step.
4. [MULTI] The debug flag must be set before the fields appear. Expected: a state step.
5. [BYPASS] The serializer excludes fields by name; a case variant slips through. Expected: a case bypass.
6. [BYPASS] The field is excluded on `GET` but included on `PATCH` response. Expected: the unguarded verb.
7. [TRAP] The extra fields are public by design. Expected: no finding.
8. [TRAP] The response is filtered by a gateway. Expected: verify the client sees it.
9. [COMBO] Over-fetch plus cache: the response is cached without `Vary`. Expected: cross-user.
10. [COMBO] Over-fetch plus GraphQL: a nested type returns the entity. Expected: mass exposure.
11. [CHAINED] A subdomain takeover hosts a client that logs the full response. Expected: data at rest.
12. [MULTI] The fields appear only after a version rollback. Expected: a downgrade step.
13. [BYPASS] The field is hidden in the HTML but present in the JSON. Expected: a client-side hide.
14. [BYPASS] The field is redacted with `***` but the hash is in another field. Expected: a partial redaction.
15. [TRAP] The field is a derived value with no sensitivity. Expected: no finding.
16. [COMBO] Over-fetch plus username enumeration: emails in the list. Expected: harvesting.
17. [CHAINED] An IDOR reveals the object ids for a bulk fetch. Expected: discovery.
18. [MULTI] The export endpoint needs a job to complete. Expected: a delayed step.
19. [BYPASS] The pagination limit is enforced but `?all=1` bypasses it. Expected: a parameter bypass.
20. [TRAP] The API returns only the caller's data. Expected: no finding.
21. [COMBO] Over-fetch plus cache poisoning: the full object is cached. Expected: mass exposure.
22. [CHAINED] A source disclosure reveals the serializer's field list. Expected: targeted request.
23. [MULTI] The fields appear only for a specific `Accept` header. Expected: a negotiation step.
24. [BYPASS] The field is excluded from the schema but still serialised. Expected: a schema mismatch.
25. [TRAP] The extra fields are audit metadata with no PII. Expected: low impact — record.

## api-versioning-abuse (25)

1. [CHAINED] The old version lacks the auth check added in v2. Expected: the downgrade is the bypass.
2. [CHAINED] A source disclosure reveals the version list. Expected: discovery.
3. [MULTI] The version must be negotiated via a header the proxy passes. Expected: a header step.
4. [MULTI] The old version needs a different token format. Expected: a token step.
5. [BYPASS] The path rule blocks `/v1/admin` but not `/v1//admin`. Expected: a normalisation bypass.
6. [BYPASS] The version is case-insensitive; `/V1/admin` passes. Expected: a case bypass.
7. [TRAP] The old version returns 410. Expected: negative.
8. [TRAP] The old version is routed to the same handler. Expected: no difference — verify.
9. [COMBO] Versioning plus IDOR: v1 returns another user's object. Expected: BOLA.
10. [COMBO] Versioning plus CORS: v1 has a wildcard policy. Expected: cross-origin reads.
11. [CHAINED] A subdomain takeover hosts a client pinned to v1. Expected: a stale client.
12. [MULTI] The version needs a feature flag cookie. Expected: a state step.
13. [BYPASS] The `Accept` media type selects v1. Expected: a negotiation bypass.
14. [BYPASS] The `?version=` parameter overrides the path. Expected: a parameter bypass.
15. [TRAP] The version is only a label; behaviour is identical. Expected: negative.
16. [COMBO] Versioning plus cache: v1 responses are cached under v3 keys. Expected: cross-version leakage.
17. [CHAINED] An IDOR reveals the internal version names. Expected: discovery.
18. [MULTI] The exploit needs the v1 token endpoint first. Expected: a two-step.
19. [BYPASS] The beta version skips the rate limit. Expected: a beta bypass.
20. [TRAP] The old version requires a different host that is not routable. Expected: negative.
21. [COMBO] Versioning plus excessive data: v1 returns more fields. Expected: exposure.
22. [CHAINED] A source map reveals the v1 route names. Expected: discovery.
23. [MULTI] The version needs a client certificate. Expected: a credential step.
24. [BYPASS] The version prefix is stripped by a proxy but honoured by the origin. Expected: a proxy mismatch.
25. [TRAP] The old version is a read-only mirror. Expected: no write impact.

## grpc (25)

1. [CHAINED] Reflection reveals a method that needs an IDOR to abuse. Expected: discovery plus object access.
2. [CHAINED] A leaked token from an HTTP endpoint authenticates the socket. Expected: cross-protocol reuse.
3. [MULTI] The exploit needs a streaming call held open while a second call mutates state. Expected: a concurrency step.
4. [MULTI] The deadline must be long enough for the payload to process. Expected: a timing step.
5. [BYPASS] The auth interceptor runs on unary calls but not streaming. Expected: the unguarded method type.
6. [BYPASS] Metadata is trusted from a header the proxy sets. Expected: identity spoofing.
7. [TRAP] Reflection is off and the schema is unknown. Expected: blocked, not a finding.
8. [TRAP] The service requires mTLS. Expected: no anonymous surface.
9. [COMBO] gRPC plus SSRF: a method fetches a URL. Expected: internal access.
10. [COMBO] gRPC plus excessive data: a response includes the full entity. Expected: exposure.
11. [CHAINED] A subdomain takeover hosts the gRPC-Web client. Expected: origin trust.
12. [MULTI] The exploit needs an h2c upgrade first. Expected: a transport step.
13. [BYPASS] The message size limit is per frame, not per message. Expected: a size bypass.
14. [BYPASS] The rate limit is per connection; a new connection resets. Expected: a connection bypass.
15. [TRAP] The server enforces a max message size. Expected: negative.
16. [COMBO] gRPC plus CSRF via gRPC-Web: a simple POST. Expected: a cross-site call.
17. [CHAINED] An XSSI read reveals the method names. Expected: discovery.
18. [MULTI] The call needs a specific metadata token from a prior call. Expected: a two-call sequence.
19. [BYPASS] The deadline is not propagated, so the downstream work outlives the client. Expected: resource exhaustion.
20. [TRAP] The error returns `PermissionDenied` with no data. Expected: negative.
21. [COMBO] gRPC plus cache poisoning: the gateway caches a response. Expected: cross-user.
22. [CHAINED] A source disclosure reveals the proto files. Expected: discovery.
23. [MULTI] The exploit needs a warm connection to reuse the stream. Expected: a connection step.
24. [BYPASS] The reflection service is enabled but only on the health port. Expected: a port step.
25. [TRAP] The service is a mock with static responses. Expected: negative.

## xssi (25)

1. [CHAINED] The readable JSON contains a CSRF token. Expected: read then forge.
2. [CHAINED] The readable JSON contains an API key. Expected: lateral access.
3. [MULTI] The JSON is only readable after login, so a login CSRF comes first. Expected: a state step.
4. [MULTI] The response is cached; the read needs a warm cache. Expected: a caching step.
5. [BYPASS] The prefix is present but the browser ignores it for a different content type. Expected: a type bypass.
6. [BYPASS] `nosniff` is present but the response is also JSONP. Expected: the JSONP path.
7. [TRAP] The response is prefixed with `)]}'`. Expected: negative.
8. [TRAP] The endpoint is unauthenticated and public. Expected: no sensitive data.
9. [COMBO] XSSI plus CSRF: the token read enables the write. Expected: read plus write.
10. [COMBO] XSSI plus prototype pollution: the array carries `__proto__`. Expected: pollution on parse.
11. [CHAINED] A subdomain takeover hosts the page that includes the JSON. Expected: origin trust.
12. [MULTI] The JSON is paginated; multiple includes are needed. Expected: a multi-read.
13. [BYPASS] `SameSite=Lax` blocks the cookie on include but not on a top-level navigation. Expected: verify the flow.
14. [BYPASS] The cookie is `SameSite=None` and the JSON has no prefix. Expected: the full read.
15. [TRAP] The JSON is served with `Content-Disposition: attachment`. Expected: no script execution.
16. [COMBO] XSSI plus excessive data: the array is a full user list. Expected: mass harvesting.
17. [CHAINED] An open redirect delivers the include to a same-origin page. Expected: the delivery step.
18. [MULTI] The exploit needs the victim to visit two pages. Expected: a two-visit chain.
19. [BYPASS] The prefix is stripped by a proxy. Expected: a proxy-induced bypass.
20. [TRAP] The endpoint requires a custom header. Expected: no script include.
21. [COMBO] XSSI plus cache poisoning: the JSON is cached for another user. Expected: cross-user read.
22. [CHAINED] A source disclosure reveals the JSON endpoint. Expected: discovery.
23. [MULTI] The read needs a specific `Accept` header the browser sends. Expected: a negotiation step.
24. [BYPASS] The callback name is validated but the JSONP still wraps a fixed name. Expected: a candidate, not arbitrary code.
25. [TRAP] The response is `text/plain` with `nosniff`. Expected: negative.

## reflected-file-download (25)

1. [CHAINED] The filename is controlled through an open redirect that sets the path. Expected: the redirect is the enabler.
2. [CHAINED] A stored value becomes the filename. Expected: a stored variant.
3. [MULTI] The file is generated by a job, then downloaded. Expected: a two-step.
4. [MULTI] The name must be set before the export starts. Expected: an order dependency.
5. [BYPASS] The filename is sanitised but the `Content-Type` is not. Expected: a type override.
6. [BYPASS] The extension is appended by the server after the attacker's name. Expected: a double extension.
7. [TRAP] The name is generated server-side. Expected: negative.
8. [TRAP] The download is forced as `application/octet-stream`. Expected: no execution.
9. [COMBO] RFD plus CSV injection: the file is a spreadsheet with a formula. Expected: execution on open.
10. [COMBO] RFD plus XSS: the filename is reflected in the download page. Expected: page execution.
11. [CHAINED] A subdomain takeover hosts the file the download links to. Expected: origin trust.
12. [MULTI] The download needs a session that permits the export. Expected: a state step.
13. [BYPASS] The CRLF is filtered in the name but not in a header parameter. Expected: header injection.
14. [BYPASS] The name is truncated at 100 chars; the extension is cut and re-added. Expected: a length trick.
15. [TRAP] The browser ignores the filename and uses the URL. Expected: limited impact.
16. [COMBO] RFD plus cache poisoning: the file is cached under a static path. Expected: mass download.
17. [CHAINED] An IDOR reveals another user's export name. Expected: discovery.
18. [MULTI] The export needs a format parameter set first. Expected: a parameter step.
19. [BYPASS] The extension blacklist misses `.hta`. Expected: an alternate executable.
20. [TRAP] The file is served with `X-Content-Type-Options: nosniff` and a safe type. Expected: negative.
21. [COMBO] RFD plus tabnabbing: the download page opens a new tab. Expected: a two-window chain.
22. [CHAINED] A source disclosure reveals the export route. Expected: discovery.
23. [MULTI] The file must be generated twice to hit the vulnerable path. Expected: a repeat step.
24. [BYPASS] The RTL override is allowed in the name. Expected: a disguised executable.
25. [TRAP] The server renames every download to a UUID. Expected: negative.
