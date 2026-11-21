# GraphQL

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. كل ما هنا POST
> قراءة (query) إلا ما هو مذكور كمutation.

1. **Introspection enabled.** `{__schema{types{name}}}` returns the schema. Signal: a full type list. Expected: the whole API surface, including admin types.
2. **Introspection disabled, field suggestions on.** A typo returns "Did you mean …". Signal: suggested field names. Expected: schema reconstruction.
3. **Alias amplification.** Many aliases in one query hit the resolver repeatedly. Signal: response time scales with alias count. Expected: resource exhaustion.
4. **Batching.** An array of queries in one request. Signal: the server executes all of them. Expected: brute force without rate limits.
5. **Batching for OTP brute force.** Thousands of `login` mutations in one body. Signal: many results in one response. Expected: 2FA bypass.
6. **Depth amplification.** A recursive type queried to depth 20. Signal: the response grows exponentially. Expected: DoS.
7. **Circular fragment.** A fragment that references itself. Signal: the parser loops or errors. Expected: DoS.
8. **Directive abuse.** `@include`/`@skip` used to shape a query the WAF does not recognise. Signal: the query passes filters. Expected: bypass of query allowlists.
9. **Query allowlist bypass via whitespace.** The allowlist matches exact strings; adding a comment changes the hash. Signal: the query runs. Expected: arbitrary queries.
10. **Persisted query confusion.** A persisted-query id maps to a different query. Signal: the wrong query runs. Expected: privilege bypass.
11. **Mutation without auth.** A mutation that should be protected resolves anonymously. Signal: the object changes. Expected: unauthenticated write.
12. **Field-level auth missing.** A protected field is readable through a nested type. Signal: the field returns data. Expected: data exposure.
13. **IDOR through a node id.** `node(id:…)` returns any object. Signal: another user's object. Expected: BOLA.
14. **Interface/union bypass.** A query on an interface returns a restricted concrete type. Signal: the restricted fields are present. Expected: auth bypass.
15. **Subscription without auth.** A websocket subscription streams events. Signal: events for other users. Expected: real-time data leak.
16. **Error message leakage.** Errors include stack traces and SQL. Signal: a `errors[].extensions` block with internals. Expected: information for the next step.
17. **Debug extensions.** `extensions.debug` returns timing and tracing. Signal: resolver timings. Expected: a blind-injection oracle.
18. **Field duplication.** The same field requested with different arguments in one query. Signal: both resolvers run. Expected: a race or a cost bypass.
19. **Cost analysis missing.** No query cost limit. Signal: a huge query is accepted. Expected: DoS.
20. **Rate limit per request, not per field.** One request with 1000 fields. Signal: the limit sees one request. Expected: brute force.
21. **GraphiQL/Playground exposed.** The IDE is reachable in production. Signal: an interactive console. Expected: easy exploration, sometimes mutations.
22. **GET-based queries.** The endpoint accepts GET. Signal: a query in the URL. Expected: CSRF-able reads, cache poisoning.
23. **CSRF via GET mutation.** A mutation accepted over GET. Signal: the state changes from a link. Expected: CSRF.
24. **Upload mutation without type check.** A file argument accepts any type. Signal: the file is stored. Expected: upload bypass.
25. **SQL injection in an argument.** A string argument reaches a raw query. Signal: an error or a time delay. Expected: injection.
26. **Injection in a filter object.** `filter:{field:"..."}` concatenated. Signal: the same. Expected: the same.
27. **Nested mutation in a query.** A query resolver performs a write. Signal: the state changes from a "read". Expected: CSRF-style write.
28. **Schema stitching leak.** A gateway exposes internal service types. Signal: types not in the public schema. Expected: internal surface.
29. **Federation `_service` query.** The subgraph SDL is returned. Signal: the full SDL. Expected: internal types and directives.
30. **Apollo `__typename` probing.** Type names reveal internal models. Signal: unexpected typenames. Expected: model discovery.
31. **Deprecated field still live.** A deprecated admin field resolves. Signal: data returned. Expected: forgotten surface.
32. **Argument default exposes data.** Omitting an argument returns all rows. Signal: the full list. Expected: mass exposure.
33. **Pagination without a cap.** `first: 100000`. Signal: all rows in one response. Expected: mass export.
34. **Negative pagination.** `first: -1` returns everything on some servers. Signal: the full list. Expected: the same.
35. **Negative control.** Introspection off in production, suggestions off, depth/cost limits on, field-level auth enforced. Signal: probes return errors without data. Expected: no finding.
