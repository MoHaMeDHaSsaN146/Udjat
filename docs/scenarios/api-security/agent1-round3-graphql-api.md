# API security — round 3 (sourced)

> Sourced from the Academy's GraphQL material, the OWASP API Security Top 10 and
> the gRPC reflection protocol. Abstract text, real reference.

1. **Field suggestions with introspection disabled.** Introspection is off, but
   a misspelled field returns "Did you mean 'productInformation'?". Signal: the
   error names a valid field. Expected: schema discovery without introspection.
   Source: <https://portswigger.net/web-security/graphql> (Suggestions).

2. **Introspection enabled in production.** `__schema` answers and lists every
   type, field and argument. Signal: a full schema document in the response.
   Expected: the whole API map, including fields the UI never calls. Source:
   <https://portswigger.net/web-security/graphql>

3. **Alias amplification.** One request contains hundreds of aliases of the
   same expensive field, bypassing a per-request rate limit. Signal: many
   resolver results in one response, one HTTP request counted. Expected: brute
   force or resource exhaustion. Source:
   <https://portswigger.net/web-security/graphql>

4. **Batching bypasses per-request authorization.** The gateway authorizes the
   first operation in a batch and executes the rest. Signal: one operation is
   denied alone but succeeds inside a batch. Expected: unauthorized mutations.
   Source: <https://portswigger.net/web-security/graphql>

5. **Circular query without a depth limit.** A self-referential field is nested
   until the executor walks the cycle many times. Signal: depth 8 executes with
   no complexity error. Expected: CPU and memory exhaustion. Source:
   <https://portswigger.net/web-security/graphql> (the depth probe is
   `graphql_depth_probe`).

6. **REST and GraphQL disagree on field authorization.** The REST serializer
   hides a privileged field; the GraphQL type exposes it to the same role.
   Signal: the field is present in GraphQL and absent in REST for the same
   account. Expected: privilege data leak through the newer surface. Source:
   <https://owasp.org/API-Security/editions/2023/en/0x11-t10/> (API1/API3,
   broken object and property level authorization).

7. **Old API version still mounted.** `/v1` remains reachable after `/v2` ships,
   without the authorization fix added to `/v2`. Signal: the same object is
   denied on `v2` and returned on `v1`. Expected: the fixed check is bypassed by
   version rollback. Source:
   <https://owasp.org/API-Security/editions/2023/en/0x11-t10/> (API9, improper
   inventory management).

8. **gRPC reflection exposes the service catalogue.** HTTP/2 `list_services`
   answers without authentication. Signal: service names and methods returned
   by the reflection call. Expected: the API surface is enumerable without
   credentials. Source: <https://github.com/grpc/grpc/blob/master/doc/server-reflection.md>

9. **Excessive data in an error object.** A failed mutation returns the whole
   object, including fields the caller may not read. Signal: fields present in
   the error payload that are absent from the authorized read. Expected:
   property-level authorization bypass. Source:
   <https://owasp.org/API-Security/editions/2023/en/0x11-t10/> (API3).
