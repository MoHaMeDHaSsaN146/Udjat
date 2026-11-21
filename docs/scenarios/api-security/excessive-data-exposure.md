# Excessive data exposure (API)

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Full object in a list response.** The API returns every column; the UI shows three. Signal: fields like `password_hash`, `internal_notes`. Expected: sensitive data in the client.
2. **Nested object over-fetch.** A user object embeds the full organisation. Signal: billing data inside a profile response. Expected: cross-tenant exposure.
3. **Admin fields in a public schema.** `is_admin`, `credit_balance` returned to the owner. Signal: fields the UI never uses. Expected: business data.
4. **Soft-deleted records.** Deleted rows still returned. Signal: `deleted_at` set but present. Expected: data the user thought was gone.
5. **Other users' records in a list.** The list is not scoped. Signal: ids that are not the caller's. Expected: mass exposure.
6. **Search returns everything for an empty query.** Signal: an empty `q` returns all rows. Expected: dump in one request.
7. **Export endpoint without scoping.** `?format=csv` returns the whole table. Signal: rows beyond the user. Expected: full export.
8. **Debug fields behind a flag.** `?debug=1` adds internal fields. Signal: extra keys. Expected: internals.
9. **Version field with a legacy serializer.** `/v1` returns more fields than `/v2`. Signal: the old shape. Expected: exposure through an old client.
10. **GraphQL returns all fields by default.** A resolver returns the ORM object. Signal: fields not requested but present. Expected: exposure.
11. **Error object with the full entity.** A validation error echoes the record. Signal: the entity in the error body. Expected: exposure on failure.
12. **Pagination metadata leaks totals.** `total_count` reveals scale. Signal: a large count for a filtered query. Expected: business intelligence.
13. **Autocomplete endpoint.** Returns names/emails for any prefix. Signal: enumeration. Expected: user harvesting.
14. **Relationship expansion.** `?expand=all` returns linked objects. Signal: invoices inside an order. Expected: financial data.
15. **Field selection not enforced.** The client asks for `*`. Signal: the server honours it. Expected: the same.
16. **GraphQL introspection plus over-fetch.** Combined, the schema tells which fields to ask for. Signal: sensitive field names in the schema. Expected: targeted exposure.
17. **Timestamps reveal activity.** `last_login`, `last_ip`. Signal: fields the UI hides. Expected: tracking and targeting.
18. **Internal ids in a public response.** Sequential ids enable enumeration. Signal: `id` increments. Expected: scraping.
19. **Hashed secrets.** `password_hash` in the response. Signal: a bcrypt string. Expected: offline cracking.
20. **Tokens in the response body.** `api_key` returned alongside the profile. Signal: the key in JSON. Expected: account takeover.
21. **PII in a public feed.** Names, emails, phone numbers. Signal: a feed without auth. Expected: privacy breach.
22. **Location history.** Coordinates per event. Signal: a trail. Expected: physical tracking.
23. **Payment metadata.** Last four digits plus expiry. Signal: card metadata. Expected: fraud enablement.
24. **Internal notes in a support API.** Staff notes returned to the customer. Signal: `internal: true` fields. Expected: disclosure of assessments.
25. **Audit log exposure.** The log includes other users' actions. Signal: actor ids and IPs. Expected: privacy and security data.
26. **Feature flags in the response.** Unreleased features listed. Signal: flag names. Expected: roadmap and hidden surface.
27. **Stack traces in a 200 response.** The error is returned with a 200 and a trace. Signal: a trace field. Expected: internals.
28. **Bulk endpoint returns per-item errors with data.** Signal: partial objects in errors. Expected: exposure.
29. **ETag/Last-Modified leaks.** Changes reveal other users' activity on a shared resource. Signal: timestamps moving without the caller's action. Expected: inference.
30. **Negative control.** Responses are shaped by a strict serializer with an allowlist, and scoping is enforced per object. Signal: only the documented fields appear. Expected: no finding.
