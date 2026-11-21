# Verbose error messages

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Validation error listing every rule.** Signal: the full constraint list. Expected: bypass shaping.
2. **Type error with the expected type.** Signal: "expected int, got string". Expected: parser behaviour.
3. **Missing field error with the schema.** Signal: the required fields. Expected: request construction.
4. **Enum error with allowed values.** Signal: the list. Expected: state discovery.
5. **Foreign key error with the table.** Signal: the constraint name. Expected: schema.
6. **Unique constraint with the column.** Signal: the column name. Expected: schema.
7. **SQL error with the query fragment.** Signal: `WHERE id = …`. Expected: injection confirmation.
8. **NoSQL error with the operator.** Signal: `$where is not allowed`. Expected: filter bypass.
9. **XML error with the entity.** Signal: the entity name. Expected: XXE.
10. **JSON error with the offset.** Signal: the byte offset. Expected: parser quirks.
11. **Multipart error with the boundary.** Signal: the expected boundary. Expected: smuggling.
12. **JWT error with the claim.** Signal: `aud` mismatch. Expected: claim structure.
13. **OAuth error with the parameter.** Signal: `invalid_redirect_uri`. Expected: allowlist mapping.
14. **CORS error with the origin.** Signal: "origin not allowed". Expected: allowlist mapping.
15. **File type error with the allowed list.** Signal: the list. Expected: upload bypass.
16. **Size error with the limit.** Signal: the exact bytes. Expected: chunking.
17. **Rate limit error with the window.** Signal: "try again in 42s". Expected: pacing.
18. **Auth error with the realm.** Signal: the realm name. Expected: internal naming.
19. **Method error with allowed methods.** Signal: `Allow: GET, PUT`. Expected: verb discovery.
20. **Negative control.** A generic message with a correlation id for every failure. Signal: identical shape. Expected: no finding.
