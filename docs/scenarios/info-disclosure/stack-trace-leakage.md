# Stack trace / error leakage

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Framework traceback.** A 500 renders the call stack. Signal: file paths and function names. Expected: internals for the next step.
2. **SQL error.** `You have an error in your SQL syntax`. Signal: the statement fragment. Expected: schema mapping and injection confirmation.
3. **ORM error with parameters.** Signal: the bound values. Expected: data leakage.
4. **Template error.** Signal: the template path and line. Expected: SSTI confirmation.
5. **Deserialization error.** Signal: a class name and gadget hint. Expected: gadget selection.
6. **File-not-found with the absolute path.** Signal: `/var/www/...`. Expected: filesystem layout.
7. **Permission error.** Signal: the path and the user. Expected: privilege context.
8. **Timeout with a query.** Signal: the SQL text. Expected: injection oracle.
9. **Connection error with the host.** Signal: internal hostnames. Expected: internal topology.
10. **Dependency error with a version.** Signal: library version. Expected: CVE lookup.
11. **Null pointer with a field name.** Signal: the model field. Expected: schema.
12. **Type error with the expected type.** Signal: the validation rule. Expected: bypass shaping.
13. **JSON parse error with a snippet.** Signal: the body fragment. Expected: parser behaviour.
14. **XML parse error with the entity.** Signal: entity expansion state. Expected: XXE confirmation.
15. **CORS error leaking the origin check.** Signal: the allowed origins list. Expected: allowlist mapping.
16. **Auth error distinguishing user states.** Signal: "user not found" vs "wrong password". Expected: enumeration.
17. **Rate-limit error with the key.** Signal: the key used. Expected: bypass.
18. **Cache error with the key.** Signal: the cache key. Expected: poisoning.
19. **Payment error with the gateway response.** Signal: the raw gateway message. Expected: business logic details.
20. **Trace in a header.** `X-Debug-Trace`. Signal: a trace id or stack. Expected: internals in logs.
21. **Trace in a 200 response.** The error is returned with a 200. Signal: an `error` field with a trace. Expected: silent leakage.
22. **Source line in the error.** Signal: a code line. Expected: logic disclosure.
23. **Stack trace in an email.** A cron failure emails the trace. Signal: the mail body. Expected: internals to a wrong recipient.
24. **Stack trace in a public status page.** Signal: a trace block. Expected: mass disclosure.
25. **Negative control.** Errors return a correlation id and a generic message. Signal: no paths, no SQL, no versions. Expected: no finding.
