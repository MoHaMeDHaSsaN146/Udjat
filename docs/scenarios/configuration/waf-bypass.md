# WAF bypass

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. الهدف هنا هو
> الوصول لنفس الـsink رغم إن الفلتر بيحجب الشكل المتوقع — مش "تكسير" الفلتر.

1. **Case variation.** `<ScRiPt>` or `UnIoN SeLeCt`. Signal: the block page disappears and the sink behaves the same. Expected: the rule is case-sensitive.
2. **Whitespace substitution.** Tabs, `/**/`, newlines between SQL keywords. Signal: the payload passes and the query still parses. Expected: the rule expects single spaces.
3. **Comment injection.** `/*!50000SELECT*/` (MySQL versioned comment). Signal: the DB executes, the WAF sees a comment. Expected: bypass.
4. **HTTP parameter pollution.** The WAF inspects the first value; the app uses the last. Signal: two values, different behaviour. Expected: the filtered value is decoy.
5. **Double encoding.** `%2527` for a quote. Signal: the app decodes twice. Expected: the rule sees `%27`.
6. **Unicode normalisation.** A fullwidth character folds to ASCII after the WAF. Signal: the sink receives the ASCII form. Expected: bypass.
7. **Chunked transfer.** The body is split into chunks; the WAF inspects one chunk. Signal: the app reassembles and executes. Expected: inspection gap.
8. **Content-Type switch.** The rule only inspects `application/x-www-form-urlencoded`; send JSON. Signal: the body still parses. Expected: bypass.
9. **Multipart boundary tricks.** The payload is placed in a part the WAF does not parse. Signal: the app reads it. Expected: bypass.
10. **JSON duplicate keys.** The WAF reads the first key, the app the last. Signal: different values. Expected: bypass.
11. **Overlong UTF-8.** `%c0%af` for `/`. Signal: the app's decoder accepts it. Expected: path filter bypass.
12. **Path normalisation mismatch.** `/./admin`, `//admin`, `/admin/.`, `/admin%2f`. Signal: the WAF sees one path, the app another. Expected: access to the protected route.
13. **Semicolon path parameter.** `/admin;x=/`. Signal: the servlet strips it, the WAF does not. Expected: bypass.
14. **Encoded `?` in the path.** `%3F` truncates a suffix the WAF relies on. Signal: the app routes to the base path. Expected: bypass of a rule tied to the suffix.
15. **Header case.** `x-forwarded-for` vs `X-Forwarded-For` where the rule is case-sensitive. Signal: the app reads it, the WAF ignores it. Expected: IP spoofing.
16. **Duplicate headers.** Two `X-Forwarded-For` values; the WAF reads the first, the app the last. Signal: the app logs the second. Expected: IP-based bypass.
17. **HTTP/2 pseudo-header abuse.** `:path` with an unusual form. Signal: the edge normalises differently from the origin. Expected: route bypass.
18. **Absolute-form request line.** `GET http://host/admin HTTP/1.1`. Signal: the origin accepts it. Expected: rule mismatch.
19. **Body size boundary.** Payload split across the inspected prefix and the rest. Signal: the app reads the whole body. Expected: inspection limit.
20. **Compression.** A gzip body the WAF does not decompress. Signal: the app decompresses. Expected: bypass.
21. **Charset trick.** `charset=ibm037` changes how quotes are read. Signal: the app decodes with the declared charset. Expected: the rule reads different bytes.
22. **Null byte.** `%00` truncates the inspected string. Signal: the app ignores or truncates differently. Expected: bypass.
23. **Case-insensitive file extension.** `.PHP` vs `.php` where the rule matches lowercase. Signal: the server executes it. Expected: upload bypass.
24. **Alternate extension.** `.phtml`, `.php5`, `.phar`. Signal: executed by the handler. Expected: upload bypass.
25. **Trailing dot/space in the filename.** `shell.php.` — Windows strips it. Signal: the stored name loses the dot. Expected: execution.
26. **Double extension with a null.** `shell.php%00.jpg`. Signal: the stored name truncates. Expected: execution.
27. **Regex backtracking payload.** A long benign prefix to exhaust the rule's regex budget. Signal: the WAF times out and allows. Expected: bypass (fragile; note reliability).
28. **Rule ordering.** A payload that matches a "log only" rule before the blocking rule. Signal: the request passes with a log entry. Expected: bypass.
29. **Origin direct access.** The WAF is only at the edge; the origin IP is reachable. Signal: the same request without the edge headers succeeds. Expected: bypass by IP.
30. **Negative control.** The payload is blocked and the origin refuses it too. Signal: block page plus a 400 from the app. Expected: no finding.
