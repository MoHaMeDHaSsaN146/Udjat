# Open Redirect

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Absolute URL in `next`.** `next=https://other.example` is placed in `Location` verbatim. Signal: the `Location` host differs from the request host. Expected: a trusted link becomes a phishing hop.
2. **Protocol-relative.** `next=//other.example`. Signal: `Location: //other.example` — the browser inherits the scheme. Expected: same hop, one filter layer deeper.
3. **Backslash trick.** `next=/\other.example`. Signal: browsers treat `\` as `/` in URLs. Expected: navigation to another host while the filter sees a path.
4. **Scheme without slashes.** `next=https:other.example`. Signal: the browser resolves it as an absolute URL. Expected: the host check misses it.
5. **Path-normalised hop.** `next=//other.example/%2f..`. Signal: the decoder normalises after the host check. Expected: a different host after resolution.
6. **Userinfo confusion.** `next=https://trusted.example@other.example`. Signal: the real host is after the `@`. Expected: a link that looks trusted and lands elsewhere.
7. **Suffix lookalike.** `next=https://trusted.example.other.example`. Signal: a `contains("trusted.example")` check passes. Expected: the wrong host.
8. **Prefix lookalike.** `next=https://other.example/?trusted.example`. Signal: the trusted string is in the query. Expected: the check passes, the host is wrong.
9. **Fragment lookalike.** `next=https://other.example#trusted.example`. Signal: same idea with `#`. Expected: the check passes, the host is wrong.
10. **Encoded slashes.** `next=%2f%2fother.example`. Signal: one decode happens after the check. Expected: protocol-relative navigation.
11. **Double encoding.** `next=%252f%252fother.example`. Signal: two decodes in the chain. Expected: navigation after the second decode.
12. **Unicode slash.** `next=⁄⁄other.example` (U+2044). Signal: some normalisers fold it to `/`. Expected: host change on lenient parsers.
13. **Backslash pair.** `next=\\other.example`. Signal: browsers normalise to `//`. Expected: another host.
14. **Mixed separators.** `next=//other.example\@trusted.example`. Signal: parser disagreement about which part is the host. Expected: navigation to `other.example`.
15. **`javascript:` target.** `next=javascript:alert(1)`. Signal: the value is placed in `Location` or `href`. Expected: execution instead of a redirect.
16. **`data:` target.** `next=data:text/html,<script>…`. Signal: the scheme is not restricted. Expected: a document rendered from the parameter.
17. **Chained redirector.** `next=/out?url=//other.example`. Signal: the first hop is local, the second is not. Expected: the filter checks only the first.
18. **Traversal in the target.** `next=/..//other.example`. Signal: the path is normalised to `//other.example`. Expected: host change.
19. **Whitelist suffix match.** The allowlist compares `endswith("trusted.example")`. Signal: `other.example/trusted.example` passes. Expected: the wrong host.
20. **Whitelist prefix match.** `startswith("https://trusted.example")`. Signal: `https://trusted.example.other.example` passes. Expected: the wrong host.
21. **Null byte terminator.** `next=https://other.example%00.trusted.example`. Signal: one layer truncates at NUL. Expected: the wrong host.
22. **CRLF in the target.** `next=%0d%0aLocation:%20https://other.example`. Signal: a second header is injected. Expected: header injection, or a split response.
23. **Meta refresh sink.** The value is written into `<meta http-equiv=refresh content="0;url=…">`. Signal: the tag contains the parameter. Expected: client-side navigation without a `Location` header.
24. **JS location sink.** The value reaches `location.href = …`. Signal: the assignment is in the bundle with a query source. Expected: navigation, and `javascript:` execution.
25. **Hash-driven navigation.** `location.hash` is used as a URL. Signal: the router navigates to an absolute URL from the hash. Expected: redirect with no server involvement.
26. **Post-login return URL.** `returnUrl` is honoured after authentication. Signal: the parameter survives the login and lands in `Location`. Expected: a phishing hop that starts on the real login page.
27. **Post-logout redirect.** The logout page forwards to a parameter. Signal: `Location` differs. Expected: the same hop, from a page users trust.
28. **OAuth `redirect_uri`.** The authorization server matches by prefix. Signal: `https://trusted.example.other.example/cb` is accepted. Expected: the code goes to the attacker.
29. **SSO `RelayState`.** The value is used as a post-login destination. Signal: the parameter is reflected into a redirect. Expected: a hop inside the SSO flow.
30. **Referer fallback.** With no parameter, the app redirects to `Referer`. Signal: a crafted `Referer` controls the destination. Expected: open redirect with no visible parameter.
31. **404 handler redirect.** The not-found page forwards to a search URL built from the path. Signal: the path is used as an absolute URL. Expected: a hop from any 404.
32. **Host-header redirect.** The app builds `Location` from `Host`. Signal: a forged `Host` changes the destination. Expected: redirect to the attacker, plus cache poisoning.
33. **Shortener endpoint.** A `/go/<token>` service resolves arbitrary URLs. Signal: the token maps to a user-supplied target. Expected: a trusted short link to anywhere.
34. **Array parameter.** `next[]=//other.example` — the server takes the first element. Signal: the array form is accepted. Expected: the filter inspects a different element.
35. **Semicolon path parameter.** `next=/home;url=//other.example`. Signal: the matrix parameter is parsed as a redirect. Expected: host change.
36. **Redirect after form submit.** The form's `action` is user-controlled. Signal: the POST target comes from a parameter. Expected: credentials posted to the attacker.
37. **Negative control.** `next=/dashboard` and `next=https://trusted.example/x` both stay on-host. Signal: the check allows only relative and allowlisted targets. Expected: no finding.
