# Phase A — configuration top-ups

## backup-file-exposure (36-40)

36. **`.git/objects` pack reachable.** Signal: a pack index with object ids. Expected: full source reconstruction.
37. **`wp-config.php.save`.** Signal: PHP source with DB credentials. Expected: database access.
38. **`sitemap.xml.gz` containing staging URLs.** Signal: gzip with internal hosts. Expected: a weaker environment to attack.
39. **`backup.tar.gz` in an upload directory.** Signal: a downloadable archive with source paths. Expected: full source.
40. **Negative control.** Every variant returns the same 404 body and length as a random path. Signal: no differential. Expected: no finding.

## cors (31-40)

31. **Origin allowlisted by regex with `.*`.** Signal: any origin matches. Expected: universal read access.
32. **Preflight answered by a different layer than the GET.** Signal: OPTIONS allows, GET reflects a different origin. Expected: inconsistent policy.
33. **`ACAO` set from a request header (`X-Forwarded-Origin`).** Signal: the value is echoed. Expected: an attacker sets the origin via a header.
34. **`ACAO` on a 302 that redirects to a static host.** Signal: the header survives the redirect. Expected: the browser applies it at the final origin in some flows.
35. **Wildcard on a GraphQL GET endpoint.** Signal: `ACAO: *` with a query in the URL. Expected: cross-origin reads via a simple GET.
36. **Credentials allowed on a public CDN path.** Signal: `Allow-Credentials` on static JSON. Expected: a foothold when combined with a cookie scoped to the parent domain.
37. **Origin with a trailing slash accepted.** Signal: `https://trusted/` reflected. Expected: a malformed origin passes the check.
38. **Origin with uppercase scheme accepted.** Signal: `HTTPS://trusted` reflected. Expected: a case-sensitive allowlist bypass.
39. **`Vary: Origin` missing on a cached preflight.** Signal: the cache stores one origin's response. Expected: another origin receives it.
40. **Negative control.** Exact-match allowlist, `Vary: Origin`, no credentials on public routes. Signal: a foreign origin gets no ACAO. Expected: no finding.

## crossdomain-policy (16-40)

16. **Wildcard subdomain rule.** `*.example` in `allow-access-from`. Signal: a dangling subdomain is in scope. Expected: content on that subdomain reads the parent's responses.
17. **Rule with an explicit port.** `domain="trusted:8443"`. Signal: the port is part of the rule. Expected: the same host on 443 is not covered — or is, depending on the client.
18. **Rule with a scheme.** `domain="https://trusted"`. Signal: the client's parser may reject it. Expected: inconsistent enforcement.
19. **Multiple `allow-access-from` rules.** Signal: several domains. Expected: a broader surface than intended.
20. **`secure="false"` on an HTTPS host.** Signal: the attribute. Expected: a plaintext page reads HTTPS responses.
21. **`allow-http-request-headers-from` wildcard.** Signal: `headers="*"`. Expected: arbitrary headers cross-origin, including auth.
22. **`permitted-cross-domain-policies="none"` in site-control.** Signal: the master policy. Expected: no policy should apply — verify the client honours it.
23. **`permitted-cross-domain-policies="by-content-type"`.** Signal: the meta-policy. Expected: any served file becomes a policy.
24. **`permitted-cross-domain-policies="by-ftp-filename"`.** Signal: legacy meta-policy. Expected: a policy file served over FTP is honoured.
25. **Policy served with a BOM.** Signal: the XML starts with a BOM. Expected: some parsers reject, others accept — a differential.
26. **Policy with XML comments around the wildcard.** Signal: `<!--x-->` inside the attribute. Expected: a filter that greps the literal string misses it.
27. **Policy with entity-encoded wildcard.** `domain="&#42;"`. Signal: decoded by the parser. Expected: the same wildcard, invisible to grep.
28. **Policy with CDATA.** Signal: `<![CDATA[*]]>`. Expected: parser-dependent.
29. **Two policies, one per path.** `/app/crossdomain.xml` wildcard, root restrictive. Signal: the deeper path governs for its scope. Expected: a bypass by path.
30. **Policy on a subdomain.** `api.example/crossdomain.xml` wildcard. Signal: the API host is in scope. Expected: reads with the API's cookies.
31. **Policy cached for a year.** Signal: `max-age=31536000`. Expected: a tightened policy never reaches clients.
32. **Policy behind a redirect.** Signal: 302 to a static host. Expected: clients may not follow, or may follow to a different policy.
33. **Policy with `null` domain.** `domain="null"`. Signal: the literal. Expected: local files and sandboxed frames read responses.
34. **Policy served over HTTP on an HTTPS host.** Signal: mixed content. Expected: some clients ignore it, some apply it.
35. **Policy with a trailing dot in the domain.** `trusted.example.`. Signal: DNS-equivalent. Expected: the rule matches a different origin string.
36. **Policy with an IDN domain.** Punycode vs Unicode. Signal: the rule uses one form. Expected: a homograph passes.
37. **Policy for sockets.** `<allow-access-from>` with `to-ports="*"`. Signal: the port wildcard. Expected: socket access to any port on the host.
38. **Policy with `to-ports` narrowed.** Signal: `to-ports="443"`. Expected: no finding for other ports — a negative control per port.
39. **Policy file at an unexpected name.** `crossdomain.xml.bak` served as XML. Signal: the backup is fetchable. Expected: a stale, more permissive policy.
40. **Negative control.** No policy file, or explicit named origins without wildcards, and `site-control` set to `none`. Signal: 404 or a strict file. Expected: no finding.

## debug-mode (26-40)

26. **`/actuator/threaddump`.** Signal: thread names and stack frames. Expected: internals and a DoS surface.
27. **`/actuator/loggers` writable.** Signal: a POST changes a log level. Expected: log flooding or suppression.
28. **`/actuator/beans`.** Signal: the bean graph. Expected: internal class names.
29. **`/actuator/mappings`.** Signal: every route. Expected: hidden admin endpoints.
30. **`/actuator/httptrace`.** Signal: recent requests with headers. Expected: tokens from other users.
31. **`/debug/pprof/heap`.** Signal: a binary profile. Expected: memory contents with secrets.
32. **`/debug/pprof/goroutine?debug=2`.** Signal: goroutine stacks. Expected: internals.
33. **Laravel `/telescope`.** Signal: a request list with payloads. Expected: other users' data.
34. **Yii `/debug/default/view`.** Signal: the debug toolbar. Expected: config and SQL.
35. **Django `/__debug__/`.** Signal: the debug toolbar. Expected: settings and SQL.
36. **Rails `/_rails/info/properties`.** Signal: environment properties. Expected: secrets.
37. **Symfony `/_profiler/latest?panel=request`.** Signal: request details. Expected: cookies and bodies.
38. **`/console` H2 console.** Signal: the H2 login page. Expected: DB access with default creds.
39. **Debug mode that disables auth.** Signal: a protected route returns 200 with a banner. Expected: full access.
40. **Negative control.** All candidates 404 and errors are generic. Signal: no surface. Expected: no finding.

## directory-listing (26-40)

26. **Listing via `?C=N;O=D` sort links (Apache).** Signal: sort parameters in the page. Expected: full listing even when paginated.
27. **Listing via `?dir=` parameter.** Signal: a directory browser widget. Expected: traversal of the tree.
28. **WebDAV `PROPFIND` with `Depth: 1`.** Signal: a 207 multistatus. Expected: listing when HTML index is off.
29. **WebDAV `PROPFIND` with `Depth: infinity`.** Signal: the whole tree. Expected: mass enumeration (often blocked — record).
30. **Listing of an S3-compatible bucket via `?list-type=2`.** Signal: XML keys. Expected: object enumeration.
31. **Listing via a search endpoint with `*`.** Signal: all files returned. Expected: enumeration without an index.
32. **Listing of a `.git` directory.** Signal: `objects/` and `refs/`. Expected: source recovery.
33. **Listing that exposes file sizes and dates.** Signal: metadata columns. Expected: inference about activity.
34. **Listing behind a login but files public.** Signal: direct file URL returns 200 without a cookie. Expected: auth bypass by URL.
35. **Listing of a temp directory with session files.** Signal: `sess_*` names. Expected: session hijacking.
36. **Listing with parent-directory links at every level.** Signal: `../` links. Expected: walking to the web root.
37. **Listing of a log directory.** Signal: `.log` files. Expected: tokens and paths.
38. **Listing with a custom template that omits the title.** Signal: table rows without a signature. Expected: a detector keyed on the title misses it — use link count.
39. **Listing served as JSON by an API.** Signal: `{"files":[...]}`. Expected: the same exposure with a different content type.
40. **Negative control.** Autoindex off and a custom 403 for directories. Signal: no entries. Expected: no finding.

## security-headers (31-40)

31. **CSP with `script-src 'self'` but `object-src` unset.** Signal: plugins allowed. Expected: an object-based bypass.
32. **CSP with `report-uri` only.** Signal: no enforcement directive. Expected: nothing is blocked.
33. **CSP delivered via a meta tag only.** Signal: no header; a meta tag with a weaker policy. Expected: the header can be overridden by a later meta.
34. **CSP on the document but not on the API JSON.** Signal: the JSON has no CSP. Expected: a JSON-to-DOM flow has no policy.
35. **HSTS preload not submitted.** Signal: the header exists without `preload`. Expected: first-visit downgrade.
36. **HSTS on the apex only.** Signal: no `includeSubDomains`. Expected: a subdomain serves HTTP.
37. **`Referrer-Policy: origin-when-cross-origin` with tokens in paths.** Signal: the path is stripped but the origin leaks. Expected: limited; note it.
38. **`Permissions-Policy` absent on an embedded widget.** Signal: no policy. Expected: the frame uses camera/mic.
39. **`X-Content-Type-Options` on HTML only.** Signal: JSON responses lack it. Expected: sniffing on API responses.
40. **Negative control.** Strict CSP with nonce, HSTS a year with subdomains and preload, nosniff everywhere, COOP/COEP set. Signal: all present. Expected: no finding.

## security-misconfiguration (31-40)

31. **Backup of a `.war`/`.jar`.** Signal: a downloadable archive. Expected: source and config.
32. **Exposed `.well-known` with internal metadata.** Signal: `security.txt` naming internal contacts. Expected: social engineering.
33. **Server-side include enabled on a static host.** Signal: `.shtml` processed. Expected: SSI injection.
34. **Default error page with the server version.** Signal: the banner. Expected: CVE targeting.
35. **Unnecessary services on the same host.** Signal: a second port with an admin UI. Expected: a weaker entry point.
36. **Directory permissions allowing PUT.** Signal: a 201 on upload. Expected: content hosting.
37. **Exposed metrics with labels containing tokens.** Signal: a `/metrics` body. Expected: secret leakage.
38. **Health endpoint leaking dependency versions.** Signal: a JSON with versions. Expected: CVE targeting.
39. **CORS + credentials + wildcard on a legacy endpoint.** Signal: the header pair. Expected: cross-origin reads.
40. **Negative control.** Hardened baseline: no banners, no samples, debug off, VCS 404, CORS exact. Signal: all clean. Expected: no finding.

## subdomain-takeover (26-40)

26. **Dangling CNAME to a status-page provider.** Signal: the provider's 404. Expected: fake incident banners.
27. **Dangling CNAME to a form builder.** Signal: "form not found". Expected: phishing forms on a trusted host.
28. **Dangling CNAME to a docs platform.** Signal: "space not found". Expected: fake documentation.
29. **Dangling CNAME to a CDN with a custom domain.** Signal: the CDN's default 404. Expected: content on the edge.
30. **Dangling CNAME to an email provider's tracking domain.** Signal: the provider's placeholder. Expected: click-tracking interception.
31. **Dangling A record to a released elastic IP.** Signal: the cloud provider's default page. Expected: claim the IP.
32. **Dangling AAAA record.** Signal: IPv6-only placeholder. Expected: the same over IPv6.
33. **Dangling NS for a subzone.** Signal: nameservers that do not resolve. Expected: full zone control.
34. **Dangling MX with a catch-all.** Signal: mail to a released host. Expected: password-reset interception.
35. **Dangling TXT for domain verification.** Signal: a verification value pointing at an unowned service. Expected: re-verification for a new tenant.
36. **Wildcard CNAME to a shared PaaS.** Signal: random names resolve to the provider's error. Expected: any name claimable.
37. **Takeover that inherits cookies.** Signal: the parent sets `Domain=.example`. Expected: session fixation.
38. **Takeover that inherits CORS trust.** Signal: the API allows `*.example`. Expected: cross-origin reads from attacker content.
39. **Takeover that inherits an OAuth redirect.** Signal: the redirect allowlist includes the subdomain. Expected: code interception.
40. **Negative control.** Every CNAME resolves to an owned, live service; unknown names NXDOMAIN. Signal: no placeholder. Expected: no finding.

## waf-bypass (31-40)

31. **JSON body with a Unicode escape for a quote.** `\u0027`. Signal: the app decodes, the rule does not. Expected: SQLi/XSS through.
32. **Multipart with a filename containing the payload.** Signal: the rule inspects values, not filenames. Expected: injection via a filename.
33. **Cookie value carrying the payload.** Signal: the rule inspects query/body only. Expected: injection via a cookie.
34. **Header value carrying the payload.** Signal: a custom header is logged/used. Expected: log injection or SQLi via a header.
35. **Path segment carrying the payload.** Signal: the rule inspects parameters only. Expected: injection via a path segment.
36. **HTTP/1.0 request without a Host header.** Signal: the origin accepts it. Expected: rule mismatch.
37. **Chunked body with a chunk extension.** Signal: the extension confuses the parser. Expected: request smuggling into the app.
38. **Duplicate `Content-Length`.** Signal: two values; the front and back disagree. Expected: smuggling.
39. **`Transfer-Encoding: chunked` with `Content-Length`.** Signal: both present. Expected: CL.TE desync.
40. **Negative control.** The payload is blocked at the edge and rejected by the app. Signal: block page plus a 400. Expected: no finding.
