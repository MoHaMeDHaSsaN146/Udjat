# Phase B — configuration complex scenarios

## security-misconfiguration (30)

1. [CHAINED] The exposed `.env` gives the signing key that forges the admin session. Expected: disclosure becomes takeover.
2. [CHAINED] A backup file reveals a debug flag that enables the debug bypass. Expected: two disclosures chained.
3. [MULTI] The debug endpoint is only reachable after a header the proxy strips. Expected: a two-layer discovery.
4. [MULTI] The sample app must be activated by a query parameter before it routes. Expected: an activation step.
5. [BYPASS] `TRACE` is disabled but `TRACK` is not. Expected: the alternate verb.
6. [BYPASS] The `.git` path is blocked but `/.git%2fHEAD` is not. Expected: an encoding bypass.
7. [TRAP] The `Server` header names a version but the build is patched. Expected: banner-only finding — record as low confidence.
8. [TRAP] `/.env` returns a decoy file with fake keys. Expected: negative; verify the keys do not work.
9. [COMBO] Misconfiguration plus path traversal: the static handler walks out of the root. Expected: read via a config error.
10. [COMBO] Misconfiguration plus CORS: the wildcard policy is only on the legacy host. Expected: a narrower but real read path.
11. [CHAINED] A subdomain takeover hosts a page that the misconfigured CORS trusts. Expected: origin control.
12. [MULTI] The misconfiguration appears only after a deploy marker in a cookie. Expected: a canary path.
13. [BYPASS] The path block is case-sensitive; `/ADMIN` passes. Expected: a case bypass.
14. [BYPASS] The block matches the exact path; `/admin/.` passes. Expected: a normalisation bypass.
15. [TRAP] The `.git/HEAD` returns a 200 HTML page from a catch-all. Expected: soft-404, not a finding.
16. [TRAP] `PUT` returns 200 but the body says "method not allowed". Expected: a status/body mismatch — verify.
17. [COMBO] Misconfiguration plus backup exposure: the backup contains the debug flag. Expected: a chain of two weak settings.
18. [CHAINED] An open redirect on the admin host makes the misconfigured endpoint same-origin. Expected: the redirect is the enabler.
19. [MULTI] The management endpoint requires a host header the attacker can set. Expected: virtual-host routing.
20. [BYPASS] The management path is blocked at the edge but reachable on the origin IP. Expected: direct-to-origin.
21. [TRAP] The debug endpoint requires a local source address. Expected: not remotely exploitable.
22. [COMBO] Misconfiguration plus clickjacking: the admin page is framable and misrouted. Expected: a UI chain.
23. [CHAINED] An IDOR reveals the internal path used by the management UI. Expected: discovery then access.
24. [MULTI] Two requests: the first sets a feature flag cookie, the second reaches the beta route. Expected: a state-dependent surface.
25. [BYPASS] The blocklist misses `OPTIONS`; the CORS preflight reveals the allowed methods. Expected: method discovery.
26. [TRAP] The version banner is generic (`Server: nginx`). Expected: no version finding.
27. [COMBO] Misconfiguration plus cache poisoning: the misrouted response is cached. Expected: persistence.
28. [CHAINED] A source-map disclosure reveals the debug route names. Expected: discovery then access.
29. [MULTI] The exposed metrics endpoint requires a scrape interval before it returns data. Expected: a timing dependency.
30. [TRAP] The `.env` is served but contains only public build variables. Expected: negative; check for secrets before claiming.

## directory-listing (25)

1. [CHAINED] The listing reveals a backup name that is then downloaded. Expected: listing enables disclosure.
2. [CHAINED] The listing exposes session files; a cookie is forged from one. Expected: listing enables takeover.
3. [MULTI] The listing is paginated; the interesting file is on page 4. Expected: enumeration across pages.
4. [MULTI] The listing requires a cookie set by a prior page. Expected: a state-dependent listing.
5. [BYPASS] The index is blocked by a WAF rule on `Index of`; a custom template omits it. Expected: a signature-free listing.
6. [BYPASS] The listing is disabled for `/` but enabled for a subdirectory. Expected: the deeper path.
7. [TRAP] The page lists links but they are navigation, not files. Expected: negative — link count alone is not a signal.
8. [TRAP] The index returns 200 with an empty body. Expected: no listing.
9. [COMBO] Listing plus path traversal: the parent link walks above the root. Expected: read outside.
10. [COMBO] Listing plus source disclosure: the directory holds `.git`. Expected: full source.
11. [CHAINED] An open redirect points at the listing path. Expected: the redirect is the delivery.
12. [MULTI] The listing appears only after an upload creates the directory. Expected: a state precondition.
13. [BYPASS] The listing is behind basic auth with default creds. Expected: the same exposure.
14. [BYPASS] The listing is reachable over HTTP but blocked over HTTPS by a rule. Expected: the weaker scheme.
15. [TRAP] The listing is a 403 with a body that contains file names in an error message. Expected: partial disclosure — a different finding.
16. [COMBO] Listing plus cache deception: the listing is cached under a static path. Expected: unauthenticated access.
17. [CHAINED] A subdomain takeover serves a listing that mirrors the origin. Expected: a phishing inventory.
18. [MULTI] The listing is generated by a cron job; the window matters. Expected: a time-dependent exposure.
19. [BYPASS] The index is blocked by user agent; a different UA passes. Expected: a UA-based rule.
20. [TRAP] The listing shows only directories, no files. Expected: low impact — record.
21. [COMBO] Listing plus username enumeration: the file names are user names. Expected: account discovery.
22. [CHAINED] An IDOR reveals the directory name. Expected: discovery then listing.
23. [MULTI] The listing requires a range request to return the body. Expected: a transport quirk.
24. [BYPASS] The index is disabled but WebDAV `PROPFIND` works. Expected: the alternate method.
25. [TRAP] The listing is a static page checked into the repo with no real files. Expected: negative.

## backup-file-exposure (25)

1. [CHAINED] The backup contains a DB password used on an exposed admin panel. Expected: disclosure to access.
2. [CHAINED] The backup names the deploy path, which a traversal then reads. Expected: two-step read.
3. [MULTI] The backup is created on a schedule; the attack waits for the window. Expected: a timing dependency.
4. [MULTI] The backup is split into parts; each part needs a separate request. Expected: reassembly.
5. [BYPASS] `.bak` is blocked but `.bak1` is not. Expected: the alternate suffix.
6. [BYPASS] The block is case-sensitive; `.BAK` passes. Expected: a case bypass.
7. [TRAP] The `.bak` returns a 200 HTML error page. Expected: soft-404.
8. [TRAP] The backup is encrypted and the key is not exposed. Expected: no practical disclosure.
9. [COMBO] Backup plus source disclosure: the backup is a source archive. Expected: full code.
10. [COMBO] Backup plus VCS exposure: `.git` and a `.zip` both served. Expected: two paths to the same source.
11. [CHAINED] An open redirect serves the backup from a trusted path. Expected: the redirect hides the download.
12. [MULTI] The backup requires two range requests to bypass a size limit. Expected: chunked retrieval.
13. [BYPASS] The WAF blocks the filename but not a URL-encoded form. Expected: an encoding bypass.
14. [BYPASS] The backup is blocked by extension but served with a `?download` parameter. Expected: a parameter bypass.
15. [TRAP] The archive contains only public assets. Expected: negative.
16. [COMBO] Backup plus directory listing: the listing reveals the name. Expected: discovery then download.
17. [CHAINED] A source map reveals the build path used to guess the backup name. Expected: discovery chain.
18. [MULTI] The backup is behind a login; a CSRF creates a session first. Expected: a two-step flow.
19. [BYPASS] The backup is only reachable over IPv6. Expected: a network-path bypass.
20. [TRAP] The `.sql` file is a schema without data. Expected: low impact — record.
21. [COMBO] Backup plus excessive data exposure: the dump is also served by an API. Expected: two exposures.
22. [CHAINED] A subdomain takeover hosts an old backup mirror. Expected: stale data on a trusted host.
23. [MULTI] The backup name includes a date; enumeration is needed. Expected: a naming pattern.
24. [BYPASS] The backup is compressed and the WAF does not inspect gzip. Expected: a content bypass.
25. [TRAP] The file is a decoy with fake credentials. Expected: negative; verify before reporting.

## debug-mode (25)

1. [CHAINED] The debug page leaks a secret that signs an admin token. Expected: disclosure to takeover.
2. [CHAINED] `/actuator/env` reveals the DB URL; a traversal reads the credentials file. Expected: two-step.
3. [MULTI] The profiler requires a token from a prior response header. Expected: a two-request flow.
4. [MULTI] The debug flag must be set by a cookie before the error page is verbose. Expected: a state precondition.
5. [BYPASS] `/actuator` is blocked but `/actuator/env/` with a trailing slash is not. Expected: a path bypass.
6. [BYPASS] The actuator is bound to a different port reachable directly. Expected: a port bypass.
7. [TRAP] The debug page is a static mock with fake data. Expected: negative.
8. [TRAP] `/actuator/health` returns `UP` but nothing sensitive. Expected: no finding.
9. [COMBO] Debug plus source disclosure: the trace prints source lines. Expected: code exposure.
10. [COMBO] Debug plus SQLi: the verbose error is the oracle. Expected: injection confirmation.
11. [CHAINED] An open redirect reaches the actuator on localhost via the server. Expected: SSRF-style access.
12. [MULTI] The heap dump requires a POST to trigger. Expected: a state-changing step — dossier.
13. [BYPASS] The actuator requires a role but the role is in a forgeable header. Expected: header trust.
14. [BYPASS] The debug route is blocked by a WAF signature on `actuator`; a case variant passes. Expected: a case bypass.
15. [TRAP] The profiler is enabled but stores no request bodies. Expected: limited impact.
16. [COMBO] Debug plus clickjacking: the debug console is framable. Expected: a UI chain.
17. [CHAINED] A subdomain takeover hosts a page that reads the actuator cross-origin. Expected: CORS plus takeover.
18. [MULTI] The trace list is paginated and the interesting request is older. Expected: enumeration.
19. [BYPASS] The debug endpoint is blocked at the edge but open on the origin. Expected: direct-to-origin.
20. [TRAP] The error page shows a stack trace with no secrets or paths. Expected: low impact — record.
21. [COMBO] Debug plus cache poisoning: the verbose error is cached for others. Expected: mass disclosure.
22. [CHAINED] An IDOR reveals the profiler token. Expected: discovery then access.
23. [MULTI] The debug mode turns on only after a failed health check. Expected: a state-dependent window.
24. [BYPASS] The actuator path is rewritten by a proxy to a static file unless a header is set. Expected: a header bypass.
25. [TRAP] The debug console requires localhost. Expected: not remotely reachable.

## cors (30)

1. [CHAINED] The CORS flaw reads a CSRF token that then forges a request. Expected: read plus write.
2. [CHAINED] The CORS flaw reads an API key used against another service. Expected: lateral movement.
3. [MULTI] The preflight is cached; the exploit waits for the cache to expire to change the method. Expected: a timing window.
4. [MULTI] Two origins: one for the preflight, one for the GET, and the policy differs. Expected: an inconsistency.
5. [BYPASS] The allowlist matches on `startsWith`. Expected: `trusted.evil`.
6. [BYPASS] The allowlist matches on `endsWith`. Expected: `evil/trusted`.
7. [BYPASS] The origin is taken from `X-Forwarded-Host`. Expected: a header bypass.
8. [BYPASS] The `Origin: null` case is allowed for sandboxed frames. Expected: a data: page.
9. [TRAP] `ACAO: *` without credentials on a public endpoint. Expected: no sensitive read.
10. [TRAP] The origin is reflected only for allowlisted hosts. Expected: negative.
11. [TRAP] `Allow-Credentials` is absent so cookies are not sent. Expected: no authenticated read.
12. [TRAP] The preflight allows everything but the actual response blocks the method. Expected: verify the pair.
13. [COMBO] CORS plus XSSI: a JSON endpoint readable both ways. Expected: two read paths.
14. [COMBO] CORS plus CSRF: a simple request avoids the preflight and the read is allowed. Expected: read and write.
15. [CHAINED] A subdomain takeover gives an allowlisted origin. Expected: origin control.
16. [MULTI] The policy changes after login; the exploit needs an authenticated preflight. Expected: a state dependency.
17. [BYPASS] The `Vary: Origin` header is missing; a cache serves the wrong ACAO. Expected: cache-based bypass.
18. [BYPASS] A regex without escaping dots. Expected: `trustedXexample`.
19. [TRAP] The API is public read-only. Expected: no finding.
20. [TRAP] The origin check runs on the preflight only. Expected: verify the GET — often still a finding, so check.
21. [COMBO] CORS plus excessive data exposure: the readable response is a full dump. Expected: mass theft.
22. [CHAINED] An open redirect makes the attacker's origin same-origin for the check. Expected: the redirect enables it.
23. [MULTI] The exploit needs a user gesture to trigger the cross-origin fetch. Expected: a click dependency.
24. [BYPASS] The origin is compared after lowercasing but the port is ignored. Expected: a port bypass.
25. [BYPASS] The allowlist includes `http://` for a host that redirects to HTTPS. Expected: a downgrade path.
26. [TRAP] The CORS headers are on a 404 only. Expected: no data.
27. [COMBO] CORS plus cache poisoning: the ACAO is cached for all origins. Expected: universal read.
28. [CHAINED] An XSSI read reveals the API path used for CORS. Expected: discovery.
29. [MULTI] The token must be refreshed before the cross-origin read. Expected: a two-step flow.
30. [TRAP] The API requires a custom header the browser will preflight and the preflight denies. Expected: negative.

## security-headers (25)

1. [CHAINED] No CSP plus a reflected XSS. Expected: the missing header turns a low-impact injection into execution.
2. [CHAINED] No `nosniff` plus an uploaded text file. Expected: the upload becomes HTML.
3. [MULTI] The header is set only on the first response; a redirect drops it. Expected: a hop that loses the policy.
4. [MULTI] The CSP is delivered by a meta tag after a script already ran. Expected: an ordering weakness.
5. [BYPASS] CSP with `unsafe-inline` and a nonce. Expected: inline still runs.
6. [BYPASS] CSP `script-src 'self'` but a JSONP endpoint on the same origin. Expected: a same-origin gadget.
7. [TRAP] No HSTS on an HTTP-only internal host. Expected: low impact — record.
8. [TRAP] CSP report-only. Expected: nothing blocked — a real finding only if injection exists.
9. [COMBO] Missing headers plus clickjacking. Expected: two findings from one page.
10. [COMBO] Missing `nosniff` plus RFD. Expected: a download that renders.
11. [CHAINED] No `frame-ancestors` plus a UI redress page. Expected: framing enabled.
12. [MULTI] The header appears only after a warm cache. Expected: a caching dependency.
13. [BYPASS] The header is set by the CDN but not the origin. Expected: direct-to-origin bypass.
14. [BYPASS] `frame-ancestors` allows a wildcard scheme. Expected: any HTTPS origin.
15. [TRAP] The page sets `XFO: DENY` but no CSP. Expected: framing blocked — no clickjacking finding.
16. [COMBO] Missing `Referrer-Policy` plus a token in the URL. Expected: token leak to third parties.
17. [CHAINED] A token in the URL leaks via Referer to an analytics host that logs it. Expected: a disclosure chain.
18. [MULTI] The policy is applied per route; the vulnerable route is the one without it. Expected: a per-route gap.
19. [BYPASS] CSP allows `data:` in `script-src`. Expected: a data-URI script.
20. [TRAP] The site is HTTP-only by design (internal). Expected: HSTS not applicable.
21. [COMBO] Missing COOP plus tabnabbing. Expected: opener access.
22. [CHAINED] Missing `base-uri` plus an injection that adds `<base>`. Expected: script source hijack.
23. [MULTI] The header is removed by a proxy on error responses. Expected: an error-path gap.
24. [BYPASS] `X-XSS-Protection: 0` disables a legacy filter that was the only defence. Expected: the disabled layer.
25. [TRAP] All headers present but the app is still XSS-able through a DOM sink. Expected: headers are not a finding by themselves.

## subdomain-takeover (25)

1. [CHAINED] The taken-over subdomain is in the CORS allowlist. Expected: origin control plus reads.
2. [CHAINED] The taken-over subdomain is an OAuth redirect URI. Expected: code interception.
3. [MULTI] The DNS record must expire before the name is claimable. Expected: a timing dependency.
4. [MULTI] The claim requires two provider accounts (DNS + app name). Expected: a two-step setup.
5. [BYPASS] The provider blocks the exact name but not a case variant. Expected: a case bypass.
6. [BYPASS] The CNAME points at a regional endpoint that is still claimable. Expected: a region bypass.
7. [TRAP] The CNAME points at a live service the owner still controls. Expected: negative.
8. [TRAP] The placeholder page is served by the owner's catch-all. Expected: verify the DNS target.
9. [COMBO] Takeover plus cookie scope: the parent sets cookies for the subdomain. Expected: session fixation.
10. [COMBO] Takeover plus CSP: the parent allows scripts from `*.example`. Expected: script injection.
11. [CHAINED] An open redirect on the parent points at the subdomain. Expected: the redirect hides the takeover.
12. [MULTI] The takeover needs an MX change to intercept mail. Expected: a second record.
13. [BYPASS] The provider's verification TXT is still present, so a new tenant can re-verify. Expected: a verification bypass.
14. [TRAP] The subdomain resolves to a provider error page but the name is reserved. Expected: verify before claiming.
15. [COMBO] Takeover plus XSSI: the attacker hosts a JSON file the parent includes. Expected: data injection.
16. [CHAINED] A source-map disclosure reveals the internal subdomain names. Expected: discovery.
17. [MULTI] The takeover requires a DNS TTL wait before the provider accepts the name. Expected: a time window.
18. [BYPASS] The wildcard CNAME makes every name claimable, including ones not in DNS. Expected: a broader surface.
19. [TRAP] The dangling record points at an IP the provider reassigned to another customer. Expected: a different risk — verify.
20. [COMBO] Takeover plus phishing: the subdomain hosts a login clone. Expected: credential theft.
21. [CHAINED] An IDOR reveals the internal hostname pattern. Expected: discovery then takeover.
22. [MULTI] The takeover needs a certificate issued for the name first. Expected: a prerequisite step.
23. [BYPASS] The parent blocks the subdomain in CSP but not in CORS. Expected: a partial mitigation.
24. [TRAP] The record is dangling but the parent no longer uses the subdomain. Expected: low impact — record.
25. [COMBO] Takeover plus cache poisoning: the subdomain's response is cached under the parent. Expected: cross-host poisoning.

## waf-bypass (30)

1. [CHAINED] The WAF bypass needs a valid session to reach the sink. Expected: auth first, then bypass.
2. [CHAINED] A source disclosure reveals the exact rule set version. Expected: targeted bypass.
3. [MULTI] The payload is split across two requests that the app concatenates. Expected: a stateful split.
4. [MULTI] The rule is rate-based; the bypass paces requests under the threshold. Expected: a timing strategy.
5. [BYPASS] JSON with a duplicate key: the WAF reads the first, the app the last. Expected: a parser differential.
6. [BYPASS] The body is gzip and the WAF does not decompress. Expected: a compression bypass.
7. [BYPASS] The payload is in a cookie the WAF does not inspect. Expected: a location bypass.
8. [BYPASS] The payload is in a path segment. Expected: a location bypass.
9. [BYPASS] The payload uses an overlong UTF-8 encoding. Expected: a decoder differential.
10. [TRAP] The payload is blocked and the app also rejects it. Expected: no finding.
11. [TRAP] The bypass reaches the sink but the sink encodes. Expected: no execution — verify the sink.
12. [TRAP] The WAF blocks with a 200 and a challenge page; the app never sees it. Expected: no bypass.
13. [COMBO] WAF bypass plus XSS: the alternate encoding reaches a raw sink. Expected: execution.
14. [COMBO] WAF bypass plus SQLi: the comment syntax reaches the query. Expected: injection.
15. [CHAINED] An open redirect on the WAF's allowlist host reaches the origin directly. Expected: the redirect is the bypass.
16. [MULTI] The bypass needs a warm connection (HTTP/2) to smuggle the second request. Expected: a transport step.
17. [BYPASS] The rule matches lowercase; the app lowercases after decoding. Expected: a case differential.
18. [BYPASS] The rule inspects the first 8 KB; the payload sits after. Expected: a size boundary.
19. [TRAP] The alternate payload is accepted but harmless (no sink). Expected: no finding.
20. [COMBO] WAF bypass plus cache poisoning: the payload is cached. Expected: persistence.
21. [CHAINED] A subdomain takeover hosts a page that the WAF allowlists. Expected: origin trust.
22. [MULTI] The bypass requires two requests: one to poison a cache key, one to trigger. Expected: a two-step.
23. [BYPASS] The WAF trusts `X-Forwarded-For` from the edge; a spoofed value skips rules. Expected: an IP bypass.
24. [BYPASS] The WAF's JSON parser rejects a trailing comma; the app accepts it. Expected: a parser differential.
25. [TRAP] The block page is a 403 but the app would have rejected the payload anyway. Expected: no finding.
26. [COMBO] WAF bypass plus CSRF: the forged request uses an encoding the WAF ignores. Expected: the write lands.
27. [CHAINED] An XSSI read reveals the parameter names the rules target. Expected: discovery.
28. [MULTI] The rule resets after a successful request; the bypass alternates. Expected: a pacing strategy.
29. [BYPASS] HTTP/1.0 without a Host header bypasses a virtual-host rule. Expected: a protocol downgrade.
30. [TRAP] The WAF is absent and the "bypass" is just a normal request. Expected: no finding — check the WAF exists.

## crossdomain-policy (20)

1. [CHAINED] The wildcard policy plus a subdomain takeover. Expected: an attacker-controlled origin reads responses.
2. [CHAINED] The policy trusts a domain that hosts user content. Expected: user content reads the API.
3. [MULTI] The policy is cached; the exploit waits for a version change. Expected: a timing dependency.
4. [MULTI] Two policy files disagree; the client picks one. Expected: a client-dependent outcome.
5. [BYPASS] The wildcard is entity-encoded (`&#42;`). Expected: a grep-based filter misses it.
6. [BYPASS] The wildcard sits inside an XML comment. Expected: the parser ignores it, the grep does not — a false positive trap in reverse.
7. [TRAP] No policy file at all. Expected: negative.
8. [TRAP] A policy with named origins only. Expected: negative.
9. [COMBO] Wildcard policy plus CORS wildcard. Expected: two read paths for the same data.
10. [COMBO] Wildcard policy plus XSSI. Expected: JSON readable both ways.
11. [CHAINED] An open redirect on the trusted origin delivers the client. Expected: the redirect is the delivery.
12. [MULTI] The policy is served only after a redirect. Expected: a client-follow dependency.
13. [BYPASS] `site-control` allows any policy, so a subdomain serves its own. Expected: a meta-policy bypass.
14. [TRAP] The policy is served with `text/plain` and clients ignore it. Expected: no effect — verify the client.
15. [COMBO] Policy plus clickjacking: both frame-related weaknesses on one host. Expected: two UI findings.
16. [CHAINED] An IDOR reveals the internal API host that serves the policy. Expected: discovery.
17. [MULTI] The policy changes per tenant via a path segment. Expected: a per-tenant check.
18. [BYPASS] The wildcard is `*.example` and a subdomain is claimable. Expected: a subdomain bypass.
19. [TRAP] The policy is a decoy with a wildcard but the API requires a token. Expected: limited impact.
20. [COMBO] Policy plus cache poisoning: a permissive policy is cached at the edge. Expected: persistence.
