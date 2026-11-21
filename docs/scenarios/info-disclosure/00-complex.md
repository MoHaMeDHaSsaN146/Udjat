# Phase B — info-disclosure complex scenarios

## source-code-disclosure (25)

1. [CHAINED] The source reveals a hardcoded key used to forge a token. Expected: disclosure to takeover.
2. [CHAINED] The `.git` pack is fetched in pieces and reassembled. Expected: a multi-request reconstruction.
3. [MULTI] The backup is behind a rotating name; the listing gives the current one. Expected: discovery then download.
4. [MULTI] The source map must be fetched after the bundle. Expected: a two-file step.
5. [BYPASS] `.git` is blocked but `.git/HEAD` with an encoded slash is not. Expected: a path bypass.
6. [BYPASS] The WAF blocks `.bak` but not `.bak1`. Expected: a suffix bypass.
7. [TRAP] The source map contains only a stub. Expected: no real source.
8. [TRAP] The `.git` directory is a decoy with no objects. Expected: negative.
9. [COMBO] Source disclosure plus hardcoded secrets: the config is in the repo. Expected: credentials.
10. [COMBO] Source disclosure plus an unpatched endpoint: the code names a hidden route. Expected: a route to attack.
11. [CHAINED] A subdomain takeover hosts an old mirror of the repo. Expected: stale source.
12. [MULTI] The `.git` objects need a pack index first. Expected: an index step.
13. [BYPASS] The VCS path is blocked by extension; a directory listing reveals it. Expected: a listing bypass.
14. [BYPASS] The source is served only over HTTP. Expected: a scheme bypass.
15. [TRAP] The source is minified and unreadable. Expected: low value — record.
16. [COMBO] Source disclosure plus IDOR: the code reveals the id format. Expected: enumeration.
17. [CHAINED] An open redirect serves the backup from a trusted path. Expected: the redirect hides the download.
18. [MULTI] The backup is split across two files. Expected: a reassembly step.
19. [BYPASS] The backup is compressed and the WAF does not inspect it. Expected: a content bypass.
20. [TRAP] The `.php.bak` is empty. Expected: negative.
21. [COMBO] Source disclosure plus SSRF: the code names an internal host. Expected: internal access.
22. [CHAINED] A source map reveals the API base URL. Expected: discovery.
23. [MULTI] The `.git` requires a specific user agent. Expected: a UA step.
24. [BYPASS] The block is case-sensitive; `.GIT/HEAD` passes. Expected: a case bypass.
25. [TRAP] The source is a public open-source project. Expected: no finding.

## stack-trace-leakage (25)

1. [CHAINED] The trace names a library version with a known CVE. Expected: disclosure to exploit.
2. [CHAINED] The trace reveals the SQL, which confirms an injection. Expected: an oracle.
3. [MULTI] The trace appears only after a second failing request. Expected: a state step.
4. [MULTI] The trace is returned in a header and a body; both must be read. Expected: a two-channel read.
5. [BYPASS] The generic error page is replaced by a trace when `Accept: application/json`. Expected: a negotiation bypass.
6. [BYPASS] The trace is only on the API host, not the web host. Expected: a host bypass.
7. [TRAP] The trace shows only framework frames with no paths. Expected: low value.
8. [TRAP] The error is a correlation id with no trace. Expected: negative.
9. [COMBO] Trace plus SQLi: the error is the boolean oracle. Expected: injection.
10. [COMBO] Trace plus source disclosure: the trace names the file. Expected: read the file.
11. [CHAINED] A subdomain takeover hosts a page that triggers the error cross-origin. Expected: origin trust.
12. [MULTI] The trace is written to a log that is then exposed. Expected: a two-step.
13. [BYPASS] The trace is disabled in production but enabled on a canary host. Expected: a host step.
14. [BYPASS] The trace is returned only for requests with a debug cookie. Expected: a state bypass.
15. [TRAP] The trace is a generic message with a request id. Expected: negative.
16. [COMBO] Trace plus username enumeration: the error differs by user. Expected: an oracle.
17. [CHAINED] An IDOR reveals the object that triggers the error. Expected: discovery.
18. [MULTI] The error requires a malformed body of a specific type. Expected: a content-type step.
19. [BYPASS] The error page is cached; the trace is from an earlier debug build. Expected: a stale trace.
20. [TRAP] The paths in the trace are container paths that do not exist. Expected: limited value.
21. [COMBO] Trace plus cache poisoning: the trace is cached for others. Expected: mass disclosure.
22. [CHAINED] A source map reveals the error route. Expected: discovery.
23. [MULTI] The trace needs a large payload to trigger. Expected: a size step.
24. [BYPASS] The trace is suppressed for known user agents. Expected: a UA bypass.
25. [TRAP] The trace is from a mock service. Expected: negative.

## metadata-exif (25)

1. [CHAINED] The GPS in a photo locates a user whose profile is otherwise anonymous. Expected: deanonymisation.
2. [CHAINED] The device serial links two accounts. Expected: correlation.
3. [MULTI] The image is re-encoded on one path but not another. Expected: a route step.
4. [MULTI] The metadata is stripped in the thumbnail but not the original. Expected: a two-file step.
5. [BYPASS] The stripper removes EXIF but not XMP. Expected: an alternate metadata block.
6. [BYPASS] The stripper removes metadata on upload but not on import-from-URL. Expected: the unguarded path.
7. [TRAP] The image is re-encoded with all metadata removed. Expected: negative.
8. [TRAP] The EXIF contains only camera defaults. Expected: low value.
9. [COMBO] Metadata plus username enumeration: the author name matches an account. Expected: identity mapping.
10. [COMBO] Metadata plus source disclosure: the PDF path names an internal share. Expected: internal access.
11. [CHAINED] A subdomain takeover hosts the document with a malicious macro. Expected: delivery.
12. [MULTI] The metadata appears only in the original download, not the preview. Expected: a download step.
13. [BYPASS] The metadata is in a trailing ZIP appended to the image. Expected: a polyglot bypass.
14. [BYPASS] The EXIF is in a non-standard tag the stripper ignores. Expected: a tag bypass.
15. [TRAP] The metadata is a watermark placed intentionally. Expected: no finding.
16. [COMBO] Metadata plus excessive data: the document contains hidden sheets. Expected: data exposure.
17. [CHAINED] An IDOR reveals another user's upload with metadata. Expected: discovery.
18. [MULTI] The metadata needs a second upload to correlate. Expected: a two-upload step.
19. [BYPASS] The stripper runs on the main image but not on an embedded thumbnail. Expected: the thumbnail path.
20. [TRAP] The GPS points to a public landmark. Expected: low value.
21. [COMBO] Metadata plus cache: the original is cached after the stripped version replaced it. Expected: a stale copy.
22. [CHAINED] A source disclosure reveals the upload pipeline. Expected: targeted file.
23. [MULTI] The metadata appears only after a conversion job. Expected: a job step.
24. [BYPASS] The metadata is base64-encoded in a comment field. Expected: an encoding bypass.
25. [TRAP] The file is a stock image with public metadata. Expected: negative.

## cloud-storage (25)

1. [CHAINED] The bucket name comes from a source map. Expected: discovery then listing.
2. [CHAINED] The signed URL is leaked in a referrer. Expected: leak then access.
3. [MULTI] The listing is paginated with a continuation token. Expected: enumeration.
4. [MULTI] The signed URL needs a session first. Expected: a state step.
5. [BYPASS] The bucket blocks `ListBucket` but allows `GetObject` with a guessed key. Expected: name guessing.
6. [BYPASS] The CDN blocks listing but passes `?list-type=2`. Expected: a parameter bypass.
7. [TRAP] The bucket is public but holds only static assets. Expected: no finding.
8. [TRAP] The listing returns an empty result. Expected: negative.
9. [COMBO] Bucket plus source disclosure: the bucket holds backups. Expected: full source.
10. [COMBO] Bucket plus excessive data: the objects are user exports. Expected: mass PII.
11. [CHAINED] A subdomain takeover points at the bucket. Expected: content on a trusted host.
12. [MULTI] The object needs two range requests. Expected: a chunked read.
13. [BYPASS] The bucket policy allows a wildcard principal only for `HEAD`. Expected: metadata leak.
14. [BYPASS] The signed URL expiry is not enforced on a second region. Expected: a region bypass.
15. [TRAP] The bucket is private and returns 403 for everything. Expected: negative.
16. [COMBO] Bucket plus CSRF: the upload endpoint writes to the bucket. Expected: content hosting.
17. [CHAINED] An IDOR reveals the object key pattern. Expected: enumeration.
18. [MULTI] The listing requires a signed request. Expected: a credential step.
19. [BYPASS] The CDN caches a 403; a second request with a different key returns 200. Expected: a cache-key bypass.
20. [TRAP] The objects are encrypted with a KMS key. Expected: no read.
21. [COMBO] Bucket plus cache poisoning: the object is cached under a public path. Expected: exposure.
22. [CHAINED] A source disclosure reveals the bucket name. Expected: discovery.
23. [MULTI] The bucket needs a specific region endpoint. Expected: a region step.
24. [BYPASS] The bucket blocks anonymous list but allows authenticated-anyone via a public identity pool. Expected: a credential bypass.
25. [TRAP] The bucket is a decoy with a single readme. Expected: negative.

## imds (25)

1. [CHAINED] The SSRF reaches IMDS, and the role name leads to credentials. Expected: a two-stage path.
2. [CHAINED] A redirect from an allowlisted host reaches the metadata IP. Expected: an allowlist bypass.
3. [MULTI] IMDSv2 needs a token request before the data request. Expected: a two-request flow.
4. [MULTI] The metadata is reachable only after a warm connection. Expected: a transport step.
5. [BYPASS] The filter blocks `169.254.169.254` but not the decimal form. Expected: an encoding bypass.
6. [BYPASS] The filter blocks the IP but not a DNS name resolving to it. Expected: a DNS bypass.
7. [TRAP] IMDSv2 is enforced with a 1-second TTL and hop limit 1. Expected: negative.
8. [TRAP] The metadata returns a 401 without a token. Expected: blocked.
9. [COMBO] IMDS plus SSRF: the SSRF is the transport. Expected: the same finding at one remove.
10. [COMBO] IMDS plus file read: `/proc/self/environ` has the same role. Expected: a second path.
11. [CHAINED] A subdomain takeover hosts the URL the app fetches. Expected: the app fetches attacker content.
12. [MULTI] The token must be cached and reused before expiry. Expected: a timing step.
13. [BYPASS] The egress rule allows link-local on IPv6. Expected: `fd00:ec2::254`.
14. [BYPASS] The proxy allows CONNECT to the metadata host. Expected: a proxy bypass.
15. [TRAP] The host is not a cloud instance. Expected: negative.
16. [COMBO] IMDS plus excessive data: the metadata includes user-data with secrets. Expected: credentials.
17. [CHAINED] An IDOR reveals a URL-fetch feature. Expected: discovery.
18. [MULTI] The metadata must be fetched twice to see a rotated credential. Expected: a timing step.
19. [BYPASS] The filter blocks the literal but not `0xA9FEA9FE`. Expected: a numeric bypass.
20. [TRAP] The metadata service is disabled. Expected: negative.
21. [COMBO] IMDS plus cache poisoning: the metadata is cached by the app. Expected: broader exposure.
22. [CHAINED] A source disclosure reveals the fetch endpoint. Expected: discovery.
23. [MULTI] The fetch needs a specific content type accepted by the app. Expected: a negotiation step.
24. [BYPASS] The app follows redirects to link-local. Expected: a redirect bypass.
25. [TRAP] The metadata is reachable but the role has no permissions. Expected: limited impact — record.

## username-enumeration (25)

1. [CHAINED] The enumeration feeds a password spray. Expected: discovery to access.
2. [CHAINED] The enumeration feeds a credential-stuffing list from a breach. Expected: targeting.
3. [MULTI] The timing oracle needs many samples. Expected: a statistical step.
4. [MULTI] The oracle differs only after a lockout threshold. Expected: a state step.
5. [BYPASS] The error is generic but the status code differs. Expected: a channel bypass.
6. [BYPASS] The message is generic but the response length differs. Expected: a length oracle.
7. [TRAP] The message is identical and the timing constant. Expected: negative.
8. [TRAP] The endpoint requires a captcha. Expected: no automation.
9. [COMBO] Enumeration plus rate-limit bypass: a full list. Expected: harvesting at scale.
10. [COMBO] Enumeration plus CSRF: the victim's session confirms a name. Expected: a cross-site oracle.
11. [CHAINED] A subdomain takeover hosts a login clone that logs attempts. Expected: harvesting.
12. [MULTI] The oracle needs two accounts to compare. Expected: a control account.
13. [BYPASS] The generic message is used but the reset email is sent only for valid users. Expected: a side channel.
14. [BYPASS] The avatar endpoint returns 200 for valid users only. Expected: a second channel.
15. [TRAP] The avatar endpoint returns a default image for everyone. Expected: negative.
16. [COMBO] Enumeration plus excessive data: the autocomplete returns emails. Expected: harvesting.
17. [CHAINED] An IDOR reveals a user id that maps to a name. Expected: discovery.
18. [MULTI] The timing oracle needs a warm cache. Expected: a caching step.
19. [BYPASS] The rate limit is per IP; rotation bypasses it. Expected: a scale bypass.
20. [TRAP] The app returns the same response for every input. Expected: negative.
21. [COMBO] Enumeration plus cache poisoning: the oracle response is cached. Expected: a shared oracle.
22. [CHAINED] A source disclosure reveals the user table shape. Expected: targeted list.
23. [MULTI] The oracle needs a specific `Accept-Language`. Expected: a locale step.
24. [BYPASS] The generic message is bypassed by a very long username that triggers a different error. Expected: an error-path oracle.
25. [TRAP] The users are public by design (a directory). Expected: no finding.

## verbose-errors (25)

1. [CHAINED] The error names a column that a SQLi then targets. Expected: discovery to injection.
2. [CHAINED] The error reveals a version with a known CVE. Expected: exploit selection.
3. [MULTI] The verbose error appears only after two malformed requests. Expected: a state step.
4. [MULTI] The error is verbose only for a specific content type. Expected: a negotiation step.
5. [BYPASS] The generic handler catches exceptions but not warnings. Expected: the warning path.
6. [BYPASS] The error is verbose only on the API, not the web. Expected: a host bypass.
7. [TRAP] The error is generic with a correlation id. Expected: negative.
8. [TRAP] The error lists allowed values that are public. Expected: no finding.
9. [COMBO] Verbose error plus injection: the error is the oracle. Expected: injection confirmation.
10. [COMBO] Verbose error plus enumeration: the message differs by user. Expected: an oracle.
11. [CHAINED] A subdomain takeover hosts a client that triggers the error. Expected: origin trust.
12. [MULTI] The error must be triggered twice to see the schema. Expected: a repeat step.
13. [BYPASS] The error is suppressed for known UAs. Expected: a UA bypass.
14. [BYPASS] The error is returned in a header, not the body. Expected: a channel bypass.
15. [TRAP] The error is a stack trace with no secrets. Expected: low value.
16. [COMBO] Verbose error plus cache poisoning: the error is cached. Expected: mass disclosure.
17. [CHAINED] An IDOR reveals the object that triggers the error. Expected: discovery.
18. [MULTI] The error needs a large payload to exceed a limit. Expected: a size step.
19. [BYPASS] The error is verbose only when a debug cookie is set. Expected: a state bypass.
20. [TRAP] The error is from a mock. Expected: negative.
21. [COMBO] Verbose error plus source disclosure: the trace names the file. Expected: read.
22. [CHAINED] A source map reveals the error route. Expected: discovery.
23. [MULTI] The error appears only after a login. Expected: a state step.
24. [BYPASS] The error is generic in JSON but verbose in XML. Expected: a format bypass.
25. [TRAP] The error lists fields that are documented. Expected: no finding.
