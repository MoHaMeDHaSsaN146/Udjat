# Phase B — extra complex scenarios (continuation)

> أرقام كل قسم تكمل تسلسل `00-complex.md` في نفس الكاتيجوري. نفس الوسوم.

## graphql (26-40)

26. [CHAINED] The mutation needs an object id from an IDOR on a REST endpoint. Expected: cross-API chain.
27. [MULTI] Introspection is blocked until a header disables the block. Expected: a negotiation step.
28. [BYPASS] The depth limit counts nesting, not aliases; 500 aliases pass. Expected: amplification under a depth cap.
29. [BYPASS] The cost limit is computed per operation, not per batched item. Expected: a batch bypass.
30. [TRAP] The schema is public and the data is public. Expected: no finding.
31. [COMBO] GraphQL plus CORS: the endpoint reflects any origin. Expected: cross-origin queries.
32. [CHAINED] A subdomain takeover hosts the Apollo client. Expected: origin trust.
33. [MULTI] The exploit needs a persisted query created by an admin. Expected: an id step.
34. [BYPASS] The allowlist matches the operation name, not the body. Expected: an alias bypass.
35. [TRAP] The server rejects unknown fields before executing. Expected: negative.
36. [COMBO] GraphQL plus cache poisoning: a query is cached by URL for GET requests. Expected: cross-user data.
37. [MULTI] Two queries: one to learn the type, one to exploit it. Expected: discovery plus action.
38. [BYPASS] The auth directive is on the field but not on the interface. Expected: the interface path.
39. [TRAP] The endpoint requires mTLS. Expected: no anonymous surface.
40. [COMBO] GraphQL plus excessive data: a nested resolver returns the full entity. Expected: mass exposure.

## excessive-data-exposure (26-40)

26. [CHAINED] The exposed token is used to call the admin API. Expected: privilege jump.
27. [MULTI] The fields appear only on the second page of a list. Expected: pagination.
28. [BYPASS] The serializer excludes `password` but not `password_hash`. Expected: a naming bypass.
29. [BYPASS] The field is excluded for the owner but included for an admin viewer. Expected: a role path.
30. [TRAP] The extra fields are internal ids with no sensitivity. Expected: low value.
31. [COMBO] Over-fetch plus IDOR: another user's object with all fields. Expected: BOLA plus exposure.
32. [CHAINED] A source map reveals the field names. Expected: targeted request.
33. [MULTI] The export job must complete before the fields are readable. Expected: a job step.
34. [BYPASS] The field is redacted in JSON but present in CSV. Expected: a format bypass.
35. [TRAP] The API is scoped to the caller. Expected: negative.
36. [COMBO] Over-fetch plus cache: the response is cached without `Vary`. Expected: cross-user.
37. [CHAINED] An IDOR reveals the object ids for a bulk read. Expected: discovery.
38. [MULTI] The verbose fields appear only after a version downgrade. Expected: a version step.
39. [BYPASS] The gateway strips the field but the origin returns it. Expected: a proxy mismatch.
40. [TRAP] The extra fields are documented public metadata. Expected: no finding.

## api-versioning-abuse (26-40)

26. [CHAINED] The v1 token endpoint issues a token v3 accepts. Expected: a downgrade chain.
27. [MULTI] The old version needs a different base path discovered by fuzzing. Expected: discovery.
28. [BYPASS] The version is read from a cookie the client can set. Expected: a cookie bypass.
29. [BYPASS] The version rule blocks `/v1/` but not `/v1;x/`. Expected: a matrix-parameter bypass.
30. [TRAP] v1 is a read-only mirror. Expected: no write impact.
31. [COMBO] Versioning plus CORS: v1 reflects any origin. Expected: cross-origin reads.
32. [CHAINED] A source map reveals the v1 route list. Expected: discovery.
33. [MULTI] The old version requires a legacy header. Expected: a header step.
34. [BYPASS] The `Accept` header selects v1 while the path says v3. Expected: a negotiation bypass.
35. [TRAP] The old version is routed to the same handler. Expected: no difference.
36. [COMBO] Versioning plus rate limit: v1 has no limiter. Expected: brute force.
37. [CHAINED] An IDOR reveals the internal version name. Expected: discovery.
38. [MULTI] The exploit needs two versions in one session. Expected: a state step.
39. [BYPASS] The beta version skips the auth middleware. Expected: a middleware gap.
40. [TRAP] The old version returns 410 for every route. Expected: negative.

## grpc (26-40)

26. [CHAINED] The reflection result names a method that an IDOR makes useful. Expected: discovery plus object access.
27. [MULTI] The call needs a metadata token from an HTTP login. Expected: a cross-protocol step.
28. [BYPASS] The interceptor covers unary but not client-streaming. Expected: the unguarded type.
29. [BYPASS] The size limit is per frame. Expected: a frame-splitting bypass.
30. [TRAP] The service requires mTLS. Expected: negative.
31. [COMBO] gRPC plus gRPC-Web CORS: any origin. Expected: cross-origin calls.
32. [CHAINED] A subdomain takeover hosts the web client. Expected: origin trust.
33. [MULTI] The exploit needs an h2c upgrade first. Expected: a transport step.
34. [BYPASS] The deadline is client-set and not clamped. Expected: resource exhaustion.
35. [TRAP] The error is generic. Expected: negative.
36. [COMBO] gRPC plus excessive data: the response includes the entity. Expected: exposure.
37. [CHAINED] A source disclosure reveals the proto. Expected: discovery.
38. [MULTI] The stream must stay open while a second call mutates. Expected: concurrency.
39. [BYPASS] The reflection service is on the health port only. Expected: a port step.
40. [TRAP] The service is a mock. Expected: negative.

## xssi (26-40)

26. [CHAINED] The JSON contains a token that a CSRF then uses. Expected: read plus write.
27. [MULTI] The read needs a login CSRF first. Expected: a state step.
28. [BYPASS] The prefix is stripped by a proxy. Expected: a proxy bypass.
29. [BYPASS] `nosniff` is absent on the JSON but present on HTML. Expected: a per-type gap.
30. [TRAP] The response is prefixed. Expected: negative.
31. [COMBO] XSSI plus prototype pollution: the array carries `__proto__`. Expected: pollution.
32. [CHAINED] A subdomain takeover hosts the including page. Expected: origin trust.
33. [MULTI] The JSON is paginated. Expected: multiple reads.
34. [BYPASS] `SameSite=None` on the cookie. Expected: the full read.
35. [TRAP] The endpoint is public. Expected: no finding.
36. [COMBO] XSSI plus cache: the JSON is cached without `Vary`. Expected: cross-user.
37. [CHAINED] A source disclosure reveals the endpoint. Expected: discovery.
38. [MULTI] The read needs a specific `Accept`. Expected: a negotiation step.
39. [BYPASS] The prefix is valid JS in an older engine. Expected: a client-matrix finding.
40. [TRAP] The JSON is `text/plain` with `nosniff`. Expected: negative.

## reflected-file-download (26-40)

26. [CHAINED] The filename comes from an open redirect path. Expected: the redirect is the enabler.
27. [MULTI] The export job must finish first. Expected: a job step.
28. [BYPASS] The name is sanitised but the type is not. Expected: a type override.
29. [BYPASS] The extension is appended after the attacker's name. Expected: a double extension.
30. [TRAP] The name is server-generated. Expected: negative.
31. [COMBO] RFD plus CSV injection: the file is a spreadsheet. Expected: execution on open.
32. [CHAINED] A subdomain takeover hosts the linked file. Expected: origin trust.
33. [MULTI] The download needs an authenticated session. Expected: a state step.
34. [BYPASS] CRLF in a header parameter. Expected: header injection.
35. [TRAP] The file is forced as `octet-stream`. Expected: no execution.
36. [COMBO] RFD plus XSS: the name is reflected on the page. Expected: page execution.
37. [CHAINED] An IDOR reveals another export name. Expected: discovery.
38. [MULTI] The format parameter must be set first. Expected: a parameter step.
39. [BYPASS] The blacklist misses `.hta`. Expected: an alternate executable.
40. [TRAP] The server renames every download. Expected: negative.

## cloud-storage (26-40)

26. [CHAINED] The bucket name comes from a source map. Expected: discovery.
27. [MULTI] The listing is paginated. Expected: enumeration.
28. [BYPASS] List is denied but `GetObject` with a guessed key works. Expected: name guessing.
29. [BYPASS] The CDN blocks list but passes `?list-type=2`. Expected: a parameter bypass.
30. [TRAP] The bucket holds only static assets. Expected: no finding.
31. [COMBO] Bucket plus source disclosure: backups. Expected: full source.
32. [CHAINED] A subdomain takeover points at the bucket. Expected: trusted hosting.
33. [MULTI] The object needs range requests. Expected: a chunked read.
34. [BYPASS] The policy allows a wildcard principal for `HEAD`. Expected: metadata leak.
35. [TRAP] The bucket is private. Expected: negative.
36. [COMBO] Bucket plus CSRF: the upload writes to it. Expected: content hosting.
37. [CHAINED] An IDOR reveals the key pattern. Expected: enumeration.
38. [MULTI] The listing needs a signed request. Expected: a credential step.
39. [BYPASS] The signed URL expiry is not enforced in a second region. Expected: a region bypass.
40. [TRAP] The objects are KMS-encrypted. Expected: no read.

## imds (26-40)

26. [CHAINED] The SSRF reaches IMDS and the role name leads to credentials. Expected: a two-stage path.
27. [MULTI] IMDSv2 needs a token first. Expected: a two-request flow.
28. [BYPASS] The filter blocks the dotted IP but not decimal. Expected: an encoding bypass.
29. [BYPASS] The filter blocks the IP but not a DNS name. Expected: a DNS bypass.
30. [TRAP] IMDSv2 with a 1s TTL and hop limit 1. Expected: negative.
31. [COMBO] IMDS plus SSRF: the transport. Expected: the same finding one remove away.
32. [CHAINED] A subdomain takeover hosts the fetched URL. Expected: attacker content.
33. [MULTI] The token must be cached before expiry. Expected: a timing step.
34. [BYPASS] IPv6 link-local is allowed. Expected: `fd00:ec2::254`.
35. [TRAP] The host is not a cloud instance. Expected: negative.
36. [COMBO] IMDS plus user-data: secrets in the bootstrap. Expected: credentials.
37. [CHAINED] An IDOR reveals a URL-fetch feature. Expected: discovery.
38. [MULTI] The metadata rotates; two reads are needed. Expected: a timing step.
39. [BYPASS] The filter blocks the literal but not `0xA9FEA9FE`. Expected: a numeric bypass.
40. [TRAP] The metadata service is disabled. Expected: negative.

## metadata-exif (26-40)

26. [CHAINED] The GPS locates an anonymous user. Expected: deanonymisation.
27. [MULTI] The metadata survives one path but not another. Expected: a route step.
28. [BYPASS] The stripper removes EXIF but not XMP. Expected: an alternate block.
29. [BYPASS] The stripper runs on upload but not import-from-URL. Expected: the unguarded path.
30. [TRAP] The image is re-encoded. Expected: negative.
31. [COMBO] Metadata plus enumeration: the author name matches an account. Expected: identity mapping.
32. [CHAINED] A subdomain takeover hosts the document. Expected: delivery.
33. [MULTI] The metadata is only in the original download. Expected: a download step.
34. [BYPASS] The metadata is in a trailing ZIP. Expected: a polyglot bypass.
35. [TRAP] The metadata is an intentional watermark. Expected: no finding.
36. [COMBO] Metadata plus excessive data: hidden sheets. Expected: exposure.
37. [CHAINED] An IDOR reveals another upload. Expected: discovery.
38. [MULTI] Two uploads are needed to correlate. Expected: a two-upload step.
39. [BYPASS] The thumbnail keeps metadata. Expected: the thumbnail path.
40. [TRAP] The GPS points to a landmark. Expected: low value.

## source-code-disclosure (26-40)

26. [CHAINED] The source reveals a hardcoded key. Expected: takeover.
27. [MULTI] The `.git` pack is fetched in pieces. Expected: reconstruction.
28. [BYPASS] `.git` is blocked but an encoded slash passes. Expected: a path bypass.
29. [BYPASS] `.bak` is blocked but `.bak1` is not. Expected: a suffix bypass.
30. [TRAP] The source map is a stub. Expected: no source.
31. [COMBO] Source plus hardcoded secrets. Expected: credentials.
32. [CHAINED] A subdomain takeover hosts an old mirror. Expected: stale source.
33. [MULTI] The pack index is needed first. Expected: an index step.
34. [BYPASS] The VCS path is revealed by a directory listing. Expected: a listing bypass.
35. [TRAP] The source is minified. Expected: low value.
36. [COMBO] Source plus IDOR: the id format is in the code. Expected: enumeration.
37. [CHAINED] An open redirect serves the backup from a trusted path. Expected: the delivery.
38. [MULTI] The backup is split in two. Expected: reassembly.
39. [BYPASS] The backup is gzip and the WAF skips it. Expected: a content bypass.
40. [TRAP] The backup is empty. Expected: negative.

## stack-trace-leakage (26-40)

26. [CHAINED] The trace names a library version with a CVE. Expected: exploit selection.
27. [MULTI] The trace appears after a second failure. Expected: a state step.
28. [BYPASS] The trace appears only for `Accept: application/json`. Expected: a negotiation bypass.
29. [BYPASS] The trace is on the API host only. Expected: a host bypass.
30. [TRAP] The trace has no paths. Expected: low value.
31. [COMBO] Trace plus SQLi: the error is the oracle. Expected: injection.
32. [CHAINED] A subdomain takeover triggers the error cross-origin. Expected: origin trust.
33. [MULTI] The trace is written to an exposed log. Expected: a two-step.
34. [BYPASS] The trace is enabled on a canary host. Expected: a host step.
35. [TRAP] The trace is a correlation id. Expected: negative.
36. [COMBO] Trace plus enumeration: the error differs by user. Expected: an oracle.
37. [CHAINED] An IDOR reveals the object that triggers the error. Expected: discovery.
38. [MULTI] A malformed body of a specific type is needed. Expected: a content-type step.
39. [BYPASS] The trace is cached from a debug build. Expected: a stale trace.
40. [TRAP] The paths are container paths that do not exist. Expected: limited value.

## username-enumeration (26-40)

26. [CHAINED] The list feeds a password spray. Expected: discovery to access.
27. [MULTI] The timing oracle needs many samples. Expected: a statistical step.
28. [BYPASS] The message is generic but the status differs. Expected: a channel bypass.
29. [BYPASS] The message is generic but the length differs. Expected: a length oracle.
30. [TRAP] The response is identical and constant-time. Expected: negative.
31. [COMBO] Enumeration plus rate-limit bypass. Expected: scale.
32. [CHAINED] A subdomain takeover hosts a login clone that logs attempts. Expected: harvesting.
33. [MULTI] Two accounts are needed as a control. Expected: a control step.
34. [BYPASS] The reset mail is sent only for valid users. Expected: a side channel.
35. [TRAP] The avatar returns a default for everyone. Expected: negative.
36. [COMBO] Enumeration plus excessive data: autocomplete emails. Expected: harvesting.
37. [CHAINED] An IDOR reveals a user id. Expected: discovery.
38. [MULTI] The timing oracle needs a warm cache. Expected: a caching step.
39. [BYPASS] A very long username triggers a different error. Expected: an error-path oracle.
40. [TRAP] The users are public by design. Expected: no finding.

## verbose-errors (26-40)

26. [CHAINED] The error names a column a SQLi then targets. Expected: discovery to injection.
27. [MULTI] The error appears after two malformed requests. Expected: a state step.
28. [BYPASS] The generic handler misses warnings. Expected: the warning path.
29. [BYPASS] The error is verbose on the API only. Expected: a host bypass.
30. [TRAP] The error has a correlation id. Expected: negative.
31. [COMBO] Verbose error plus injection: the oracle. Expected: confirmation.
32. [CHAINED] A subdomain takeover triggers the error. Expected: origin trust.
33. [MULTI] The error must be triggered twice. Expected: a repeat step.
34. [BYPASS] The error is suppressed for known UAs. Expected: a UA bypass.
35. [TRAP] The stack trace has no secrets. Expected: low value.
36. [COMBO] Verbose error plus cache: the error is cached. Expected: mass disclosure.
37. [CHAINED] An IDOR reveals the object. Expected: discovery.
38. [MULTI] A large payload is needed to exceed a limit. Expected: a size step.
39. [BYPASS] The error is verbose only with a debug cookie. Expected: a state bypass.
40. [TRAP] The error is from a mock. Expected: negative.

## security-misconfiguration (31-36)

31. [CHAINED] The `.env` gives the key that forges the admin session. Expected: takeover.
32. [MULTI] The debug flag must be set by a cookie first. Expected: a state step.
33. [BYPASS] `TRACE` is off but `TRACK` is on. Expected: an alternate verb.
34. [TRAP] `/.env` returns a decoy. Expected: negative.
35. [COMBO] Misconfiguration plus traversal: the static handler walks out. Expected: read.
36. [TRAP] The banner names a patched version. Expected: low confidence only.

## backup-file-exposure (31-36)

31. [CHAINED] The backup holds a DB password used on an exposed panel. Expected: access.
32. [MULTI] The backup is created on a schedule. Expected: a timing window.
33. [BYPASS] `.bak` is blocked but `.BAK` is not. Expected: a case bypass.
34. [TRAP] The `.bak` is a catch-all HTML page. Expected: soft-404.
35. [COMBO] Backup plus VCS: both served. Expected: two paths to source.
36. [TRAP] The archive holds only public assets. Expected: negative.

## cors (31-36)

31. [CHAINED] The flaw reads a CSRF token. Expected: read plus write.
32. [MULTI] The preflight cache must expire. Expected: a timing step.
33. [BYPASS] The allowlist uses `startsWith`. Expected: `trusted.evil`.
34. [TRAP] `ACAO: *` without credentials on public data. Expected: no finding.
35. [COMBO] CORS plus XSSI. Expected: two read paths.
36. [TRAP] The preflight denies the method. Expected: negative.

## debug-mode (26-31)

26. [CHAINED] The debug page leaks a signing secret. Expected: takeover.
27. [MULTI] The profiler needs a token from a prior header. Expected: a two-request step.
28. [BYPASS] `/actuator` is blocked but `/actuator/env/` is not. Expected: a path bypass.
29. [TRAP] The debug page is a mock. Expected: negative.
30. [COMBO] Debug plus SQLi: the verbose error is the oracle. Expected: injection.
31. [TRAP] `/actuator/health` only. Expected: no finding.

## directory-listing (26-31)

26. [CHAINED] The listing reveals a backup that is downloaded. Expected: disclosure.
27. [MULTI] The listing is paginated. Expected: enumeration.
28. [BYPASS] The index is blocked by a signature; a custom template omits it. Expected: a signature-free listing.
29. [TRAP] The links are navigation, not files. Expected: negative.
30. [COMBO] Listing plus traversal: the parent link walks above the root. Expected: read.
31. [TRAP] The index returns 200 with an empty body. Expected: no listing.

## security-headers (31-36)

31. [CHAINED] No CSP plus a reflected XSS. Expected: execution.
32. [MULTI] The header is set only on the first response. Expected: a redirect drops it.
33. [BYPASS] CSP `'self'` plus a same-origin JSONP. Expected: a gadget.
34. [TRAP] CSP report-only. Expected: nothing blocked.
35. [COMBO] Missing `nosniff` plus RFD. Expected: a rendered download.
36. [TRAP] All headers present but a DOM sink exists. Expected: headers are not a finding.

## subdomain-takeover (26-31)

26. [CHAINED] The subdomain is in the CORS allowlist. Expected: origin control.
27. [MULTI] The DNS record must expire first. Expected: a timing dependency.
28. [BYPASS] The provider blocks the exact name but not a case variant. Expected: a case bypass.
29. [TRAP] The CNAME points at a live owned service. Expected: negative.
30. [COMBO] Takeover plus cookie scope. Expected: session fixation.
31. [TRAP] The name is reserved by the provider. Expected: verify first.

## waf-bypass (31-36)

31. [CHAINED] The bypass needs a session. Expected: auth first.
32. [MULTI] The payload is split across two requests. Expected: a stateful split.
33. [BYPASS] JSON duplicate keys. Expected: a parser differential.
34. [TRAP] The app also rejects the payload. Expected: no finding.
35. [COMBO] WAF bypass plus XSS. Expected: execution.
36. [TRAP] The bypass reaches an encoding sink. Expected: no execution.

## crossdomain-policy (21-25)

21. [CHAINED] The wildcard plus a subdomain takeover. Expected: origin control.
22. [MULTI] Two policy files disagree. Expected: a client-dependent outcome.
23. [BYPASS] The wildcard is entity-encoded. Expected: a grep bypass.
24. [TRAP] Named origins only. Expected: negative.
25. [COMBO] Wildcard policy plus CORS wildcard. Expected: two read paths.

## path-traversal-lfi (31-36)

31. [CHAINED] A login CSRF gives the session. Expected: auth first.
32. [MULTI] Two parameters concatenate into the path. Expected: an assembly step.
33. [BYPASS] `....//` survives a single strip. Expected: a recursive bypass.
34. [TRAP] `realpath` check. Expected: negative.
35. [COMBO] LFI plus log poisoning. Expected: RCE.
36. [TRAP] The response has no content. Expected: no read.

## unrestricted-file-upload (31-36)

31. [CHAINED] `.htaccess` first, then a `.jpg` shell. Expected: two writes.
32. [MULTI] Rename after upload. Expected: a two-step extension change.
33. [BYPASS] Magic-byte polyglot. Expected: a type bypass.
34. [TRAP] Stored outside the root with `attachment`. Expected: no execution.
35. [COMBO] Upload plus LFI. Expected: RCE.
36. [TRAP] The image is re-encoded. Expected: payload destroyed.

## rfi (31-36)

31. [CHAINED] Egress to the attacker host is required. Expected: egress is the enabler.
32. [MULTI] A redirect from an allowlisted host. Expected: a redirect step.
33. [BYPASS] The allowlist blocks the host but not the IP. Expected: an IP bypass.
34. [TRAP] `allow_url_include` is off. Expected: negative.
35. [COMBO] RFI plus upload. Expected: a local hop then execution.
36. [TRAP] The include only reads. Expected: limited impact.

## ssi-injection (31-36)

31. [CHAINED] An upload of `.shtml` is needed. Expected: upload plus SSI.
32. [MULTI] Store then render. Expected: a two-step.
33. [BYPASS] `#exec` blocked but `#include` not. Expected: the unblocked directive.
34. [TRAP] `Options -Includes`. Expected: negative.
35. [COMBO] SSI plus LFI. Expected: read.
36. [TRAP] The page is static. Expected: negative.

## xslt-injection (31-36)

31. [CHAINED] An XML endpoint is the enabler. Expected: a second surface.
32. [MULTI] The transform runs in a job. Expected: a delayed step.
33. [BYPASS] `document()` blocked but `xsl:include` not. Expected: the unblocked function.
34. [TRAP] `FEATURE_SECURE_PROCESSING`. Expected: negative.
35. [COMBO] XSLT plus XXE. Expected: file read.
36. [TRAP] The stylesheet is fixed. Expected: no injection.

## zip-slip (31-36)

31. [CHAINED] The archive must be uploaded first. Expected: upload is the enabler.
32. [MULTI] Upload, extract, request. Expected: a three-step.
33. [BYPASS] `....//` survives a single strip. Expected: a recursive bypass.
34. [TRAP] The extractor resolves the root. Expected: negative.
35. [COMBO] Zip slip plus cron. Expected: privilege escalation.
36. [TRAP] Read-only root. Expected: no write.

## price-quantity-tampering (31-35)

31. [CHAINED] A coupon removes the reprice. Expected: the enabler.
32. [MULTI] Quote, change currency, checkout. Expected: a four-step.
33. [BYPASS] The server reprices but trusts `total`. Expected: the unvalidated field.
34. [TRAP] The price is ignored. Expected: negative.
35. [COMBO] Tamper plus negative quantity. Expected: a negative total.

## coupon-abuse (31-35)

31. [CHAINED] A second account is needed. Expected: creation is the enabler.
32. [MULTI] Apply, remove, re-apply. Expected: a three-step.
33. [BYPASS] Single-use checked at preview only. Expected: the unguarded step.
34. [TRAP] The minimum spend rejects the order. Expected: no impact.
35. [COMBO] Coupon plus refund. Expected: profit.

## workflow-step-skipping (31-35)

31. [CHAINED] The id comes from an IDOR. Expected: discovery.
32. [MULTI] Create, approve, cancel, re-open. Expected: a five-step.
33. [BYPASS] The step token is a counter. Expected: a forged step.
34. [TRAP] The final step returns 409. Expected: negative.
35. [COMBO] Skip plus payment. Expected: goods free.

## race-conditions (31-35)

31. [CHAINED] A single-use token is needed. Expected: the prerequisite.
32. [MULTI] The requests must share a packet. Expected: a transport step.
33. [BYPASS] The lock is per process. Expected: a deployment bypass.
34. [TRAP] A unique constraint rejects the second. Expected: negative.
35. [COMBO] Race plus coupon. Expected: a discount leak.

## rate-limit-bypass (31-35)

31. [CHAINED] A session is needed to key the counter. Expected: auth first.
32. [MULTI] Pacing just under the window. Expected: a timing strategy.
33. [BYPASS] The counter is per IP and the header rotates. Expected: a header bypass.
34. [TRAP] The WAF and origin both check. Expected: negative.
35. [COMBO] Rate bypass plus OTP. Expected: 2FA bypass.

## payment-manipulation (31-35)

31. [CHAINED] A coupon lowers the amount below the gateway minimum. Expected: the enabler.
32. [MULTI] Authorise, change currency, capture. Expected: a three-step.
33. [BYPASS] The signature covers the body but not the amount header. Expected: an unsigned field.
34. [TRAP] The gateway reconciles server-side. Expected: negative.
35. [COMBO] Payment plus workflow skip. Expected: goods free.

## negative-value (31-35)

31. [CHAINED] A coupon keeps the total above zero. Expected: the enabler.
32. [MULTI] Add, add negative, remove positive. Expected: a three-step.
33. [BYPASS] The check is on the integer, not the decimal. Expected: `-0.01`.
34. [TRAP] Negatives clamped to zero. Expected: negative.
35. [COMBO] Negative plus refund. Expected: profit.

## integer-rounding (31-35)

31. [CHAINED] A max check in a different type is the enabler. Expected: a type mismatch.
32. [MULTI] Many lines to reach the overflow. Expected: a bulk step.
33. [BYPASS] The overflow is in the tax field. Expected: the unguarded field.
34. [TRAP] Decimals everywhere. Expected: negative.
35. [COMBO] Rounding plus refund. Expected: profit.

## dangling-markup (23-28)

23. [CHAINED] A CSRF token must follow the sink. Expected: the token is the target.
24. [MULTI] Store then render. Expected: a stored variant.
25. [BYPASS] `>` is stripped but the quote remains. Expected: the attribute still swallows.
26. [TRAP] The value is entity-encoded. Expected: negative.
27. [COMBO] Dangling plus CSRF. Expected: token theft.
28. [TRAP] No sensitive content after the sink. Expected: no impact.

## reverse-tabnabbing (15-18)

15. [CHAINED] A login CSRF puts the victim in the attacker's context first. Expected: the tab belongs to the attacker.
16. [BYPASS] A script removes `rel` at runtime. Expected: the protection is undone.
17. [TRAP] `rel="noreferrer"` present. Expected: negative in modern browsers.
18. [COMBO] Tabnabbing plus clickjacking. Expected: a two-stage trap.

## dom-clobbering (36-40)

36. [CHAINED] The clobber needs an injection point from a stored XSS. Expected: XSS as the enabler.
37. [BYPASS] The check is `typeof === "object"`; an element passes. Expected: the check bypass.
38. [TRAP] Module scope with no global reads. Expected: negative.
39. [COMBO] Clobbering plus DOM XSS. Expected: a script source swap.
40. [TRAP] `getElementById` with a type check. Expected: negative.

## prototype-pollution-client (36-40)

36. [CHAINED] A JSONP endpoint feeds the merge. Expected: pollution via script include.
37. [BYPASS] `constructor[prototype]` where `__proto__` is blocked. Expected: the second path.
38. [TRAP] `Object.create(null)`. Expected: negative.
39. [COMBO] Pollution plus DOM XSS. Expected: a source-less sink.
40. [TRAP] Frozen prototype before parse. Expected: negative.

## xss-reflected (41-45)

41. [CHAINED] A cache-poisoning step makes it stored. Expected: reflected to stored.
42. [BYPASS] The WAF blocks `script` after lowercasing; a mixed-case tag survives a later decode. Expected: a case decode bypass.
43. [TRAP] The reflection is inside a `<textarea>` and the browser does not parse tags there. Expected: no execution.
44. [COMBO] XSS plus CSRF: the payload reads the token. Expected: a self-contained exploit.
45. [TRAP] CSP `script-src 'none'` and the payload needs a script. Expected: blocked.
