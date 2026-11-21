# Phase B — extra complex scenarios, pass 2

> إغلاق الفجوة المتبقية في الأنواع القابلة للتوسّع. الأنواع اللي لسه أقل
> (tabnabbing · crossdomain · dangling) مسجّلة كسقف حقيقي في التقرير.

## backup-file-exposure (37-45)

37. [CHAINED] The backup holds a mail password used to intercept a reset link. Expected: takeover.
38. [MULTI] The backup is created by a nightly job; the window matters. Expected: a timing dependency.
39. [BYPASS] `.bak` is blocked but `.bak.` is not. Expected: a trailing-dot bypass.
40. [TRAP] The archive is password-protected and the password is not exposed. Expected: no read.
41. [COMBO] Backup plus debug: the archive contains the debug flag. Expected: a two-step.
42. [CHAINED] A source map reveals the build name used in the backup filename. Expected: discovery.
43. [MULTI] The backup is split across two volumes. Expected: reassembly.
44. [BYPASS] The block is on the directory, not the file. Expected: a direct file path.
45. [TRAP] The dump contains only schema. Expected: low impact.

## cors (37-40)

37. [CHAINED] The flaw reads a token used by a second service. Expected: lateral movement.
38. [MULTI] The policy differs before and after login. Expected: a state dependency.
39. [BYPASS] The origin is compared after `urldecode`. Expected: an encoded origin.
40. [TRAP] The readable endpoint is public. Expected: no finding.

## coupon-abuse (36-40)

36. [CHAINED] The abuse needs a second account with a verified email. Expected: an identity step.
37. [MULTI] Apply, change currency, apply again. Expected: a currency step.
38. [BYPASS] The single-use check is on the code, not the campaign. Expected: a campaign bypass.
39. [TRAP] The discount is capped at the cart value. Expected: no negative total.
40. [COMBO] Coupon plus cache: the discounted total is cached. Expected: mass discount.

## debug-mode (32-40)

32. [CHAINED] The heap dump leaks a session token. Expected: takeover.
33. [MULTI] The trace list is paginated; the interesting request is older. Expected: enumeration.
34. [BYPASS] The actuator is blocked by a path rule but reachable with a trailing slash. Expected: a path bypass.
35. [TRAP] The profiler stores no bodies. Expected: limited impact.
36. [COMBO] Debug plus clickjacking: the console is framable. Expected: a UI chain.
37. [CHAINED] A subdomain takeover reads the actuator cross-origin. Expected: CORS plus takeover.
38. [MULTI] Debug mode turns on only after a failed health check. Expected: a state window.
39. [BYPASS] The debug route is rewritten by a proxy unless a header is set. Expected: a header bypass.
40. [TRAP] The debug console requires localhost. Expected: not reachable.

## directory-listing (32-40)

32. [CHAINED] The listing exposes session files used for hijacking. Expected: takeover.
33. [MULTI] The listing requires a cookie from a prior page. Expected: a state step.
34. [BYPASS] The index is blocked for `/` but open for a subdirectory. Expected: the deeper path.
35. [TRAP] The page lists navigation links. Expected: negative.
36. [COMBO] Listing plus source disclosure: `.git` inside. Expected: full source.
37. [CHAINED] An open redirect points at the listing path. Expected: the delivery.
38. [MULTI] The listing appears after an upload creates the directory. Expected: a precondition.
39. [BYPASS] WebDAV `PROPFIND` works where the index is off. Expected: the alternate method.
40. [TRAP] The listing shows directories only. Expected: low impact.

## integer-rounding (36-40)

36. [CHAINED] The overflow needs a max check in a float. Expected: a type mismatch.
37. [MULTI] Two fields multiplied reach the overflow. Expected: a two-field step.
38. [BYPASS] The truncation is in the display, not the charge. Expected: verify which is charged.
39. [TRAP] Integer cents everywhere. Expected: negative.
40. [COMBO] Rounding plus coupon stacking. Expected: a compounded gain.

## negative-value (36-40)

36. [CHAINED] A coupon keeps the total above the check. Expected: the enabler.
37. [MULTI] The negative needs a bulk tier first. Expected: a threshold step.
38. [BYPASS] The validator strips `-` but not the Unicode minus. Expected: a normalisation bypass.
39. [TRAP] The gateway rejects negative amounts. Expected: no charge.
40. [COMBO] Negative plus rate limit: many small negatives drain slowly. Expected: accumulation.

## path-traversal-lfi (37-40)

37. [CHAINED] A source disclosure reveals the absolute path. Expected: discovery.
38. [MULTI] The traversal needs a URL-encoded slash to survive a proxy. Expected: a transport step.
39. [BYPASS] The filter blocks `..` but not the Unicode dot. Expected: a normalisation bypass.
40. [TRAP] The app serves from a database blob. Expected: no filesystem read.

## payment-manipulation (36-40)

36. [CHAINED] The webhook secret format is revealed by a source leak. Expected: forgery.
37. [MULTI] Partial refund then full refund. Expected: a two-step.
38. [BYPASS] The callback accepts a test-mode signature. Expected: a forged event.
39. [TRAP] The order is cancelled when the callback fails. Expected: no goods.
40. [COMBO] Payment plus excessive data: the callback leaks card metadata. Expected: disclosure.

## price-quantity-tampering (36-40)

36. [CHAINED] A source disclosure reveals the unvalidated field. Expected: discovery.
37. [MULTI] The tamper needs a bulk tier reached first. Expected: a threshold step.
38. [BYPASS] The server reprices on checkout but the invoice uses the quote. Expected: a mismatch.
39. [TRAP] The server returns "price updated". Expected: negative.
40. [COMBO] Tamper plus refund abuse. Expected: profit.

## race-conditions (36-40)

36. [CHAINED] An IDOR gives the second object id. Expected: discovery.
37. [MULTI] A slow downstream widens the window. Expected: a timing dependency.
38. [BYPASS] The lock TTL expires during the operation. Expected: a lock-expiry race.
39. [TRAP] The operation is idempotent. Expected: no impact.
40. [COMBO] Race plus balance. Expected: double spend.

## rate-limit-bypass (36-40)

36. [CHAINED] A username enumeration identifies the target. Expected: discovery.
37. [MULTI] The bypass needs a window boundary. Expected: a timing step.
38. [BYPASS] The limit is keyed on a client-controlled header. Expected: a header bypass.
39. [TRAP] The account locks regardless of IP. Expected: no bypass.
40. [COMBO] Rate bypass plus workflow skip. Expected: duplication.

## rfi (37-40)

37. [CHAINED] A subdomain takeover hosts the included file on a trusted domain. Expected: allowlist plus takeover.
38. [MULTI] The include needs a DNS rebinding step. Expected: a timing dependency.
39. [BYPASS] The host check is a substring. Expected: `trusted.evil`.
40. [TRAP] No egress. Expected: negative.

## security-headers (37-40)

37. [CHAINED] No `nosniff` plus an uploaded text file. Expected: the upload becomes HTML.
38. [MULTI] The header is dropped by a redirect. Expected: a hop that loses the policy.
39. [BYPASS] CSP allows `data:` in `script-src`. Expected: a data-URI script.
40. [TRAP] Headers present but a DOM sink exists. Expected: headers are not a finding.

## security-misconfiguration (37-40)

37. [CHAINED] A backup reveals a debug flag that bypasses auth. Expected: two disclosures.
38. [MULTI] The sample app is activated by a query parameter. Expected: an activation step.
39. [BYPASS] The path block is case-sensitive. Expected: `/ADMIN`.
40. [TRAP] `.env` contains only public build variables. Expected: negative.

## ssi-injection (37-40)

37. [CHAINED] A path traversal writes the `.shtml` into a processed directory. Expected: traversal plus SSI.
38. [MULTI] The directive needs a cache purge to re-render. Expected: a caching step.
39. [BYPASS] The filter is case-sensitive. Expected: `#ECHO`.
40. [TRAP] `Options -Includes`. Expected: negative.

## subdomain-takeover (32-40)

32. [CHAINED] The subdomain is an OAuth redirect URI. Expected: code interception.
33. [MULTI] The claim requires two provider accounts. Expected: a two-step setup.
34. [BYPASS] The provider blocks the exact name but not a regional endpoint. Expected: a region bypass.
35. [TRAP] The placeholder is the owner's catch-all. Expected: verify DNS.
36. [COMBO] Takeover plus CSP `*.example`. Expected: script injection.
37. [CHAINED] A source map reveals internal subdomain names. Expected: discovery.
38. [MULTI] The takeover needs a certificate issued first. Expected: a prerequisite.
39. [BYPASS] The parent blocks the subdomain in CSP but not in CORS. Expected: a partial mitigation.
40. [TRAP] The record is dangling but unused. Expected: low impact.

## unrestricted-file-upload (37-40)

37. [CHAINED] A path traversal in the name writes into the web root. Expected: traversal plus upload.
38. [MULTI] Upload in chunks; the last chunk sets the extension. Expected: a chunked assembly.
39. [BYPASS] The extension check lowercases; a Unicode dot is normalised later. Expected: a normalisation bypass.
40. [TRAP] The file is stored with a random name and no extension. Expected: negative.

## waf-bypass (37-40)

37. [CHAINED] A source disclosure reveals the rule version. Expected: targeted bypass.
38. [MULTI] The rule is rate-based; the bypass paces requests. Expected: a timing strategy.
39. [BYPASS] The payload is in a header the WAF does not inspect. Expected: a location bypass.
40. [TRAP] The WAF is absent. Expected: no finding.

## workflow-step-skipping (36-40)

36. [CHAINED] A race between two steps. Expected: timing plus skip.
37. [MULTI] Two sessions at different steps. Expected: a concurrency step.
38. [BYPASS] The state machine validates only on the UI route. Expected: the API path.
39. [TRAP] The skipped step is cosmetic. Expected: no impact.
40. [COMBO] Skip plus coupon. Expected: a credit.

## xslt-injection (37-40)

37. [CHAINED] A file upload provides the stylesheet. Expected: upload plus XSLT.
38. [MULTI] The stylesheet is cached; a purge is needed. Expected: a caching step.
39. [BYPASS] The engine blocks `document()` but not `xsl:import`. Expected: the alternate import.
40. [TRAP] The stylesheet is validated against a schema. Expected: negative.

## zip-slip (37-40)

37. [CHAINED] The extracted file is included by a template. Expected: write plus LFI.
38. [MULTI] The archive is extracted by a job after a delay. Expected: a timing step.
39. [BYPASS] The extractor strips `../` once; `....//` survives. Expected: a recursive strip.
40. [TRAP] The archive is scanned for traversal entries. Expected: negative.

## security-headers (41-45)

41. [CHAINED] Missing `base-uri` plus an injection that adds `<base>`. Expected: script source hijack.
42. [MULTI] The header is removed by a proxy on error responses. Expected: an error-path gap.
43. [BYPASS] `X-XSS-Protection: 0` disables the only legacy layer. Expected: the disabled defence.
44. [TRAP] HSTS on an HTTP-only internal host. Expected: not applicable.
45. [COMBO] Missing COOP plus tabnabbing. Expected: opener access.
