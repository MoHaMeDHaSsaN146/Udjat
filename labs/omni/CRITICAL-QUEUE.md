MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Critical check queue — 2026-11-19

These checks are classified critical under AGENTS.md. This file is a
queue, not a finished dossier: complete request, expected weak response,
false-positive distinction and limits before running anything.

## `lfi-canary-probe`

- Category: INPVAL
- Reason: playbook requires second confirmation
- Technique: Read only an operator-known harmless local canary with two repeated proofs and an absent-file control; never auto-select sensitive files.
- Tool hint: built-in lfi-canary-probe
- Input fields: url, cookie, param, canary_path, canary_marker, confirm

## `stored-markup-probe`

- Category: CLIENT
- Reason: playbook requires second confirmation
- Technique: One inert HTML marker POST and an independent GET; confirms persistent markup injection, not browser script execution.
- Tool hint: built-in stored-markup-probe
- Input fields: url, cookie, param, fields, read_url, confirm

## `weak-session-id-probe`

- Category: SESS
- Reason: playbook requires second confirmation
- Technique: Six generated IDs: three training samples and three held-out predictions. Confirms only a repeated arithmetic sequence, not account takeover or general entropy.
- Tool hint: built-in weak-session-id-probe
- Input fields: url, cookie, cookie_name, confirm

## `login-throttle-probe`

- Category: AUTHN
- Reason: playbook requires second confirmation
- Technique: Exactly three deliberately wrong logins for one operator-owned account, at least two seconds apart. Stops on a throttle signal. Absence after three remains inconclusive; the pattern never claims an unlimited-brute-force condition from a short sample.
- Tool hint: built-in login-throttle-probe
- Input fields: url, cookie, username, user_field, pass_field, failure_marker, confirm

## `role-page-access-probe`

- Category: AUTHZ
- Reason: playbook requires second confirmation
- Technique: Read-only anonymous/privileged/restricted page comparison using declared own-test roles and a known protected marker; page-level authorization only.
- Tool hint: built-in role-page-access-probe
- Input fields: url, cookie, cookie_a, cookie_b, role_a, role_b, protected_marker, confirm

## `encoding-oracle-probe`

- Category: CRYPST
- Reason: playbook requires second confirmation
- Technique: Submit two own random plaintext markers; confirm exact Base64 outputs. Reversible encoding is not encryption. No private message recovery.
- Tool hint: built-in encoding-oracle-probe
- Input fields: url, cookie, param, fields, confirm

## `authorization-matrix`

- Category: AUTHZ
- Reason: playbook requires second confirmation
- Technique: Compare A, B and anonymous access to known canary objects, including positive ownership baselines and a protected negative control.
- Tool hint: Use the authorization matrix preview and separate confirmation.
- Input fields: matrix, cookie_a, cookie_b

## `heartbleed-weak-ssl`

- Category: CRYPST
- Reason: TLS/crypto probe
- Technique: Run nmap's ssl-enum-ciphers to grade supported cipher suites/protocol versions, and separately check for Heartbleed (CVE-2014-0160) on hosts reporting OpenSSL 1.0.1 through 1.0.1f
- Tool hint: nmap --script ssl-enum-ciphers -p 443 <target>
- Input fields: see INPUT_SPECS

## `shellshock-cgi-probe`

- Category: CONFIG
- Reason: code-execution class
- Technique: Send a request with a crafted User-Agent that exploits unsanitized environment-variable parsing in old Bash (CVE-2014-6271), and check for evidence the injected command ran
- Tool hint: curl -A "() { :;}; echo VULNERABLE-SHELLSHOCK-TEST" http://<target>/cgi-bin/<script>
- Input fields: see INPUT_SPECS

## `jwt-alg-none-bypass`

- Category: AUTHN
- Reason: AUTHN category
- Technique: Decode the JWT header, change 'alg' to 'none', strip the signature segment, resend, and check whether the server still accepts it
- Tool hint: jwt_tool -X a <token>
- Input fields: token, endpoint, location, param

## `jwt-weak-secret-probe`

- Category: —
- Reason: AUTHN token forgery
- Technique: see playbook
- Tool hint: see playbook
- Input fields: url, token, claim, value

## `otp-rate-limit-check`

- Category: AUTHN
- Reason: playbook requires second confirmation
- Technique: Submit repeated incorrect OTP guesses against the same session/account and confirm whether the server enforces a lockout, delay, or attempt cap
- Tool hint: scripted loop against the OTP-verification endpoint, observing status codes/timing per attempt
- Input fields: url, field, attempts, delay, confirm

## `timing-attack-user-enum`

- Category: AUTHN
- Reason: playbook requires second confirmation
- Technique: Compare response time for a known-invalid username against a guessed-valid username with a wrong password — a slower response suggests a hash comparison happened, implying the username exists
- Tool hint: scripted timing harness: N requests per candidate, compare median latency
- Input fields: url, invalid_user, candidate, user_field, pass_field, samples, delay, confirm

## `oauth-redirect-uri-check`

- Category: AUTHN
- Reason: AUTHN category
- Technique: Check whether redirect_uri is strictly matched against a pre-registered allow-list, or whether a tampered variant (different domain, open-redirect path, subdomain trick) is still accepted. RFC 9700 (January 2025) requires exact string matching, with only the documented loopback-port exception for native apps.
- Tool hint: manual parameter tampering on the authorize request in Burp/ZAP, or the bounded three-variant check
- Input fields: url

## `session-fixation-check`

- Category: SESS
- Reason: playbook requires second confirmation
- Technique: Capture the pre-login session identifier, complete a login without letting the server issue a new one, and confirm whether the same identifier stays valid post-authentication
- Tool hint: manual Burp/ZAP walkthrough: note the cookie before login, repeat after, diff
- Input fields: url, username, password, cookie_name, confirm

## `password-spray-check`

- Category: AUTHN
- Reason: playbook requires second confirmation
- Technique: Attempt a small set of common/seasonal passwords against the supplied username list, one attempt per username per round, with delay between rounds, to check for weak-password exposure and lockout-policy behavior
- Tool hint: a rate-limited scripted loop — never a raw brute-force tool run unattended
- Input fields: url, usernames, passwords, user_field, pass_field, round_delay, confirm

## `sqlmap-injection-probe`

- Category: INPVAL
- Reason: playbook requires second confirmation
- Technique: Run sqlmap's detection-only mode against the parameter to confirm whether it's injectable, without proceeding to data extraction
- Tool hint: sqlmap -u "<url>" --batch --level=1 --risk=1 --technique=BEU
- Input fields: url, param, data, method, content_type, headers, cookie, level, risk, deep, confirm

## `dalfox-xss-probe`

- Category: INPVAL
- Reason: playbook requires second confirmation
- Technique: Run dalfox against the parameter to confirm whether injected markup survives unescaped (reflected/DOM XSS), stopping at proof of reflection
- Tool hint: dalfox url "<url>"
- Input fields: url, param, cookie, confirm

## `ssti-probe`

- Category: INPVAL
- Reason: playbook requires second confirmation
- Technique: Submit engine-specific arithmetic/polyglot probes (e.g. {{7*7}}, ${7*7}, #{7*7}) and check whether the response evaluates them instead of echoing them literally
- Tool hint: manual probe set in Burp/ZAP, or tplmap for automated detection
- Input fields: url, param, method, confirm

## `command-injection-probe`

- Category: INPVAL
- Reason: playbook requires second confirmation
- Technique: Submit a harmless, observable injection probe (e.g. a command separator followed by a sleep/delay, or a unique marker written to a benign location) and confirm execution via timing or an out-of-band callback
- Tool hint: manual timing-based probe (e.g. ; sleep 10) in Burp/ZAP, or commix for automated detection
- Input fields: url, param, data, cookie, confirm

## `http-smuggling-probe`

- Category: CONFIG
- Reason: playbook requires second confirmation
- Technique: Send CL.TE / TE.CL probe requests to detect disagreement between the front-end and back-end on request boundaries
- Tool hint: smuggler.py, or manual Burp HTTP Request Smuggler extension probes
- Input fields: url, confirm

## `ssrf-oob-probe`

- Category: INPVAL
- Reason: server-side request / OAST
- Technique: Baseline GET vs a reserved .invalid canary injected through the parameter (reflection approximation, zero external traffic); with an operator-approved OAST session the OOB path injects a unique callback URL and confirms SSRF only via a correlated OAST event. Cloud-metadata ranges are default-DENY behind an explicit opt-in.
- Tool hint: built-in ssrf-oob-probe check from the matching report page, or manual Collaborator payloads
- Input fields: url, param, allow_metadata, oast_session, oob_confirm

## `xxe-oob-probe`

- Category: INPVAL
- Reason: XML external entity / OAST
- Technique: POST a marker XML body whose external DTD points at a unique OAST callback; confirmed only via a correlated OAST event. No file-read payloads are ever sent.
- Tool hint: built-in xxe-oob-probe check from the matching report page, with an active OAST session
- Input fields: url, oast_session, oob_confirm

## `lfi-traversal-probe`

- Category: INPVAL
- Reason: playbook requires second confirmation
- Technique: Bounded dotdot reflect probe: a plain marker filename vs literal and URL-encoded dotdot spellings — 4 requests total, harmless nonexistent marker files only, status/body deltas as the signal. No file content is ever requested or echoed; real LFI confirmation stays manual (e.g. the LFI sweep content-check).
- Tool hint: built-in lfi-traversal-probe check from the matching report page, or the LFI sweep saved mode
- Input fields: url, param, confirm, cookie

## `iis-shortname-enum`

- Category: CONFIG
- Reason: IIS path enumeration (reported inconclusive by design)
- Technique: Confirm 8.3 shortname disclosure by requesting a definitely-nonexistent tilde path versus a wildcard tilde path and comparing status codes — a consistent difference proves the server resolves shortnames
- Tool hint: curl http://<target>/a*~1*/.aspx ; curl http://<target>/zzz*~1*/.aspx — different codes mean shortnames resolve
- Input fields: url

## `cache-poisoning-probe`

- Category: CONFIG
- Reason: playbook requires second confirmation
- Technique: Four bounded GETs on unique query keys: a throwaway baseline key, a request carrying a reserved .invalid canary in one forwarding header, a header-less replay on the poison key, and a clean control on a third key. confirmed = the canary is reflected, replayed without the header on the same URL, absent on the control key, and the replay carries a cache-status HIT (X-Cache or CF-Cache-Status). Age or a public/s-maxage policy alone is not sufficient.
- Tool hint: built-in cache-poisoning-probe from the matching report page (url prefilled; adds its own udjat_cache_probe query key; requires the in-check confirmation checkbox)
- Input fields: url, header, confirm

## `file-upload-probe`

- Category: BUSLOGIC
- Reason: playbook requires second confirmation
- Technique: Two-request stored-upload probe: one multipart POST with an inert .html marker file (no script content), then a fetch-back GET of the stored path with a content-type check. confirmed = fetched back with the marker intact and served as text/html (stored-XSS surface). The fetch-back must be a direct stored URL: named by the response (Location, JSON field, or a URL containing the exact filename) or supplied by the operator. A directory guess, generic 200, or missing marker is inconclusive, never a negative.
- Tool hint: built-in file-upload-probe check from the matching report page (url prefilled from the endpoint finding)
- Input fields: url, field, fetch_url, confirm, cookie, fields

## `price-tamper-reflect`

- Category: BUSLOGIC
- Reason: business-state probe
- Technique: Two-request reflect/compare probe: fetch the operator URL unchanged, then replace only the chosen price-family parameter with a bounded canary amount. reflection/comparison produces an inconclusive candidate only; confirmation requires independent values and authoritative server-side pricing evidence; redirects are not followed and no cart/checkout action is taken.
- Tool hint: built-in price-tamper-reflect check from the matching report page (url/param prefilled)
- Input fields: url, param, amount, total_field

## `price-tamper-accepted`

- Category: BUSLOGIC
- Reason: playbook requires second confirmation
- Technique: Read the order form, submit it untouched once to learn the server's total, then submit the same form with only the price-family field replaced by a tiny decimal. Confirmation needs the server-rendered total to fall to the tampered price while both responses are 2xx. No checkout is followed and no order is recorded beyond the page's own response.
- Tool hint: built-in price-tamper-accepted check from the matching report page
- Input fields: url, price_param, quantity_param, canary_price, total_label, fields, cookie, confirm

## `stored-header-markup`

- Category: CLIENT
- Reason: playbook requires second confirmation
- Technique: Send one request with a normal header, one with an inert <b id=...> marker in the chosen page header, then a fresh request with the normal header again. Confirmation needs the exact inert payload in the fresh response and its absence from the baseline, which proves the marker was stored and rendered later rather than echoed.
- Tool hint: built-in stored-header-markup check from the matching report page
- Input fields: url, header, cookie, confirm

## `session-invalidation-replay`

- Category: SESS
- Reason: playbook requires second confirmation
- Technique: Three bounded GETs against one protected test URL: anonymous must lack the operator-created private protected_marker, the fresh session must show it, then the old cookie is replayed. confirmed requires the old cookie to show that same private canary after the declared change; not_found requires explicit rejection or a login redirect. HTTP 200 alone is inconclusive. No state changes are performed by the check.
- Tool hint: built-in session-invalidation-replay check from the matching report page (URL prefilled; paste both cookies from the session store or manually)
- Input fields: protected_marker, url, old_cookie, new_cookie, confirm

## `csrf-detection-methodology-state-changing-endpoint-with-no-a`

- Category: AUTHZ
- Reason: CSRF/state change
- Technique: Read-only surface test: fetch the page once, parse its forms, and report the ABSENCE of both defences. Confirmed when at least one POST form declares no anti-CSRF field (csrf/xsrf/authenticity/_token/nonce/__RequestVerificationToken) and the response sets no SameSite=Strict or SameSite=Lax on the session cookie. Nothing is submitted, no token is dropped from a real request, and GET forms are not judged.
- Tool hint: Approved in the Suggestions queue (auto_checks) or `udjat check` on the exact page URL; one GET, no body.
- Input fields: url, cookie

## `log-injection-probe`

- Category: —
- Reason: writes to a server log
- Technique: see playbook
- Tool hint: see playbook
- Input fields: url, param, fields

## `second-order-injection-candidate`

- Category: INPVAL
- Reason: playbook requires second confirmation
- Technique: Read-only at the sink: the operator stores a canary through the account, then names the page that renders it and the exact marker (read mode). Confirm only when it reappears raw there; the escaped form alone is a clean negative. Write mode is the bounded alternative: one explicitly confirmed POST stores a fresh random canary in the observed field, then read-only GETs inspect every same-service endpoint from the same discovery for that exact canary. The canary is never placed in a sink URL, so an echo cannot fake storage.
- Tool hint: Read mode: store your own value, then name the rendering page and marker. Write mode: select write, confirm, and provide the storage field (plus any hidden fields if the form needs them). Exactly one inert canary POST; no exploit payload, deletion or credential change.
- Input fields: mode, url, marker, field, fields, sinks, format, cookie, confirm

## `host-header-injection`

- Category: CONFIG
- Reason: password-reset/host state
- Technique: Two GETs: a baseline, then the same request with a reserved .invalid Host header. Confirmation needs the canary in a URL-shaped sink (Location, Set-Cookie, href/action/src) that the baseline does not carry; a body-only echo is inconclusive, and a 400/403/421 refusal is not_found.
- Tool hint: built-in host-header-injection check from the matching report page
- Input fields: url

## `traversal-file-read`

- Category: INPVAL
- Reason: local file read
- Technique: One control (a filename that does not exist) then a bounded set of traversal spellings for the requested file (default /etc/passwd). Confirmation needs the file's own marker in a 2xx response AND a control that does not already contain it; a gate, a failed control or a transport error is inconclusive.
- Tool hint: built-in traversal-file-read check from the matching report page
- Input fields: url, param, file, marker, cookie

## `java-deserialization-surface`

- Category: INPVAL
- Reason: serialization surface (inconclusive by design)
- Technique: Fetch the page read-only and identify a serialized Java object and its parameter. Do not submit, modify or construct an object; treat the marker only as a surface for manual gadget analysis.
- Tool hint: GET <url>; inspect for rO0AB/ACED0005 and application/x-java-serialized-object
- Input fields: url, param

## `java-deserialization-acceptance`

- Category: —
- Reason: submits a serialized object
- Technique: see playbook
- Tool hint: see playbook
- Input fields: url, param

## `xxe-file-read`

- Category: INPVAL
- Reason: not in the read-only allow-list
- Technique: Two POSTs: a control document with no entity, then the same document declaring <!ENTITY xxe SYSTEM "file:///etc/passwd">. Confirmation requires the file's first line in the response and a clean control. Only a read is attempted — no network entity and no expect://.
- Tool hint: built-in xxe-file-read check from the matching report page
- Input fields: url

## `ldap-injection`

- Category: INPVAL
- Reason: not in the read-only allow-list
- Technique: Two POSTs with the bound session: a value that cannot match, then a `*` wildcard. Confirmation needs a differential — the control finds nothing and the wildcard returns a materially larger page with no error line. A refused mutation, a gate, a 5xx or identical outcomes are not confirmations.
- Tool hint: built-in ldap-injection check from the matching report page
- Input fields: url, field

## `upload-canary`

- Category: INPVAL
- Reason: writes an uploaded file
- Technique: Upload a plain-text file whose only content is a random marker, then read it back from the URL the app serves it at. The filename is fixed (`udjat-canary.txt`) and no executable extension is ever sent. Confirmation needs the marker at the read URL; a delete URL, when supplied, is called afterwards.
- Tool hint: built-in upload-canary check from the matching report page
- Input fields: url, field, read_url, delete_url, fields

## `logout-invalidation`

- Category: SESS
- Reason: changes session state
- Technique: With the bound session: read the protected page (baseline must contain the marker), call the logout URL, then replay the SAME cookie against the protected page. Confirmation needs the marker to survive. When login fields are supplied the check signs back in and saves the fresh cookie.
- Tool hint: built-in logout-invalidation check from the matching report page
- Input fields: logout_url, protected_url, marker, login_url, username, password, user_field, pass_field

## `captcha-reuse`

- Category: AUTHN
- Reason: AUTHN category
- Technique: Submit one VALID CAPTCHA value exactly twice with the same body. If the first submission is refused, stop — a rejected value proves nothing. Confirmation needs the second submission accepted with the same value, which means the control is not single-use.
- Tool hint: built-in captcha-reuse check from the matching report page
- Input fields: url, captcha_field, captcha_value, success_marker, extra_fields
