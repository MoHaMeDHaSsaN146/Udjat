# Phase B — client-side complex scenarios

> كل سيناريو موسوم بنوع التعقيد: **[CHAINED]** خطوة سابقة من نوع تاني ·
> **[MULTI]** تسلسل/توقيت · **[BYPASS]** تجاوز دفاع موجود · **[TRAP]** فخ
> إيجابية كاذبة (آمن فعلًا) · **[COMBO]** ثغرتان في نفس الطلب.

## xss-reflected (40)

1. [CHAINED] The reflection only reaches a page an admin opens from a report link; the chain is report → admin view. Expected: execution in the staff session.
2. [CHAINED] A CSRF token leak gives the parameter name; without it the sink is unreachable. Expected: the leak turns a blind reflection into a working payload.
3. [MULTI] The first request sets a cookie the second request reflects; the payload only fires after both. Expected: stored-in-cookie reflection.
4. [MULTI] The app strips tags on the first render and re-renders from a cache on the second. Expected: the second render is raw.
5. [BYPASS] A WAF blocks `<script` and `on\w+=`; `<svg><animate onbegin>` is used. Expected: execution through the third vector.
6. [BYPASS] CSP allows only nonce scripts; the nonce is reused across responses. Expected: an injected script with the static nonce runs.
7. [BYPASS] The filter runs before URL decoding and the app decodes after. Expected: double-encoded payload.
8. [BYPASS] A length cap truncates after the filter; the tag completes from template text. Expected: a valid tag after assembly.
9. [TRAP] The marker is reflected raw inside `<textarea>`; browsers do not parse tags there. Expected: no execution — a scanner that greps the body is wrong.
10. [TRAP] The marker appears in a JSON response served with `nosniff`; no DOM sink exists. Expected: negative.
11. [TRAP] The reflection is inside an HTML comment and the comment is never closed by the template. Expected: inert.
12. [TRAP] The page sets `Content-Security-Policy: script-src 'none'` and the payload needs a script. Expected: blocked, not confirmed.
13. [COMBO] The same parameter feeds `href` and a JS string; the `javascript:` scheme and the string break are both possible. Expected: two sinks, one request.
14. [COMBO] Reflected XSS plus open redirect: the redirect target is the payload. Expected: a trusted link that executes after the hop.
15. [CHAINED] A stored value in a cookie is read by a page that reflects it into a search box. Expected: cookie → reflection chain.
16. [MULTI] The payload needs a language switch to render the vulnerable template. Expected: two requests, one execution.
17. [BYPASS] The app escapes `<` but not `&`; an entity that decodes to `<` is used. Expected: a second decode in the browser.
18. [BYPASS] A regex blocks `alert(` but not `confirm(` or `top[` access. Expected: execution without the blocked token.
19. [TRAP] The response is `application/json` and the SPA uses `textContent`. Expected: negative despite a raw payload.
20. [TRAP] The reflection is URL-encoded in a `Location` header, not in the body. Expected: no page execution.
21. [CHAINED] A cache-poisoning step stores the payload for other users. Expected: reflected becomes stored.
22. [MULTI] The parameter is only reflected after a POST that sets a session flag. Expected: a two-step flow.
23. [BYPASS] The WAF normalises Unicode; the app does not. Expected: a fullwidth tag that the app passes through.
24. [BYPASS] The app strips `onerror` but keeps `onload` and `onanimationstart`. Expected: the unblocked handler.
25. [COMBO] XSS plus CSRF: the payload reads the token and submits a form. Expected: a self-contained exploit.
26. [CHAINED] An open redirect delivers the payload to a page that trusts its `Referer`. Expected: the referrer becomes the source.
27. [MULTI] The payload is split across two parameters concatenated server-side. Expected: each half passes the filter.
28. [TRAP] The marker lands in a `<style>` block but the CSP blocks inline styles. Expected: no execution.
29. [TRAP] The payload is reflected inside an attribute that is never read by JS. Expected: inert.
30. [BYPASS] The app blocks `javascript:` but not `data:` in an `iframe src`. Expected: a document from the parameter.
31. [BYPASS] The filter blocks lowercase `script` after lowercasing input; a mixed-case tag survives a later decode. Expected: parser case-insensitivity.
32. [COMBO] Reflected XSS plus clickjacking: the payload frames the app. Expected: two findings from one sink.
33. [MULTI] A three-step flow: set a display name, trigger a report, an admin views it. Expected: execution at step three.
34. [TRAP] The page reflects the marker but sets `X-Content-Type-Options: nosniff` and `text/plain`. Expected: negative.
35. [BYPASS] A JSON body is reflected into an HTML error page; the WAF inspects only the JSON. Expected: the error page executes.
36. [CHAINED] An IDOR reveals another user's stored value that is reflected raw. Expected: cross-user execution.
37. [MULTI] The payload requires a specific `Accept-Language` to hit a translated template. Expected: a header-dependent sink.
38. [TRAP] The marker appears in a comment inside a `<script type="application/json">` block. Expected: not executable.
39. [COMBO] Reflected XSS plus cache deception: the payload is cached under a static path. Expected: mass execution.
40. [BYPASS] The app escapes quotes but not backticks in a template literal. Expected: a string break in modern JS.

## xss-stored (40)

1. [CHAINED] The payload is stored via an API that escapes, then rendered by a legacy admin page that does not. Expected: second-order execution.
2. [CHAINED] A file name is stored raw and rendered in a listing that an admin opens. Expected: blind stored XSS.
3. [MULTI] Store → wait for a moderation job → the job renders the value with `innerHTML`. Expected: delayed execution.
4. [MULTI] Store in a draft, publish later; only the published view is vulnerable. Expected: a state-dependent sink.
5. [BYPASS] The sanitiser allows `<svg>` but not `<script>`; an SVG `onload` is used. Expected: execution.
6. [BYPASS] The sanitiser strips `on*` but not `formaction` on a button. Expected: a form submit to `javascript:`.
7. [BYPASS] A length limit truncates the closing tag so the sanitiser sees an unclosed tag it accepts. Expected: a valid tag after storage.
8. [BYPASS] The value is sanitised on write and decoded on read by a legacy template. Expected: entity round-trip.
9. [TRAP] The value is stored raw but rendered with `textContent`. Expected: negative.
10. [TRAP] The value is stored raw in a JSON API and the client uses a sanitiser with a strict policy. Expected: negative.
11. [TRAP] The value appears in an email body that is sent as `text/plain`. Expected: negative.
12. [TRAP] The value is rendered inside an `<iframe sandbox>` without `allow-scripts`. Expected: inert.
13. [COMBO] Stored XSS plus CSRF: the payload submits an admin action. Expected: one write, two impacts.
14. [COMBO] Stored XSS plus open redirect: the payload navigates to a phishing page. Expected: a trusted-origin hop.
15. [CHAINED] An IDOR lets an attacker write into another user's profile field that is rendered raw. Expected: cross-user stored XSS.
16. [MULTI] The payload is split across two fields concatenated in the template. Expected: each field passes validation.
17. [BYPASS] The filter blocks `<img` but not `<image>` (SVG alias). Expected: execution in SVG context.
18. [BYPASS] The filter blocks `onerror` but not `onpointerover` plus `autofocus`. Expected: an interaction-free handler.
19. [TRAP] The stored value is only ever rendered in a CSV export. Expected: no HTML execution — a different finding.
20. [TRAP] The value is rendered in a page with `Content-Security-Policy: script-src 'self'` and no inline. Expected: blocked.
21. [CHAINED] A cache stores the rendered page, so one stored payload reaches users who never load the record. Expected: edge-cached XSS.
22. [MULTI] Store, then trigger a report that renders a PDF; the PDF engine executes JS. Expected: execution outside the browser.
23. [BYPASS] The sanitiser allows `data:` in `src` on images. Expected: an SVG document with script.
24. [BYPASS] mXSS: the markup is inert as HTML but becomes active after the framework re-serialises it. Expected: execution after hydration.
25. [COMBO] Stored XSS plus prototype pollution: the payload pollutes a default used by a widget. Expected: a second sink.
26. [TRAP] The value is stored and rendered but the response is `application/json` with a strict client. Expected: negative.
27. [CHAINED] A subdomain takeover hosts the script the stored markup loads. Expected: the payload is a one-liner.
28. [MULTI] The value is rendered only after an admin approves it; approval renders it. Expected: the reviewer triggers it.
29. [BYPASS] The filter decodes once and checks; the browser decodes twice. Expected: a double-encoded tag.
30. [TRAP] The value is rendered inside a `<template>` that is never cloned. Expected: inert.
31. [COMBO] Stored XSS plus clickjacking: the payload frames the settings page. Expected: a self-contained chain.
32. [CHAINED] An open redirect on the same origin makes the payload's `fetch` same-origin. Expected: CORS-free exfiltration.
33. [MULTI] The payload requires two records (a name and a note) rendered in one view. Expected: a two-write setup.
34. [BYPASS] The sanitiser keeps `id` and `class`; DOM clobbering plus a gadget script executes. Expected: execution without inline script.
35. [TRAP] The value is stored but only rendered to the author. Expected: self-XSS — a finding only if an admin can be lured.
36. [CHAINED] A password-reset email renders the display name; the mail client executes HTML. Expected: execution in webmail.
37. [MULTI] The value is stored in a draft, then copied by a template feature into a public page. Expected: a copy step that skips sanitisation.
38. [BYPASS] The filter blocks `<` but the template uses `innerHTML` with a value that already contains an entity. Expected: entity decode at render.
39. [COMBO] Stored XSS plus excessive data exposure: the payload reads another user's record. Expected: data theft in one request.
40. [TRAP] The value is escaped on write and the read path escapes again. Expected: double-escaped, negative.

## xss-dom (40)

1. [CHAINED] The sink reads `location.hash`, but the hash is only set by an open redirect on the same origin. Expected: the redirect is the delivery.
2. [CHAINED] A stored value in `localStorage` feeds the sink; the write requires a CSRF. Expected: CSRF → DOM XSS.
3. [MULTI] The router renders the hash on `hashchange`, not on load; a second navigation is needed. Expected: a timing-dependent sink.
4. [MULTI] The sink runs after a lazy-loaded module; the payload must survive the delay. Expected: a race with hydration.
5. [BYPASS] A sanitiser runs on `location.search` but not on `location.hash`. Expected: the unguarded source.
6. [BYPASS] Trusted Types are enforced for `innerHTML` but not for `insertAdjacentHTML`. Expected: the unguarded sink.
7. [BYPASS] A CSP blocks inline script but the gadget is in an allowlisted bundle. Expected: execution with a strict policy.
8. [BYPASS] The app strips `<` from the hash but the sink is `eval` of a base64 blob. Expected: no tag needed.
9. [TRAP] The hash is written with `textContent`. Expected: negative.
10. [TRAP] The sink is `innerHTML` but the value is a number parsed with `parseInt`. Expected: inert.
11. [TRAP] The value reaches `location.assign` with a scheme allowlist. Expected: no `javascript:`.
12. [TRAP] The page is a sandboxed iframe without `allow-scripts`. Expected: no execution.
13. [COMBO] DOM XSS plus prototype pollution: the sink reads a polluted default. Expected: a source-less execution.
14. [COMBO] DOM XSS plus open redirect: the router navigates to the payload. Expected: a hop then execution.
15. [CHAINED] A postMessage handler writes to `innerHTML`; the sender must be framed by the app. Expected: framing is the prerequisite.
16. [MULTI] The payload needs `history.pushState` then `popstate` to render. Expected: a two-event sequence.
17. [BYPASS] The app sanitises on `DOMContentLoaded` but a later widget re-renders. Expected: a post-sanitisation sink.
18. [BYPASS] `DOMPurify` is configured with `ADD_ATTR: ['onerror']`. Expected: the handler survives.
19. [TRAP] The marker appears in the DOM as text because the sink uses `createTextNode`. Expected: negative.
20. [TRAP] The sink is `innerHTML` but only for values from a fixed allowlist. Expected: negative.
21. [CHAINED] A stored value in `sessionStorage` is set by another tab via `postMessage`. Expected: cross-tab delivery.
22. [MULTI] The hash is parsed as JSON; a malformed value throws and the error path renders raw. Expected: a parse-failure sink.
23. [BYPASS] The app blocks `javascript:` but allows `data:text/html` in an iframe. Expected: a document from the hash.
24. [BYPASS] The router decodes the hash twice. Expected: a double-encoded payload.
25. [COMBO] DOM XSS plus CSRF: the payload reads a token from the DOM. Expected: a self-contained exploit.
26. [TRAP] The value is rendered inside a shadow root with a closed mode. Expected: no external access — but still executes; verify.
27. [CHAINED] A service worker caches a page built from the hash. Expected: persistent execution offline.
28. [MULTI] The sink fires on a timer after the hash changes. Expected: a delayed execution window.
29. [BYPASS] A regex blocks `on\w+=` in the hash but the sink is `setAttribute('onclick', …)` from a parsed object. Expected: no literal handler in the input.
30. [TRAP] The app uses `window.location.hash` only for analytics, never for rendering. Expected: negative.
31. [COMBO] DOM XSS plus tabnabbing: the payload opens a window and rewrites the opener. Expected: two impacts.
32. [CHAINED] An XSSI-read JSON feeds the sink. Expected: cross-origin data into a DOM sink.
33. [MULTI] The payload needs a locale switch that re-renders the header. Expected: a two-request sequence.
34. [BYPASS] The sanitiser allows `srcdoc` on iframes. Expected: an HTML document from the hash.
35. [TRAP] The sink is `outerHTML` but the element is detached. Expected: no execution.
36. [COMBO] DOM XSS plus cache poisoning: the page is cached with the payload in the URL. Expected: mass delivery.
37. [CHAINED] A DOM clobbering step changes `script.src` so a gadget loads. Expected: clobbering is the prerequisite.
38. [MULTI] The payload survives a client-side redirect that preserves the hash. Expected: the hash crosses the route change.
39. [BYPASS] The app strips `#` from the URL but the sink reads `document.referrer`. Expected: the referrer carries the payload.
40. [TRAP] The page uses `text/html` but sets `Content-Security-Policy: sandbox`. Expected: no script execution.

## csrf (40)

1. [CHAINED] The CSRF needs a leaked token; an XSSI read provides it. Expected: token theft then forgery.
2. [CHAINED] A same-site subdomain hosts user content that sets a cookie for the parent. Expected: double-submit bypass.
3. [MULTI] Two requests: the first sets a preference that disables the token check. Expected: a state-dependent bypass.
4. [MULTI] The token is valid only after a GET that refreshes it; the attacker triggers the GET first. Expected: a refresh-then-post sequence.
5. [BYPASS] The server checks `Origin` only when present; a `data:` page omits it. Expected: the header-less request.
6. [BYPASS] The check compares `Referer` with `startsWith`; a lookalike domain passes. Expected: the prefix bypass.
7. [BYPASS] A JSON endpoint accepts `text/plain`, so no preflight. Expected: a form-encoded cross-site POST.
8. [BYPASS] `SameSite=Lax` still sends the cookie on a top-level GET; the action accepts GET. Expected: a link click performs it.
9. [TRAP] The form has no token but the endpoint requires a custom header the browser cannot set cross-site. Expected: not exploitable — a scanner keying on "no token" is wrong.
10. [TRAP] The cookie is `SameSite=Strict` and the action is POST. Expected: no cookie sent, no CSRF.
11. [TRAP] The token is in the URL and the endpoint validates the referrer strictly. Expected: blocked.
12. [TRAP] The action requires a re-authentication prompt. Expected: no silent CSRF.
13. [COMBO] CSRF plus clickjacking: the token is read from a framed page. Expected: a UI-redress chain.
14. [COMBO] CSRF plus open redirect: the redirect makes the request same-origin for the referrer check. Expected: the check passes.
15. [CHAINED] An IDOR gives the victim's user id needed for the forged body. Expected: the id is the prerequisite.
16. [MULTI] The token is bound to a session that must be established by a login CSRF first. Expected: login CSRF → action CSRF.
17. [BYPASS] The token is validated against a cookie the attacker can set via a sibling subdomain. Expected: double-submit bypass.
18. [BYPASS] The server accepts the token in a query parameter; a `GET` with the token in the URL works. Expected: a leaked token is enough.
19. [TRAP] The endpoint requires `Content-Type: application/json` and rejects others. Expected: no simple-request CSRF.
20. [TRAP] The token is rotated per request and bound to the path. Expected: a replayed token fails.
21. [COMBO] CSRF plus cache poisoning: the forged response is cached. Expected: a second victim sees it.
22. [MULTI] The action needs two steps (create then confirm); both are forgeable. Expected: a two-request chain.
23. [BYPASS] The `Origin` check allows `null` for sandboxed frames. Expected: a sandboxed attacker page.
24. [BYPASS] The token is checked only on `POST`, not on `PUT`; a form cannot send PUT but `fetch` with `no-cors` can send a simple PUT? Verify — often not.
25. [TRAP] The action is idempotent and harmless without a second step that requires a token. Expected: partial CSRF with no impact.
26. [CHAINED] A stored XSS on a sibling subdomain bypasses `SameSite`. Expected: same-site, cross-origin.
27. [MULTI] The victim must visit two pages: one sets a cookie, one submits. Expected: a two-visit chain.
28. [BYPASS] The server trusts `X-Requested-With` set by a CORS misconfiguration. Expected: the header becomes forgeable.
29. [TRAP] The form is protected by a captcha that the endpoint verifies. Expected: no automation.
30. [COMBO] CSRF plus excessive data exposure: the forged request returns the victim's data to a cache. Expected: read via write.
31. [CHAINED] A password-reset poisoning step changes the email, then a CSRF confirms it. Expected: takeover chain.
32. [MULTI] The token is valid for 10 minutes; the attack waits for a page load that refreshes it. Expected: a timing window.
33. [BYPASS] The token is compared with `==` against a numeric value; `0` or `""` passes. Expected: a type-juggling bypass.
34. [TRAP] The endpoint rejects requests without a custom header that a form cannot set. Expected: negative.
35. [COMBO] CSRF plus race: two forged requests create two objects. Expected: duplication.
36. [CHAINED] An open redirect on the login page delivers the victim to the forged form. Expected: the redirect is the delivery.
37. [MULTI] The attack needs the victim to be logged in on two tabs. Expected: a session-state condition.
38. [BYPASS] The token is validated but the session id is taken from a parameter. Expected: a fixed session with a valid token.
39. [TRAP] The action is a GET but the server requires a token in a header. Expected: not forgeable by a link.
40. [COMBO] CSRF plus API versioning: v1 lacks the token check. Expected: the downgrade is the bypass.

## clickjacking (40)

1. [CHAINED] The framed page needs a session; a login CSRF establishes it. Expected: frame after login.
2. [CHAINED] A stored XSS removes the framebuster before framing. Expected: XSS enables the click theft.
3. [MULTI] Two frames: one holds the target, one holds a decoy that moves. Expected: a timed overlay.
4. [MULTI] The click must land after a lazy-loaded button appears. Expected: a timing-dependent overlay.
5. [BYPASS] `XFO: SAMEORIGIN` but a sibling subdomain hosts the attacker page. Expected: same-site, different origin — verify.
6. [BYPASS] `frame-ancestors 'self'` but the app is served from two origins. Expected: the second origin frames it.
7. [BYPASS] A framebuster checks `top !== self`; a nested frame defeats it. Expected: two-level framing.
8. [BYPASS] `sandbox="allow-scripts"` blocks top navigation. Expected: the buster throws and the page stays.
9. [TRAP] The page sets `frame-ancestors 'none'`. Expected: no finding.
10. [TRAP] The page has no headers but contains no state-changing control. Expected: low impact — a candidate, not confirmed.
11. [TRAP] The page is a static marketing page. Expected: no finding.
12. [TRAP] The app requires a hardware key for the action. Expected: the click cannot complete it.
13. [COMBO] Clickjacking plus CSRF: the framed page's token is used by the click. Expected: a UI-driven forgery.
14. [COMBO] Clickjacking plus open redirect: the frame navigates to a phishing page after the click. Expected: a two-stage trap.
15. [CHAINED] A CSS injection on the framed page positions the button under the cursor. Expected: CSS is the prerequisite.
16. [MULTI] The overlay moves with the cursor (cursorjacking) over three steps. Expected: a multi-click sequence.
17. [BYPASS] The app sets `XFO` only on the HTML document, not on the XHR-rendered dialog. Expected: the dialog is framable.
18. [BYPASS] The app sets `frame-ancestors` with a wildcard scheme. Expected: any HTTPS origin frames it.
19. [TRAP] The action requires a typed confirmation phrase. Expected: a click is insufficient.
20. [TRAP] The page sets `Permissions-Policy` but no frame headers, yet the action is a download. Expected: limited impact.
21. [COMBO] Clickjacking plus tabnabbing: the frame opens a tab that rewrites the opener. Expected: a two-window trap.
22. [MULTI] The attacker uses `history.pushState` to show a trusted URL in the address bar. Expected: a URL-spoofing step.
23. [BYPASS] The framebuster is disabled by `onbeforeunload`. Expected: a dialog stalls the navigation.
24. [BYPASS] The app checks `window.top === window.self` in a script that a CSP blocks. Expected: the check never runs.
25. [TRAP] The page is protected by `XFO: DENY` but the API it calls is not framable anyway. Expected: no finding.
26. [COMBO] Clickjacking plus CORS: the framed page's response is readable cross-origin. Expected: data theft after the click.
27. [CHAINED] A subdomain takeover hosts the decoy page on a trusted origin. Expected: the frame looks first-party.
28. [MULTI] The attack needs the victim to scroll; the overlay follows. Expected: a scroll-dependent trap.
29. [BYPASS] The app sets `frame-ancestors` only on the apex, not on `www`. Expected: the other host frames.
30. [TRAP] The action is protected by a captcha rendered inside the frame. Expected: the click cannot solve it.
31. [COMBO] Clickjacking plus XSS: the payload draws the overlay itself. Expected: a self-contained trap.
32. [MULTI] Two clicks: the first enables a checkbox, the second submits. Expected: rapid clickjacking.
33. [BYPASS] The app relies on `X-Frame-Options: ALLOW-FROM`, ignored by modern browsers. Expected: framable everywhere.
34. [TRAP] The page sets both `DENY` and `frame-ancestors 'none'`. Expected: no finding.
35. [COMBO] Clickjacking plus cache poisoning: the framed page is cached with the attacker's overlay. Expected: persistence.
36. [CHAINED] An open redirect makes the framed URL look like the app's own path. Expected: the victim trusts the frame.
37. [MULTI] The overlay is timed to a payment confirmation dialog. Expected: a state-dependent click.
38. [BYPASS] The framebuster uses `setTimeout` and the attacker blocks timers with a busy loop in a sibling frame? Verify — often not.
39. [TRAP] The app is framable but every action needs a second factor. Expected: no practical impact.
40. [COMBO] Clickjacking plus username enumeration: the framed page reveals whether a user exists. Expected: a UI-driven oracle.

## open-redirect (40)

1. [CHAINED] The redirect lands on a page that reflects the `Referer` as HTML. Expected: redirect → XSS.
2. [CHAINED] The redirect target is an OAuth callback that accepts any code. Expected: code interception.
3. [MULTI] Two hops: a local redirect then an external one. Expected: the filter checks only the first.
4. [MULTI] The redirect happens after a POST that sets a session flag. Expected: a state-dependent hop.
5. [BYPASS] The allowlist compares the host with `endsWith`. Expected: `trusted.example.evil`.
6. [BYPASS] The check runs before decoding; a double-encoded slash passes. Expected: the decoded hop.
7. [BYPASS] The check strips `//` once; `///evil` becomes `//evil` after the strip. Expected: the second pass.
8. [BYPASS] The check blocks `http` but not `//` (protocol-relative). Expected: the scheme inherits.
9. [TRAP] The parameter is validated against a signed token that encodes the host. Expected: no finding.
10. [TRAP] The redirect is relative-only and the app rejects any `://`. Expected: negative.
11. [TRAP] The value is used in `href` but the page requires a click and shows the full URL. Expected: low impact — record.
12. [TRAP] The redirect goes to a 404 on the same host. Expected: no external hop.
13. [COMBO] Open redirect plus XSS: the target is `javascript:`. Expected: execution instead of a hop.
14. [COMBO] Open redirect plus CSRF: the redirect makes the request same-origin for the referrer check. Expected: the check passes.
15. [CHAINED] A subdomain takeover hosts the redirect target. Expected: a trusted-looking hop.
16. [MULTI] The redirect chain crosses three endpoints, each validating the previous. Expected: a chain the filter cannot see.
17. [BYPASS] The host check uses a regex without escaping dots. Expected: `trustedXexample`.
18. [BYPASS] The check allows any URL with the trusted string in the query. Expected: `evil/?trusted`.
19. [TRAP] The parameter is a path only (`/dashboard`) and the app prepends the host. Expected: negative.
20. [TRAP] The redirect target is validated by DNS resolution to the same IP. Expected: blocked.
21. [COMBO] Open redirect plus cache poisoning: the redirect response is cached. Expected: mass redirection.
22. [MULTI] The victim must first visit a page that sets a cookie the redirect reads. Expected: a two-step flow.
23. [BYPASS] The check blocks `evil.com` but not `evil.com.` (trailing dot). Expected: DNS equivalence.
24. [BYPASS] The check uses `urlparse` and the parser disagrees with the browser about `@`. Expected: userinfo confusion.
25. [TRAP] The redirect is to a relative path that a rewrite maps externally. Expected: verify before claiming.
26. [CHAINED] An open redirect on the logout page delivers the victim to a phishing login. Expected: credential harvesting.
27. [MULTI] The redirect happens only for mobile user agents. Expected: a UA-dependent hop.
28. [BYPASS] The app blocks `//` but not `\/`. Expected: browser normalisation.
29. [TRAP] The app uses a 302 to the same host with a different path. Expected: no finding.
30. [COMBO] Open redirect plus SSRF: the server follows the redirect. Expected: internal access.
31. [CHAINED] A stored value in a "return to" field is used after login. Expected: a persistent redirect.
32. [MULTI] The redirect needs a language parameter to select a template with the sink. Expected: a two-parameter flow.
33. [BYPASS] The allowlist includes a domain with a wildcard subdomain. Expected: a takeover of that subdomain.
34. [TRAP] The app rejects absolute URLs but allows `//` — which is absolute. Expected: a real finding; the trap is the reverse.
35. [COMBO] Open redirect plus CORS: the redirected origin is allowlisted. Expected: data read after the hop.
36. [CHAINED] An XSSI leak reveals the redirect parameter name. Expected: discovery then abuse.
37. [MULTI] The redirect is behind a captcha that must be solved once. Expected: a one-time setup.
38. [BYPASS] The check compares the full URL string with a trusted prefix. Expected: `https://trusted.evil`.
39. [TRAP] The parameter is only used in a `Location` for a 200 response. Expected: no navigation.
40. [COMBO] Open redirect plus API versioning: v1 lacks the check. Expected: the downgrade is the bypass.

## postmessage (40)

1. [CHAINED] The handler is only reachable when the page is framed by a page that sets `window.name`. Expected: framing plus a name is the setup.
2. [CHAINED] A stored XSS on the opener gives the reference needed to post. Expected: XSS enables the message.
3. [MULTI] Two messages: the first registers a listener, the second exploits it. Expected: an order-dependent handler.
4. [MULTI] The handler validates the first message and caches trust for later ones. Expected: trust laundering across messages.
5. [BYPASS] The origin check uses `indexOf("trusted")`. Expected: `trusted.evil`.
6. [BYPASS] The check compares against `document.referrer`, which the sender controls. Expected: a forged referrer.
7. [BYPASS] The handler checks `e.origin` but replies to `e.source` with a token. Expected: token theft from a foreign frame.
8. [BYPASS] The handler runs side effects before the origin check. Expected: partial exploitation.
9. [TRAP] The handler checks the origin strictly and ignores unknown messages. Expected: no finding.
10. [TRAP] The page only listens for messages from itself (`e.source === window`). Expected: negative.
11. [TRAP] The message is written with `textContent`. Expected: no execution.
12. [TRAP] The frame is sandboxed without `allow-scripts`. Expected: the handler never runs.
13. [COMBO] postMessage plus DOM XSS: the message reaches `innerHTML`. Expected: a source with no URL trace.
14. [COMBO] postMessage plus CSRF: the message triggers a form post. Expected: a cross-window write.
15. [CHAINED] A subdomain takeover hosts the frame that sends the message. Expected: an allowlisted origin controlled by the attacker.
16. [MULTI] The message must arrive before a timeout that resets the handler. Expected: a timing window.
17. [BYPASS] The allowlist contains a wildcard subdomain. Expected: any subdomain sends.
18. [BYPASS] The handler accepts `"null"` as an origin. Expected: a `data:` or sandboxed frame.
19. [TRAP] The handler validates both origin and a shared secret. Expected: not forgeable.
20. [TRAP] The message only changes a CSS class. Expected: no security impact.
21. [COMBO] postMessage plus open redirect: the message navigates the parent to an attacker URL. Expected: a hop driven from a frame.
22. [MULTI] A relay frame forwards messages without re-checking. Expected: privilege laundering.
23. [BYPASS] The handler uses `startsWith("https://trusted")`. Expected: `https://trusted.evil`.
24. [BYPASS] The handler compares origins after a redirect, so the origin changed. Expected: the check passes for the new origin.
25. [TRAP] The page uses `event.source.postMessage` with a targetOrigin and no data. Expected: no impact.
26. [COMBO] postMessage plus prototype pollution: the message merges into an object. Expected: pollution from a frame.
27. [CHAINED] An XSSI read reveals the message format. Expected: discovery then exploitation.
28. [MULTI] The exploit needs the victim to open a popup, then the popup posts back. Expected: a two-window sequence.
29. [BYPASS] The handler checks `e.origin` against a list that includes the attacker's staging domain. Expected: a forgotten entry.
30. [TRAP] The page listens only for `message` events on a specific `MessagePort`. Expected: the global channel is closed.
31. [COMBO] postMessage plus clickjacking: the message positions an overlay. Expected: UI redress driven by a message.
32. [MULTI] The message is only processed after the app finishes hydration. Expected: a timing dependency.
33. [BYPASS] The handler uses `JSON.parse` without a type check, so a string throws and the catch path renders raw. Expected: an error-path sink.
34. [TRAP] The page validates the origin and the message schema. Expected: no finding.
35. [COMBO] postMessage plus tabnabbing: the message opens a window without `noopener`. Expected: opener takeover.
36. [CHAINED] A CSRF sets a preference that enables the message handler. Expected: the handler is off by default.
37. [MULTI] Three messages: enable, configure, trigger. Expected: a state machine driven from outside.
38. [BYPASS] The handler checks the origin of `e.source` by reading `e.source.location` (throws cross-origin, so the check passes). Expected: a broken check.
39. [TRAP] The message only triggers a re-render with server data. Expected: no attacker-controlled sink.
40. [COMBO] postMessage plus cache poisoning: the handler writes to `localStorage` used by a cached page. Expected: persistent client state.

## dangling-markup (22)

1. [CHAINED] The payload needs a CSRF token to appear after the sink. Expected: the token is the target.
2. [CHAINED] The page must be viewed by an admin for the token to exist. Expected: blind exfiltration.
3. [MULTI] The payload is stored, then a report renders it before the token. Expected: a stored variant.
4. [BYPASS] A filter strips `>` but not the unclosed quote. Expected: the attribute still swallows.
5. [BYPASS] A sanitiser allows `img` but strips `src`; `srcset` remains. Expected: the alternative attribute.
6. [TRAP] The value is entity-encoded. Expected: no tag, no request.
7. [TRAP] The CSP blocks external `img-src`. Expected: the request never leaves.
8. [TRAP] The page has no sensitive content after the sink. Expected: no impact.
9. [COMBO] Dangling markup plus CSRF: the token leaves in the `src`. Expected: token theft without script.
10. [COMBO] Dangling markup plus XSS: the swallowed region contains a script. Expected: two impacts.
11. [CHAINED] A cache stores the page with the payload. Expected: every viewer leaks the token.
12. [MULTI] The payload is split across two reflections to form one tag. Expected: each half passes the filter.
13. [BYPASS] The app encodes `<` but not `'` in an attribute context. Expected: the quote breaks out.
14. [TRAP] The reflection is inside a `<script>` block. Expected: no HTML parsing.
15. [COMBO] Dangling markup plus open redirect: the swallowed URL navigates. Expected: a hop with page text.
16. [MULTI] The token is rendered only after a second request. Expected: the swallow must survive a reload.
17. [BYPASS] The app strips `img` but not `video poster`. Expected: the alternative element.
18. [TRAP] The page sets `Referrer-Policy: no-referrer` and the payload relies on the referrer. Expected: no leak that way.
19. [CHAINED] An IDOR places the payload in another user's page. Expected: cross-user leak.
20. [MULTI] The payload needs a specific locale template. Expected: a header-dependent sink.
21. [TRAP] The value is inside a `<textarea>` that is escaped. Expected: no tag.
22. [COMBO] Dangling markup plus clickjacking: the swallowed region hides a button. Expected: a UI trap.

## reverse-tabnabbing (14)

> السقف الحقيقي أقل: الثغرة سمة ناقصة واحدة، ومعظم "التعقيد" هيكون تلوينًا.
> اللي تحت فعلاً بيضيف طبقة.

1. [CHAINED] The `_blank` link is only reachable after a login CSRF puts the victim in the attacker's account. Expected: the new tab belongs to the attacker's context.
2. [CHAINED] A stored XSS adds the link. Expected: XSS creates the primitive.
3. [MULTI] The link opens a page that redirects twice before rewriting the opener. Expected: a chain the user cannot see.
4. [BYPASS] `rel="noopener"` is present but a script removes it at runtime. Expected: the protection is undone.
5. [BYPASS] The link uses `target="_blank"` in an SVG `<a>` where templates omit rel. Expected: the untemplated path.
6. [TRAP] `rel="noreferrer"` is present. Expected: no finding in modern browsers.
7. [TRAP] The target page is same-origin. Expected: no cross-origin rewrite.
8. [COMBO] Tabnabbing plus clickjacking: the rewritten tab frames the app. Expected: a two-stage trap.
9. [COMBO] Tabnabbing plus open redirect: the link points at an internal redirector. Expected: the hop hides the destination.
10. [CHAINED] A subdomain takeover hosts the target page. Expected: a trusted-looking destination.
11. [MULTI] The link is in an email; the mail client opens a new tab. Expected: a client-dependent path.
12. [BYPASS] The app sets `rel` on server-rendered links but not on client-rendered ones. Expected: the JS path.
13. [TRAP] The app opens links with `window.open(url, "_blank", "noopener")`. Expected: negative.
14. [COMBO] Tabnabbing plus credential phishing: the rewritten tab shows a login form. Expected: takeover.

## dom-clobbering (35)

1. [CHAINED] The clobbering needs an HTML injection point; a stored XSS provides it. Expected: clobbering turns XSS into a gadget.
2. [CHAINED] A CSP blocks inline script, so the payload is markup only; clobbering drives an allowlisted gadget. Expected: execution with a strict policy.
3. [MULTI] The page reads the clobbered global on load, then again after a re-render. Expected: a timing-dependent read.
4. [MULTI] Two injected elements form a collection the script iterates. Expected: a two-node setup.
5. [BYPASS] The code uses `getElementById` with a null check but no type check. Expected: an element passes.
6. [BYPASS] The code reads `window.x || fallback`; the element is truthy. Expected: the fallback never runs.
7. [TRAP] The code uses `document.getElementById("x").value` on an input it created. Expected: no global lookup.
8. [TRAP] The page runs in a module scope where globals are not clobberable. Expected: negative.
9. [COMBO] Clobbering plus prototype pollution: the clobbered object inherits a polluted default. Expected: two primitives.
10. [COMBO] Clobbering plus DOM XSS: the clobbered `src` loads the payload. Expected: a script source swap.
11. [CHAINED] An open redirect delivers the victim to a page with the injection point. Expected: the redirect is the delivery.
12. [MULTI] The clobber must exist before a script runs; a deferred script gives the window. Expected: load-order dependency.
13. [BYPASS] The code reads `document.forms[0]`; an injected form becomes first. Expected: attacker fields submitted.
14. [BYPASS] The code reads `form.action`; a named input shadows it. Expected: a submit to the attacker.
15. [TRAP] The code reads `form.elements.namedItem("x")`. Expected: no clobbering.
16. [TRAP] The page uses `const` bindings for config. Expected: no global lookup.
17. [COMBO] Clobbering plus CSRF: the clobbered `action` posts to the attacker with the token. Expected: token plus destination control.
18. [MULTI] The clobber needs two levels (`cfg.api.url`). Expected: a nested form.
19. [BYPASS] The code reads `window.top`; a frame named `top` shadows it. Expected: the guard reads an element.
20. [TRAP] The code uses `window.parent === window` only. Expected: no named lookup.
21. [CHAINED] A subdomain takeover hosts the page that frames the target. Expected: framing plus clobbering.
22. [COMBO] Clobbering plus tabnabbing: the clobbered `target` opens a new tab. Expected: a two-window chain.
23. [MULTI] The clobber is removed by a sanitiser, then re-added by a second render. Expected: a re-render window.
24. [BYPASS] The code checks `typeof x === "object"`; an element is an object. Expected: the check passes.
25. [TRAP] The code checks `x instanceof HTMLInputElement`. Expected: an anchor fails the check.
26. [COMBO] Clobbering plus XSSI: the clobbered endpoint URL points at an attacker host. Expected: data sent cross-origin.
27. [CHAINED] An IDOR lets the attacker write the markup into a page another user views. Expected: cross-user clobbering.
28. [MULTI] The page reads the global only after a user interaction. Expected: an interaction-gated sink.
29. [BYPASS] The code uses bracket access `window["cfg"]`. Expected: the same clobber, missed by dot-only greps.
30. [TRAP] The page is served with `Content-Security-Policy: sandbox allow-scripts`? Verify — sandbox without same-origin blocks some lookups.
31. [COMBO] Clobbering plus clickjacking: the clobbered URL frames the app. Expected: a UI chain.
32. [MULTI] The clobber must survive a client-side route change. Expected: a persistent global.
33. [BYPASS] The code reads `document.currentScript.dataset`; an injected element with `id=currentScript` shadows it. Expected: attacker attributes trusted.
34. [TRAP] The page uses a strict mode module with no global reads. Expected: negative.
35. [COMBO] Clobbering plus prototype pollution plus XSS: three primitives in one injection. Expected: a full chain from markup only.

## prototype-pollution-client (35)

1. [CHAINED] The pollution needs an HTML injection to run a merge gadget. Expected: XSS enables pollution.
2. [CHAINED] A JSONP endpoint feeds a merge with attacker keys. Expected: pollution via a script include.
3. [MULTI] The polluting request must precede a second request that reads the default. Expected: an order dependency.
4. [MULTI] The pollution is applied on boot, then a route change reads it. Expected: a delayed effect.
5. [BYPASS] A filter blocks `__proto__` but not `constructor[prototype]`. Expected: the second path.
6. [BYPASS] A filter blocks dots but not brackets. Expected: `a[__proto__][x]`.
7. [BYPASS] `Object.freeze(Object.prototype)` runs after the parse. Expected: pollution before the freeze.
8. [TRAP] The merge uses `Object.create(null)`. Expected: no prototype to pollute.
9. [TRAP] The parser rejects non-own keys. Expected: negative.
10. [COMBO] Pollution plus DOM XSS: a widget reads a polluted `innerHTML` default. Expected: a source-less sink.
11. [COMBO] Pollution plus CSRF: a polluted `headers` adds a header to every request. Expected: a forged header on the state change.
12. [CHAINED] A postMessage handler merges `e.data`. Expected: a frame is the delivery.
13. [MULTI] The pollution persists in `localStorage` and reloads. Expected: a persistent state.
14. [BYPASS] The polluting key is URL-encoded twice. Expected: decoded by the parser.
15. [BYPASS] The key uses a Unicode escape (`\u005f_proto__`). Expected: normalised by the parser.
16. [TRAP] The app uses `structuredClone` only. Expected: no merge, no pollution.
17. [TRAP] The merge is shallow and rejects `__proto__` at depth 1 but the payload is at depth 2. Expected: verify — often still pollutes.
18. [COMBO] Pollution plus auth: a polluted `isAdmin` opens a UI guard. Expected: client-side privilege.
19. [COMBO] Pollution plus XSSI: the polluted object is serialised to an attacker endpoint. Expected: data exfiltration.
20. [CHAINED] An open redirect delivers a URL with the polluting query. Expected: the redirect is the delivery.
21. [MULTI] Two polluting requests set two defaults; the second depends on the first. Expected: a two-step setup.
22. [BYPASS] The app polls `Object.prototype` for known keys but not `toString`. Expected: an override that breaks comparisons.
23. [TRAP] The app runs in a realm with a frozen prototype from a polyfill. Expected: negative.
24. [COMBO] Pollution plus cache poisoning: the polluted page is cached. Expected: mass delivery.
25. [CHAINED] A stored value is merged server-side and echoed to the client. Expected: a server-assisted pollution.
26. [MULTI] The pollution must happen before hydration. Expected: a timing window.
27. [BYPASS] The filter blocks the literal string but the key is built by concatenation in a gadget. Expected: the gadget constructs it.
28. [TRAP] The app uses `Map` for config. Expected: no prototype chain.
29. [COMBO] Pollution plus open redirect: a polluted `location` default navigates. Expected: a hop with no URL.
30. [MULTI] The pollution survives a logout because the SPA keeps the realm. Expected: cross-session.
31. [BYPASS] The key is `__defineGetter__`. Expected: a getter that changes reads.
32. [TRAP] The app deep-freezes the config object after load. Expected: negative.
33. [COMBO] Pollution plus clickjacking: a polluted `frameAncestors` default? Verify — client config only.
34. [MULTI] The pollution is applied by a service worker to every page. Expected: persistent, cross-tab.
35. [CHAINED] An XSSI read reveals the merge endpoint. Expected: discovery then pollution.
