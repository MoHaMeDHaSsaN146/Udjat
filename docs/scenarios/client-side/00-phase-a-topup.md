# Phase A — client-side top-ups

> الأرقام تكمل تسلسل كل ملف أصلي. نفس الصيغة: الموقف · الإشارة · النتيجة.

## clickjacking (31-40)

31. **Frame the file-preview page.** A document viewer renders user files. Signal: no headers on `/preview/*`. Expected: a framed file that looks like the app's own viewer.
32. **Frame the "connect integration" step.** OAuth app install runs inside a frame. Signal: no headers on the connect route. Expected: one click installs the attacker's integration.
33. **Frame the "export data" dialog.** Signal: no headers on the export route. Expected: a bulk export triggered by one click.
34. **Frame the "change plan" page.** Signal: no headers on billing routes. Expected: an upgrade or downgrade the user never chose.
35. **Frame the "add recovery email" form.** Signal: no headers on account recovery. Expected: an attacker-controlled recovery address.
36. **Frame the API-key reveal page.** Signal: no headers on the key page. Expected: a click reveals and copies the key into an attacker-read field.
37. **Frame with `allow="clipboard-write"`.** The overlay copies a value. Signal: the iframe permission. Expected: clipboard poisoning.
38. **Frame inside a `srcdoc` iframe.** The outer frame is sandboxed; the inner page is the target. Signal: nesting hides the origin. Expected: the same click theft with a different container.
39. **Frame a page that sets `XFO` only on the HTML, not on XHR-driven dialogs.** Signal: the dialog markup has no headers. Expected: the dialog is framable even when the page is not.
40. **Negative control.** `frame-ancestors 'self'` on every route plus a framebuster. Signal: a foreign frame is refused and the buster fires. Expected: no finding.

## csrf (36-40)

36. **Token validated but not rotated after use.** Signal: the same token works for a second action. Expected: a leaked token is reusable.
37. **Token in a hidden field, endpoint also accepts it in a header.** Signal: the header path skips validation. Expected: a cross-site request sets the header via a simple request? No — but a same-site XSS does.
38. **Double-submit cookie without `SameSite`.** Signal: the cookie is sent cross-site. Expected: the attacker sets both the cookie and the body value.
39. **CSRF on a JSON API that reads the body regardless of `Content-Type`.** Signal: `text/plain` accepted. Expected: a form-encoded body performs the action with no preflight.
40. **Negative control.** Per-request token bound to the session, `SameSite=Lax`, and origin checked. Signal: a cross-site POST is rejected with a clear error. Expected: no finding.

## dangling-markup (26-40)

26. **Swallow with `<object data=`.** Signal: the following markup becomes the data URL. Expected: a request with page text.
27. **Swallow with `<embed src=`.** Same shape, different element. Signal: the embed request. Expected: the same.
28. **Swallow with `<input formaction=`.** A later form submit posts to the canary. Signal: the attribute captures the URL. Expected: form data exfiltration on submit.
29. **Swallow with `<button form=`.** Signal: the button binds to a form the attacker created. Expected: a submit the user did not intend.
30. **Swallow inside a `<table>` cell.** `<td background='//canary?`. Signal: legacy attribute parsed. Expected: the request.
31. **Swallow inside `<marquee>`.** Legacy element still parsed. Signal: the tag starts and never closes. Expected: the same.
32. **Swallow inside `<noscript>`.** The parser treats content as text. Signal: the payload is inert until scripting is off. Expected: a text-swallow variant.
33. **Swallow inside a `<template>`.** Content is inert but parsed. Signal: the template content holds the following nodes. Expected: a stored variant that activates when cloned.
34. **Swallow with a `<base>` inside SVG `foreignObject`.** Signal: the base applies to the whole document. Expected: every relative URL re-points.
35. **Swallow of a hidden input in a second form.** Signal: the token is consumed by the unclosed attribute. Expected: the token leaks on the next request.
36. **Swallow with an unclosed `<a href='//canary?` around a CSRF token link.** Signal: the token becomes part of the href. Expected: leak when the link is prefetched.
37. **Swallow with `<img srcset=`.** Multiple candidate URLs; the rest of the page becomes a candidate. Signal: `srcset` parsed. Expected: a request with a long URL.
38. **Swallow with `<source src=` inside `<video>`.** Signal: the source element consumes the rest. Expected: the request.
39. **Swallow of a JSON blob rendered in a `<script type="application/json">`.** Signal: the closing tag is missing. Expected: the JSON becomes script text and the following markup is swallowed.
40. **Negative control.** The value is encoded and the CSP blocks external `img-src`. Signal: no tag, no request. Expected: no finding.

## dom-clobbering (23-40)

23. **Clobber `document.forms[0]`.** An injected form becomes the first form. Signal: the script reads attacker fields. Expected: a submit with attacker values.
24. **Clobber `document.links`.** Injected anchors join the collection. Signal: the script picks the attacker link. Expected: navigation to the attacker.
25. **Clobber `document.images`.** Same with images. Signal: the loader reads the attacker image. Expected: a request.
26. **Clobber `document.scripts`.** An injected script element joins the list. Signal: the loader reads its `src`. Expected: a bundle from the attacker.
27. **Clobber `window.parent`.** Not clobberable directly, but a named frame can shadow. Signal: the reference resolves to a frame. Expected: message routing to the wrong frame.
28. **Clobber `window.top`.** Same idea with a frame named `top`. Signal: the reference is an element. Expected: a guard reading `top` gets an object.
29. **Clobber `document.cookie` via a named element.** Signal: the read returns an element. Expected: the cookie check fails open.
30. **Clobber `localStorage`.** A global named `localStorage`. Signal: the read is an element. Expected: storage logic breaks into a permissive branch.
31. **Clobber `JSON`.** A global `JSON` element shadows the built-in in a non-module script. Signal: `JSON.parse` throws. Expected: the error path skips validation.
32. **Clobber `Object`.** A global `Object`. Signal: `Object.keys` throws. Expected: a merge skips filtering.
33. **Clobber `fetch`.** A global `fetch` element. Signal: the call throws. Expected: a fallback path with no auth header.
34. **Clobber `Promise`.** Signal: the constructor is not a function. Expected: an async guard never resolves, so the action proceeds.
35. **Clobber with an `id` containing a dash.** `id="api-base"` shadows `window["api-base"]` only via bracket access. Signal: the script uses bracket access. Expected: the same.
36. **Clobber a form's `method`.** `<input name=method value=post>`. Signal: `form.method` is the input. Expected: the submission verb changes.
37. **Clobber a form's `enctype`.** Signal: the input shadows it. Expected: a multipart post where JSON was expected.
38. **Clobber `document.title`.** An element with `name=title`. Signal: the assignment goes to the element. Expected: the title-based check reads the wrong value.
39. **Two-level clobber through a form.** `<form id=cfg><input name=api><input name=token>`. Signal: `cfg.api` and `cfg.token` resolve. Expected: deep config injection.
40. **Negative control.** The code uses `getElementById` with a type check and a null guard. Signal: the injected element is rejected. Expected: no finding.

## open-redirect (38-40)

38. **Redirect to a `blob:` URL.** Signal: the scheme is accepted. Expected: content from an attacker-controlled blob origin.
39. **Redirect with a port-only change.** `https://trusted:8443`. Signal: the host check passes, the port differs. Expected: a service the attacker controls on another port.
40. **Negative control.** Only relative paths and exact allowlisted hosts are accepted; a foreign host returns 400. Signal: the rejection. Expected: no finding.

## postmessage (31-40)

31. **Handler trusts `e.data` when it is a stringified JSON.** Signal: a string payload is parsed and applied. Expected: a bypass of the object-only check.
32. **Handler accepts messages from `file://` origins.** Signal: `origin === "null"` is allowed. Expected: a local file frames the page.
33. **Handler validates only the first message.** Signal: a second message skips the check. Expected: a state bypass.
34. **Handler uses `e.source` to reply with a token.** Signal: the reply goes to any window. Expected: token theft.
35. **Handler forwards messages to a nested frame.** Signal: the relay has no check. Expected: privilege laundering through a trusted frame.
36. **Handler writes `e.data` into `document.title`.** Signal: the title changes. Expected: a later widget reads it into `innerHTML`.
37. **Handler triggers `history.pushState` with message data.** Signal: the URL changes to an attacker path. Expected: router-based XSS or redirect.
38. **Handler registers a message listener twice.** Signal: one message produces two actions. Expected: double state change.
39. **Handler checks `e.origin` with a trailing slash.** `https://trusted/` never matches, so the check fails open on some branches. Signal: the branch taken. Expected: an unchecked path.
40. **Negative control.** `if (e.origin !== "https://trusted") return;` and a `targetOrigin` on every reply. Signal: foreign messages are ignored. Expected: no finding.

## prototype-pollution-client (26-40)

26. **Pollution via a URL-encoded bracket path.** `?a%5B__proto__%5D%5Bx%5D=1`. Signal: the parser decodes then merges. Expected: pollution after a double decode.
27. **Pollution via a form body.** A form-encoded body merged into defaults. Signal: `__proto__` in the body. Expected: pollution from a POST.
28. **Pollution via a multipart field name.** Signal: the field name is `__proto__[x]`. Expected: the same.
29. **Pollution via a GraphQL variables object.** Signal: a `__proto__` key in variables reaches a merge. Expected: pollution through an API.
30. **Pollution via a cookie JSON blob.** Signal: the cookie is parsed and merged. Expected: persistent pollution.
31. **Pollution via `Object.assign` with a `constructor` key.** Signal: `constructor.prototype` is walked. Expected: pollution on engines that block `__proto__`.
32. **Pollution of `Array.prototype`.** Signal: every array gains a property. Expected: loops over arrays misbehave, sometimes skipping a check.
33. **Pollution of `String.prototype`.** Signal: `String(x)` changes. Expected: filter bypass.
34. **Pollution of `Function.prototype`.** Signal: every function gains a property. Expected: a guard reading `fn.allowed` sees true.
35. **Pollution that survives `JSON.parse`.** A reviver merges. Signal: the reviver walks `__proto__`. Expected: pollution during parse.
36. **Pollution via `structuredClone` polyfill.** Signal: the polyfill copies keys without filtering. Expected: pollution in older browsers.
37. **Pollution that changes `toString` on a config object.** Signal: a comparison uses string coercion. Expected: an auth check passes.
38. **Pollution that sets `headers`.** Signal: every request gains a header. Expected: header injection into all calls.
39. **Pollution that sets `withCredentials`.** Signal: a cross-origin request now sends cookies. Expected: CORS data theft.
40. **Negative control.** A merge that rejects `__proto__`, `constructor`, `prototype` at every depth, plus `Object.freeze(Object.prototype)`. Signal: no property appears. Expected: no finding.

## reverse-tabnabbing (21-40)

21. **Link in a chat message.** User content renders links with `_blank`. Signal: no rel on user links. Expected: a user tabnabs another.
22. **Link in a notification email.** Signal: no rel in the mail source. Expected: the app tab is replaced when the mail link opens.
23. **Link in a PDF annotation.** Signal: the annotation opens a new window. Expected: the opener is exposed if the viewer shares it.
24. **Link inside an iframe widget.** Signal: the widget's links use `_blank` without rel. Expected: the widget's opener is the app.
25. **`window.open` with `noopener` in features but a fallback call without it.** Signal: the fallback path. Expected: the fallback leaks the opener.
26. **`window.open` with `target=_blank` in a form.** Signal: a form target. Expected: the result page rewrites the opener.
27. **Link built by JS from an API field.** Signal: the anchor is created without rel. Expected: a data-driven tabnabbing.
28. **Link with `rel="noreferrer"` only.** Signal: noreferrer implies noopener. Expected: no finding — verify the browser matrix.
29. **Link with `rel="noopener"` only.** Signal: explicit. Expected: no finding.
30. **Link with `rel="external"`.** Signal: no noopener. Expected: finding on older browsers.
31. **Link with `target="_blank"` in a table cell generated by a template.** Signal: the template omits rel. Expected: the same, missed by greps on components.
32. **Link to an uploaded HTML file.** Signal: `_blank` plus a user-controlled document. Expected: the document's script rewrites the opener.
33. **Link to a redirector.** Signal: the internal redirector forwards externally. Expected: the final page gets the opener.
34. **Link in an error page.** Signal: a "contact support" link with `_blank`. Expected: the error page is replaced.
35. **Link in a print view.** Signal: the print template omits rel. Expected: a less-watched surface.
36. **Link in an admin banner.** Signal: `_blank` without rel on a staff page. Expected: staff session exposure.
37. **Link inside an SVG `<a target=_blank>`.** Signal: SVG anchors honour target. Expected: the same.
38. **Link with `target` set via `data-target` and JS.** Signal: the JS sets target but not rel. Expected: the same.
39. **Link with `rel` overwritten by a script.** Signal: a script sets `a.rel = ""`. Expected: the protection is removed at runtime.
40. **Negative control.** Every `_blank` link carries `noopener noreferrer`, including generated ones. Signal: consistent rel. Expected: no finding.

## xss-dom (38-40)

38. **Hash → `document.write` in a legacy ad slot.** Signal: the marker becomes markup before the app boots. Expected: execution.
39. **Hash → `innerHTML` inside a shadow root.** Signal: the marker lands in the shadow DOM. Expected: execution in the same origin.
40. **Negative control.** All sinks use `textContent` and the router encodes parameters. Signal: the marker appears as text. Expected: no finding.
