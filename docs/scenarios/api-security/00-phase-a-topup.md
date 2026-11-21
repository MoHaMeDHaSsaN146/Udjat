# Phase A — api-security top-ups

## api-versioning-abuse (26-40)

26. **Version in a custom header (`X-API-Version`).** Signal: the header selects an old shape. Expected: the weaker surface.
27. **Version in a media type (`Accept: application/vnd.x.v1+json`).** Signal: the content negotiation picks v1. Expected: the same.
28. **Version as a query suffix (`?v=1`).** Signal: the parameter is honoured. Expected: the same.
29. **Version in a cookie.** Signal: the cookie downgrades. Expected: the same, harder to see.
30. **Version alias `latest` pointing at an old build.** Signal: the response differs from the current version. Expected: a stale surface.
31. **Unknown version falling back to the oldest.** Signal: `v99` returns v1 behaviour. Expected: an accidental downgrade.
32. **Version prefix on the host (`v1.api.example`).** Signal: the host resolves. Expected: an unmaintained deployment.
33. **Beta version reachable.** Signal: 200 on `/v4-beta`. Expected: unreleased surface with weaker controls.
34. **Internal version reachable (`/internal/v1`).** Signal: 200. Expected: staff endpoints.
35. **Old version skipping authorization.** Signal: another user's object is returned. Expected: BOLA.
36. **Old version skipping input validation.** Signal: a payload rejected by v3 is accepted. Expected: injection.
37. **Old version with verbose errors.** Signal: stack traces. Expected: internals.
38. **Old version accepting Basic auth.** Signal: the scheme works. Expected: credential replay.
39. **Version path with a double slash.** `/v1//admin` bypasses a rule keyed on `/v1/admin`. Signal: 200. Expected: access-control bypass.
40. **Negative control.** Only the current version routed; old ones return 410. Signal: a retirement response. Expected: no finding.

## excessive-data-exposure (31-40)

31. **List endpoint returning soft-deleted rows.** Signal: `deleted_at` set but present. Expected: data the user thought was gone.
32. **Search with an empty query returning all rows.** Signal: a full page. Expected: a dump.
33. **Export endpoint without scoping.** Signal: rows beyond the user. Expected: a full export.
34. **Debug flag adding internal fields.** Signal: extra keys with `?debug=1`. Expected: internals.
35. **Legacy serializer returning more fields.** Signal: the v1 shape. Expected: exposure through an old client.
36. **Error object echoing the full entity.** Signal: the record in the error body. Expected: exposure on failure.
37. **Relationship expansion (`?expand=all`).** Signal: invoices inside an order. Expected: financial data.
38. **Autocomplete returning emails for a prefix.** Signal: enumeration. Expected: user harvesting.
39. **ETag/Last-Modified revealing others' activity.** Signal: timestamps move without the caller's action. Expected: inference.
40. **Negative control.** A strict serializer allowlist and per-object scoping. Signal: only documented fields. Expected: no finding.

## graphql (36-40)

36. **Directive-based query shaping to bypass an allowlist.** Signal: `@include` changes the query hash. Expected: arbitrary queries under a persisted-query check.
37. **Subscription without an auth check.** Signal: events for other users. Expected: real-time leak.
38. **Federation `_service` query returning internal SDL.** Signal: the subgraph SDL. Expected: internal types.
39. **Deprecated admin field still resolving.** Signal: data returned. Expected: forgotten surface.
40. **Negative control.** Introspection off, suggestions off, depth/cost limits, field-level auth. Signal: errors without data. Expected: no finding.

## grpc (21-40)

21. **Reflection on a health service.** Signal: the health service list. Expected: discovery of the deployment.
22. **Health check leaking version.** Signal: a version string. Expected: CVE targeting.
23. **Method without an auth interceptor.** Signal: a valid response. Expected: unauthenticated access.
24. **Metadata header trusted (`x-user-id`).** Signal: a forged value works. Expected: identity spoofing.
25. **Message size limit absent.** Signal: a huge message accepted. Expected: memory exhaustion.
26. **Recursive message depth bomb.** Signal: CPU spike. Expected: DoS.
27. **Unbounded repeated field.** Signal: memory exhaustion. Expected: DoS.
28. **Client-streaming without limits.** Signal: the server keeps reading. Expected: exhaustion.
29. **Server-streaming returning all tenants' events.** Signal: other tenants' data. Expected: leak.
30. **Deadline not enforced.** Signal: the call never returns. Expected: worker exhaustion.
31. **Deadline not propagated downstream.** Signal: orphaned work. Expected: exhaustion.
32. **Error details with a stack trace.** Signal: a detailed the RPC status-detail message. Expected: internals.
33. **gRPC-Web proxy with `ACAO: *`.** Signal: the CORS header. Expected: cross-origin calls with cookies.
34. **gRPC-Web without CSRF protection.** Signal: a simple POST accepted. Expected: CSRF.
35. **h2c exposed.** Signal: prior-knowledge h2c works. Expected: cleartext traffic and smuggling surface.
36. **h2c upgrade confusing a proxy.** Signal: the backend sees a different request. Expected: desync.
37. **Trailing metadata leak.** Signal: `grpc-status-details-bin` with data. Expected: internals.
38. **Reflection of internal types.** Signal: admin-only fields in the descriptor. Expected: schema exposure.
39. **Cancellation not handled.** Signal: work continues after cancel. Expected: resource waste and side effects.
40. **Negative control.** Reflection off, interceptor on every method, limits set, generic errors. Signal: `PermissionDenied` without data. Expected: no finding.

## reflected-file-download (21-40)

21. **Filename from a path segment.** `/download/report.bat`. Signal: the segment becomes the name. Expected: a runnable file.
22. **Filename without quotes broken by a space.** Signal: a second parameter injected. Expected: control of the name and type.
23. **Extension from a parameter.** `?ext=bat`. Signal: the name ends `.bat`. Expected: a runnable file.
24. **JSON body becoming the file.** Signal: the content is attacker-shaped. Expected: a script that runs on open.
25. **Leading `=` for CSV.** Signal: a formula in the first cell. Expected: spreadsheet execution.
26. **Leading `@` for DDE.** Signal: `@SUM(...)` in a cell. Expected: DDE in older Excel.
27. **`.hta` download.** Signal: the extension. Expected: execution with full privileges.
28. **`.ps1` with a download cradle.** Signal: the body. Expected: execution.
29. **`.sh` with `curl|sh`.** Signal: the body. Expected: execution if run.
30. **`.svg` download rendered as a document.** Signal: inline disposition. Expected: XSS in the file origin.
31. **`.pdf` with an open action.** Signal: `/OpenAction`. Expected: execution in a permissive viewer.
32. **Double extension.** `report.pdf.exe`. Signal: Windows hides the middle. Expected: the user runs it.
33. **RTL override in the name.** `report\u202Eexe.pdf`. Signal: the displayed name is reversed. Expected: a disguised executable.
34. **CRLF in the filename.** Signal: a second header. Expected: header injection.
35. **Filename reflected on the download page.** Signal: a tag executes. Expected: reflected XSS.
36. **Filename stored and listed.** Signal: stored XSS in the list.
37. **Content-Type from a parameter.** Signal: `?type=text/html`. Expected: the browser renders the body.
38. **Attachment vs inline controlled by a parameter.** Signal: `?inline=1`. Expected: HTML rendered on the origin.
39. **Filename with a leading dot.** `.bashrc` downloaded. Signal: the name. Expected: overwriting a dotfile if the user moves it.
40. **Negative control.** Server-generated name and fixed type. Signal: the parameter never reaches the header. Expected: no finding.

## xssi (21-40)

21. **Bare array with tokens.** Signal: token fields in the JSON. Expected: direct theft.
22. **JSONP with a callback whitelist.** Signal: only known names accepted. Expected: a fixed wrapper — a candidate, not arbitrary code.
23. **JSONP with a dot-path callback.** Signal: `a.b.c` accepted. Expected: calling a deep function with the data.
24. **Angular-style callback name accepted.** Signal: `angular.callbacks._0`. Expected: interaction with an Angular global.
25. **`text/html` content type on JSON.** Signal: the type. Expected: execution as a script.
26. **`Content-Disposition: inline` on JSON.** Signal: the header. Expected: render/execute.
27. **Array with `__proto__` keys.** Signal: pollution on assignment. Expected: client-side prototype pollution.
28. **CSRF token in the JSON.** Signal: a token field. Expected: token theft then forgery.
29. **Email addresses in the array.** Signal: PII. Expected: enumeration.
30. **Error responses as bare JSON.** Signal: a 401 body without a prefix. Expected: a login-state oracle.
31. **Authenticated JSONP.** Signal: cookies sent on script include. Expected: cross-site reads of private data.
32. **`SameSite=Lax` on the JSON cookie.** Signal: the cookie is not sent on subresource include. Expected: no finding — record the mitigation.
33. **Cacheable JSON without `Vary: Cookie`.** Signal: a shared cache stores it. Expected: cross-user leakage.
34. **JSON with a `while(1);` prefix.** Signal: the prefix. Expected: no finding — the classic defence.
35. **JSON with `)]}'` prefix.** Signal: the prefix. Expected: no finding.
36. **JSONP over HTTPS only, attacker on HTTP.** Signal: mixed content blocked. Expected: no finding — record the condition.
37. **Callback name with a hyphen.** Signal: `callback=my-fn` — invalid JS, so the wrapper is inert. Expected: no finding; a scanner that only checks "wrapped" is wrong.
38. **Callback reflected but escaped.** Signal: `callback=alert(1)` becomes `alert\u00281\u0029`. Expected: no execution — verify.
39. **JSONP on a POST endpoint.** Signal: a script cannot POST. Expected: no finding — the transport matters.
40. **Negative control.** A prefix, `nosniff`, no JSONP, `Vary: Cookie`. Signal: inclusion fails. Expected: no finding.
