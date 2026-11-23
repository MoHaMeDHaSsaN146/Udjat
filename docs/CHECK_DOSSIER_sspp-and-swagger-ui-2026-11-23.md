# Dossier — server-side prototype pollution, Swagger UI definition loading, cookie tossing

Three classes that a writeup review surfaced and that are **not** automated.
Each one is manual by design: the confirming step mutates shared state, needs a
second origin, or needs a browser.  Each has a read-only precursor that the
scanner already runs.

---

## 1. Server-side prototype pollution (Node.js / Express)

**Why not automated.** The published non-destructive confirmation pollutes a
behavioural option that the framework reads at runtime and observes the HTTP
effect.  `Object.prototype` is shared by every request the process serves, so
the "harmless" signal is a process-global state change:

| Polluted property | Observable proof | Blast radius |
|---|---|---|
| `status` | every response becomes that status | **DoS** until restart |
| `parameterLimit` | query parameters are dropped | breaks request parsing |
| `json spaces` | JSON responses gain padding | cosmetic, still global |
| `exposedHeaders` | a CORS header appears | low, still global |
| `allowDots` / `ignoreQueryPrefix` | query parsing changes | subtle, global |

None of these may be sent by an automated scan.  The rule the project already
follows — a state change is a dossier, not a probe — applies here without an
exception.

**Read-only precursor in code.** `api_schema_exposure_probe` gives the target
list (JSON endpoints), `parser_type_confusion_probe` gives the parser surface,
and `debug_surface_probe` finds a development build, which is where a merge
sink usually lives.

**Manual procedure (lab only, restart afterwards).**

1. Pick a JSON endpoint that merges or echoes the body (a settings, search or
   profile route).  Record the baseline response for a normal body.
2. Send `{"__proto__":{"json spaces":" "}}` and then a normal request that
   returns JSON.  Padding in the second response is the signal.
3. Repeat with `exposedHeaders` if the app sets CORS headers.
4. **Never** send `status`, `parameterLimit`, `NODE_OPTIONS`, `argv0`,
   `shell`, `client` or `escapeFunction`: those are the DoS and RCE gadgets.
5. Restart the process after the test and record the restart in the report.

**Evidence to keep.** The two requests, the two responses, the exact property
name, and the restart timestamp.  A screenshot of the padded JSON is enough;
the exploit chain is out of scope.

---

## 2. Swagger UI remote definition and Markdown DOM XSS

**Why not automated.** It needs (a) an attacker-controlled OpenAPI document on
a second origin that allows the target origin, and (b) a browser.  Sending a
`?url=` to a live target would make the target fetch a document we host — a
request the operator has to authorise, and a stored artifact on the target if
the UI caches it.

**Read-only precursor in code.** `api_schema_exposure_probe` confirms the UI
and the definition are served; the version fingerprint of the bundle decides
whether the two known issues are even in range (query-string config was
enabled by default up to 4.1.2; the Markdown path depends on the bundled
sanitiser version).

**Manual procedure (lab only).**

1. Serve a minimal definition from a second local origin whose CORS policy
   allows the lab origin.
2. Load `/swagger-ui/index.html?url=<that document>` and watch the second
   origin's access log.  A request proves the UI fetched a foreign document.
3. Put a canary in `info.description` and check whether it renders as markup.
   If it renders as text, the sanitiser held; record that and stop.
4. Do not send credentials to a "Try it out" endpoint of a foreign document.

**Evidence to keep.** The access-log line on the second origin, the rendered
canary, and the bundle version string.

---

## 3. CSRF bypass via domain confusion (cookie tossing)

**Why not automated.** It needs a second origin that can set a cookie for the
target's parent domain, plus a browser that will send both cookies.  A scanner
cannot create that condition on a live target, and attempting to set cookies
for a parent domain from a subdomain is itself a state change.

**Read-only precursor in code.** The cookie-attribute checks
(`tls_hygiene_probe` / the transport-hygiene check) report `Domain`,
`SameSite`, `Secure` and the `__Host-` prefix; `remember_token_probe` covers
the reversible-token half.

**Manual procedure (lab with `a.lab.test` and `b.lab.test`).**

1. Log in on `a.lab.test` and record the session cookie's `Domain` attribute.
2. From `b.lab.test`, set a cookie with the same name and `Domain=lab.test`.
3. Reload `a.lab.test` and observe which value the server used.  The server
   reading the shadowed cookie is the finding.
4. Record the exact `Set-Cookie` from both origins and the server's choice.

**Evidence to keep.** Both `Set-Cookie` headers, the request `Cookie` header,
and the identity the server resolved.

---

## Status

| Class | Automated | Reason |
|---|---|---|
| Server-side prototype pollution | no | process-global mutation / DoS |
| Swagger UI `?url=` + Markdown XSS | no | second origin + browser + foreign fetch |
| Cookie tossing / domain confusion | no | needs a parent-domain cookie from a second origin |

Revisit only if a lab harness can provide the second origin and the restart
guarantee; until then the manual recipes above are the deliverable.
