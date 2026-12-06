# Capability gate map (catalog pattern → `UDJAT_CAPABILITIES` module)

**Last verified: 2026-12-06.** This is the operator-facing bridge between the
catalog names in `app/data/research_sources.yaml` and the exact module names
accepted by `UDJAT_CAPABILITIES`.

The collector implementation is
`app/collectors/capabilities.py`; the modules are the files in
`app/capabilities/`. The catalog is the source of the pattern names, and
`app/capabilities/*.py` is the source of `NAME`, `ANONYMOUS` and `NEEDS_PEER`.
When one of those changes, update this file in the same change.

## Counts and scope

- **35 implemented catalog entries** map to **31 capability modules**.
- **33 unique pattern names**: `client-side-path-traversal` and
  `web-cache-deception` each appear in two catalog source sections, so the
  entries count is 35 while the unique-name count is 33.
- Three additional YAML entries point at
  `app/capabilities/llm_surface_probe.py` but have `status: dossier`:
  `ai-and-llm-security`, `prompt-injection` and
  `model-context-inspector-unauth`. They are **not** part of the 35 implemented
  entries and are not listed below.
- `UDJAT_CAPABILITIES=on` is broader than this table: it selects every module
  returned by `app/capabilities/__init__.py::available()`, not only the 31
  catalog-mapped modules. Use explicit module names when you need only one.

## How selection works

`app/collectors/capabilities.py` reads the environment of the process running
the scan (the dashboard server or the CLI), not a project setting.

| Value of `UDJAT_CAPABILITIES` | Effect |
|---|---|
| unset, empty, `0`, `off`, `no`, `false` | capability collector returns `[]`; no module is imported and no capability request is sent |
| `1`, `on`, `all`, `yes`, `true` | select all modules returned by `available()` |
| comma-separated names, e.g. `bola_object_read,robots_disclosure_probe` | select exactly those modules; names are lowercased and split on commas |

Module names are **snake_case** (`bola_object_read`), never the catalog's
hyphenated name (`bola-object-read`).

After selection, the collector applies two session filters:

1. **No owner session** (`owner_headers` empty): keep only
   `unauth_object_read` and modules with `ANONYMOUS = True`.
2. **Owner but no peer session** (`peer_headers` empty): drop modules with
   `NEEDS_PEER = True`, except the three `_ALWAYS` modules
   (`unauth_object_read`, `coupon_sqli`, `jwt_alg_none`).

In this document **anonymous** means the module is selected without an owner
session. **owner** means the collector selects it only when a host-bound owner
session exists; it is a collector policy, not a claim that the probe could
never work anonymously in isolation.

Other environment variables used by the same collector:

| Variable | Meaning |
|---|---|
| `UDJAT_CAPABILITY_PROFILE` | path to a `capabilities.json`; without it the collector uses the first matching `labs/*/capabilities.json` |
| `UDJAT_CAPABILITY_BASE_URL` | override the target origin |
| `UDJAT_CAPABILITY_STATE=allow` | allow state-changing modules (accepts `1`, `on`, `allow`, `yes`, `true`) |
| `UDJAT_CAPABILITY_CRITICAL=allow` | allow critical/identity claims where a module checks it |
| `UDJAT_CAPABILITY_MAX_REQUESTS` | per-run request cap, default `80` |
| `UDJAT_SSRF_CALLBACK` | callback URL placed in `objects.callback_url` for OAST/SSRF modules |

`UDJAT_CAPABILITY_STATE=allow` does not bypass the shared mutation gate. A
module that sends `PUT`/`POST` still needs the normal mutation policy to allow
that request.

## The 35 implemented entries / 31 modules

`Session` is the collector's selection class. `Extra preconditions` are what
the module itself needs in addition to the environment value; a missing
precondition normally produces `blocked` or `dossier`, not a fabricated
finding.

| Catalog pattern (entry) | `UDJAT_CAPABILITIES` value | Session | Extra preconditions |
|---|---|---|---|
| `client-side-path-traversal` (first entry) | `client_side_path_traversal_probe` | anonymous | a page/script that references same-origin assets; optional `profile.routes.cspt` |
| `client-side-path-traversal` (second entry) | `client_side_path_traversal_probe` | anonymous | same module and behavior; this is a duplicate catalog entry, not a second module |
| `web-cache-deception` (first entry) | `cache_deception_probe` | owner | `profile.routes.cache_deception` or `authenticated_cache`, or a discovered account/profile GET route; `UDJAT_CAPABILITY_STATE=allow`, otherwise a dossier; GET only |
| `web-cache-deception` (second entry) | `cache_deception_probe` | owner | same module and behavior; duplicate catalog entry |
| `saml-signature-wrapping` | `saml_wrap_probe` | owner | `profile.objects.saml_response` (base64); offline review, sends no request |
| `websocket-origin-cswsh` | `websocket_origin_probe` | owner | `profile.routes.websocket` or a discovered WebSocket route |
| `csp-nonce-reuse` | `csp_nonce_reuse_probe` | owner | `profile.routes.csp_nonce` or `/`; the page must carry a CSP header with a nonce |
| `path-relative-stylesheet-import` | `prssi_probe` | owner | `profile.routes.prssi` (a `.css` path) or a discovered stylesheet route |
| `trace-method-and-xst` | `trace_method_probe` | owner | `profile.routes.trace` or `/`; sends `TRACE` |
| `cookie-prefix-rules` | `cookie_prefix_probe` | owner | `profile.routes.cookie_prefix` or `/`; reads `Set-Cookie` attributes, never values |
| `unicode-codepoint-truncation` | `unicode_overflow_probe` | owner | `profile.routes.unicode_overflow` or a discovered GET route with a query parameter |
| `path-normalization-auth-bypass` | `path_normalization_bypass` | owner | `profile.routes.path_bypass` or a discovered protected admin/internal/staff route |
| `api-schema-exposure` | `api_schema_exposure_probe` | anonymous | fixed schema/OpenAPI paths; no session required |
| `swagger-openapi-surface` | `api_schema_exposure_probe` | anonymous | same module; fixed Swagger/OpenAPI paths |
| `debug-and-management-surface` | `debug_surface_probe` | owner | fixed debug/management paths; selected only with an owner session |
| `h2c-smuggling` | `h2c_smuggling_probe` | owner | `profile.routes.h2c` or a discovered protected route |
| `idor-object-enumeration` | `object_existence_oracle_probe` | anonymous | `profile.routes.object` or a discovered object-shaped GET route, plus a known object id/object value |
| `bola-object-read` | `bola_object_read` | owner + peer | `profile.routes.bola_object` or an object route with exactly one identifier placeholder; `profile.objects.vehicle` or a stored object id; `NEEDS_PEER = True` |
| `php-stream-wrapper-read` | `lfi_wrapper_probe` | anonymous | `profile.routes.lfi` or a discovered GET route with a file-shaped parameter |
| `firebase-open-rules` | `firebase_rules_probe` | anonymous | a Firebase host or `settings.firebase_url` |
| `orm-query-parser` | `orm_injection_probe` | anonymous | a discovered GET route with a query parameter |
| `orm-leak` | `orm_injection_probe` | anonymous | same module; ORM error/leak behavior on a parameter |
| `robots-disclosure` | `robots_disclosure_probe` | anonymous | base origin; reads `/robots.txt` |
| `email-header-injection` | `email_header_injection_probe` | anonymous | a GET route with a mail/to/from/email-shaped parameter |
| `security-headers` | `security_headers_probe` | anonymous | an HTML base response |
| `comment-disclosure` | `comment_disclosure_probe` | anonymous | an HTML base response |
| `oidc-discovery` | `oidc_discovery_probe` | anonymous | base origin; reads the OpenID Connect discovery document |
| `url-secret` | `url_secret_probe` | anonymous | base page links containing credential-shaped query parameters |
| `a2a-agent-card` | `a2a_agent_card_probe` | anonymous | base origin; reads the A2A agent card |
| `http-methods-surface` | `http_methods_surface_probe` | owner | `profile.routes.methods` or `/`; sends `OPTIONS` |
| `idor-and-mass-assignment` | `mass_assignment_probe` | owner | `profile.routes.object` and a declared object id; `UDJAT_CAPABILITY_STATE=allow`; the `PUT` must pass the mutation gate; the module records the original values for restoration |
| `encoding-transformations` | `unicode_normalization_probe` | owner | `profile.routes.unicode_normalization` or a discovered GET route with a query parameter |
| `external-variable-modification` | `xxe_entity_probe` | owner | `profile.routes.xxe`; a POST XML route |
| `tabnabbing` | `tabnabbing_probe` | owner | `profile.routes.tabnabbing` or the base URL |
| `css-injection` | `css_injection_probe` | anonymous | `profile.routes.css` or a discovered GET route with a query parameter |

## Other implemented catalog entries (not capability modules)

These 10 complete the 45 runtime entries from the 52 implemented rows. They do
**not** use `UDJAT_CAPABILITIES`.

| Catalog pattern | Implementation | Default scan behavior |
|---|---|---|
| `url-validation-bypass` | `app/active_web.py` | runs in `active_web_safe` (default) |
| `cors-origin-matrix` | `app/active_web.py` | runs in `active_web_safe` (default) |
| `recon-and-attack-surface` | `app/collectors/port_scan.py` | runs in the default plan |
| `jquery-extend-prototype-pollution` | `app/collectors/js_analysis.py` | runs in the default plan; produces a `js_sink` inventory, not exploitability |
| `api-security-top-10` | `app/authz_matrix.py` / `app/collectors/authz_matrix.py` | collector is in the default plan, but does nothing without an owner and peer session |
| `nuclei-template-detection` | `app/collectors/nuclei_scan.py` | opt-in collector, not in `DEFAULT_ORDER` |
| `http-request-smuggling-and-desync` | `app/desync.py` | check/playbook; requires approval and the confirm/digest flow |
| `ssti-engine-table` | `app/checks.py` | check/playbook; requires approval |
| `prototype-pollution` | `app/browser/detectors/prototype_pollution.py` | browser layer; not part of the default scan |
| `headless-browser` | `app/browser/` | browser layer; not part of the default scan |

The remaining 7 implemented rows have no runtime module:
`wstg-categories`, `juice-shop-lab`, `cve-and-poc-mapping`,
`local-searchsploit-sync`, `cve-cvss-cpe-feed`, `incremental-lastmod` and
`cisa-kev-cross-reference`.

## Maintenance checks

Run these from the repository root; they are read-only:

```bash
# Every implemented mapping to the capability package
grep -n 'mapping: app/capabilities/' app/data/research_sources.yaml

# The module's own selection constants
grep -nE '^(NAME|ANONYMOUS|NEEDS_PEER)' app/capabilities/<module>.py

# The collector's selection and session filters
grep -nE 'MODE_ENV|_ALWAYS|_enabled|_selected|_anonymous|_needs_peer|owner_headers|peer_headers' app/collectors/capabilities.py
```

`grep -c 'mapping: app/capabilities/'` currently returns 38: 35 implemented plus
the three dossier entries for `llm_surface_probe.py`.
