# توزيع الكود وأماكن التعديل

هذا الملف مولّد من الكود. لا تعدّل الأقسام المولّدة يدويًا.

| المهمة | نقطة البداية |
|---|---|
| Scope والـredirects | app/scope.py |
| تشغيل متوازٍ وخطة الفحص | app/scan.py، app/runtime.py |
| دمج النتائج وإزالة التكرار | app/normalize.py، app/db.py، app/collectors/crawler.py |
| الواجهة والـAPI | app/web.py، templates/ |
| تأكيد الاختبارات | app/checks.py |
| Playbooks | app/playbook_engine.py، playbooks/ |
| Fuzzer | app/fuzzer/runner.py، app/fuzzer/words.py |
| مقارنة الفحوصات | app/diff.py |
| CVEs والتنبيهات | app/watchlist/ |
| AI وMCP | app/chat.py، app/llm.py، app/tools.py، app/mcp_server.py |
| Encoder اليدوي والفك أثناء الفحص | app/encoder.py، templates/encoder.html |
| التوثيق والاختبارات | scripts/update_docs.py، tests/ |

## ملفات Python

- `app/__init__.py` — Udjat — recon-focused pentest automation framework (Phase 1: core, no web UI).
- `app/__main__.py` — Allows `python -m app` from the repo root.
- `app/_restart_worker.py` — One-shot restart worker: sleeps briefly, launches the new server, exits.
- `app/account_setup.py` — Operator-authorized account provisioning: exactly one signup POST.
- `app/accounts.py` — Per-project test accounts, bound to one target each.
- `app/active_web.py` — Bounded active web detection — findings, not just recon.
- `app/active_web_config.py` — Per-check control for the bounded active_web detection families.
- `app/adapters.py` — Adapter contracts (Phase 17 decision 6): bounded probes, pinned snapshots,
- `app/advanced.py` — Reviewed advanced-check jobs, project-local audit and unique execution events.
- `app/ai_control.py` — Project-bound AI actions: validated tools, durable audit, asynchronous existing runners.
- `app/api_specs.py` — API schema import (decision 17.9): OpenAPI, GraphQL introspection, .well-known.
- `app/auth_stage.py` — General authenticated-request stage for collectors.
- `app/authcrawl.py` — Authenticated crawling and role-diff (decision 17.8).
- `app/authlogin.py` — Operator-supplied authenticated testing: one login POST, then a session.
- `app/authz.py` — Bounded, operator-described authorization matrix with canary evidence.
- `app/authz_matrix.py` — Read-only GET authorization matrix over discovered routes.
- `app/auto_checks.py` — Scan-time automatic checks, explicitly allowlisted per project.
- `app/body_formats_broad.py` — Body formats for the broad single-step batch (2026-10-27).
- `app/browser/__init__.py` — Headless-browser verification layer (Playwright).
- `app/browser/__main__.py` — بدون وصف على مستوى الملف
- `app/browser/cli.py` — Command line entry point for the headless-browser verifier.
- `app/browser/config.py` — One file of behaviour for the headless-browser verifier.
- `app/browser/detectors/__init__.py` — Detector registry.  Adding a detector means adding one module and one entry.
- `app/browser/detectors/base.py` — Detector contract: sources, sinks, probe, verify.
- `app/browser/detectors/csti.py` — Client-side template injection.
- `app/browser/detectors/dom_clobbering.py` — DOM clobbering: markup injection that shadows a named global.
- `app/browser/detectors/dom_data_manipulation.py` — DOM data manipulation: a URL value written into the DOM by page script.
- `app/browser/detectors/dom_manipulation.py` — DOM link/data manipulation.
- `app/browser/detectors/dom_redirect.py` — DOM/open redirect.
- `app/browser/detectors/dom_xss.py` — DOM XSS: the canary must *execute*, not merely appear in the markup.
- `app/browser/detectors/js_versions.py` — FX3 — JavaScript library inventory + local CVE range check.
- `app/browser/detectors/link_manipulation.py` — Link manipulation: page script builds a link from attacker-controlled data.
- `app/browser/detectors/postmessage.py` — postMessage: a listener that accepts a foreign origin and executes its data.
- `app/browser/detectors/prototype_pollution.py` — Client-side prototype pollution.
- `app/browser/detectors/reflected_xss.py` — Reflected XSS: the *server* echoed the payload and the browser ran it.
- `app/browser/discovery.py` — Managed, target-agnostic navigation for browser discovery.
- `app/browser/guard.py` — Network guard: the only place that decides whether a request may leave.
- `app/browser/instrumentation.py` — Instrumentation: hooks that turn a browser side effect into evidence.
- `app/browser/manager.py` — Browser lifecycle + one isolated observation.
- `app/browser/recorder.py` — Bounded request recorder for browser discovery.
- `app/browser/report.py` — Serialise one verification run: JSON for machines, Markdown for review.
- `app/browser/runner.py` — Run detectors over candidates and enforce the confirmation rule.
- `app/browser/session.py` — Host-locked auth headers for the browser verifier.
- `app/budget.py` — Cross-process host token buckets and auditable adaptive cooldowns.
- `app/budget_http.py` — Enforce the shared budget on every urllib HTTP exchange including redirects.
- `app/budget_io.py` — Conservative raw transport boundary until per-message adapters exist.
- `app/capabilities/__init__.py` — Generic capability modules and their runner.
- `app/capabilities/_bypass.py` — Shared two-request confirmation for read-only access-control bypasses.
- `app/capabilities/_crossdomain.py` — One verdict for a cross-domain policy, shared by both entry points.
- `app/capabilities/_pricing.py` — Resolve a product price from the target before using the profile fallback.
- `app/capabilities/_query.py` — Locate a GET route and one query parameter for input-shape probes.
- `app/capabilities/a2a_agent_card_probe.py` — Does the host publish an Agent2Agent (A2A) agent card?
- `app/capabilities/account_lockout_scope_probe.py` — Is the account lockout tied to the account, or only to the caller's address?
- `app/capabilities/admin_bfla.py` — Admin route BFLA: is an admin-looking route reachable by a restricted user?
- `app/capabilities/api_schema_exposure_probe.py` — An API schema served to an anonymous caller.
- `app/capabilities/api_version_rollback.py` — Older API versions of a protected route are still served.
- `app/capabilities/authenticated_cache_probe.py` — Is an authenticated page storable by a shared cache?
- `app/capabilities/autocomplete_probe.py` — A password field the browser is allowed to remember and autofill.
- `app/capabilities/backup_file_probe.py` — Is a build or database backup served from the web root?
- `app/capabilities/balance_inflation.py` — Balance inflation: does an order update accept a client quantity before a refund?
- `app/capabilities/base.py` — Shared, transport-injectable context for capability modules.
- `app/capabilities/bola_object_read.py` — BOLA object read: replay one object URL with an owner and a peer session.
- `app/capabilities/bola_query_read.py` — BOLA query read: replay an id-named object lookup with a peer session.
- `app/capabilities/browser_client_probe.py` — Client-side classes that only a browser can prove.
- `app/capabilities/bucket_listing_probe.py` — An object store that answers a listing request.
- `app/capabilities/cache_deception_probe.py` — Does a private page become cacheable when a static suffix is appended?
- `app/capabilities/client_side_path_traversal_probe.py` — Does a served script build a request path from a location value?
- `app/capabilities/command_echo_probe.py` — A harmless echo proves command reachability when stderr is discarded.
- `app/capabilities/command_injection_probe.py` — Does a parameter reach a shell?  Ask it for a syntax error, not for output.
- `app/capabilities/comment_disclosure_probe.py` — HTML comments left in production name internals the page never shows.
- `app/capabilities/config_disclosure_probe.py` — Is a configuration document served without a session?
- `app/capabilities/cookie_prefix_probe.py` — Do the ``__Host-`` and ``__Secure-`` cookie prefixes survive the rules?
- `app/capabilities/cors_misconfig_probe.py` — Does the response let an arbitrary origin read it with the caller's cookies?
- `app/capabilities/coupon_sqli.py` — Coupon SQL injection: does one quote turn a clean rejection into a DB error?
- `app/capabilities/credential_stuffing_probe.py` — Is the failed-login counter shared across usernames and source addresses?
- `app/capabilities/crlf_reflection_probe.py` — Does an encoded CRLF in one parameter reach the response header block?
- `app/capabilities/crossdomain_policy_probe.py` — Capability wrapper over the shared cross-domain policy probe.
- `app/capabilities/csp_execution_probe.py` — Does the page's CSP stop a same-origin script from executing?
- `app/capabilities/csp_nonce_reuse_probe.py` — Is the CSP nonce the same in two independent responses?
- `app/capabilities/csp_weakness_probe.py` — Does the page's Content-Security-Policy actually stop script injection?
- `app/capabilities/csrf_execution_probe.py` — Does a state-changing request from another origin actually succeed?
- `app/capabilities/csrf_form_surface_probe.py` — Do the page's state-changing forms carry a token at all?
- `app/capabilities/css_injection_probe.py` — CSS injection: does a parameter reach a style context unescaped?
- `app/capabilities/csv_injection_probe.py` — A spreadsheet export that keeps a formula at the start of a cell.
- `app/capabilities/cypher_injection_probe.py` — A parameter reaches a Neo4j Cypher query and the parser answers.
- `app/capabilities/dangling_markup_probe.py` — Markup that opens a tag and never closes it, so the page is swallowed.
- `app/capabilities/debug_surface_probe.py` — Operational surfaces that should never answer on the public listener.
- `app/capabilities/default_credentials_probe.py` — Does the login accept one of the operator's declared default pairs?
- `app/capabilities/directory_listing_probe.py` — A directory whose contents are listed instead of denied.
- `app/capabilities/document_render_probe.py` — Does a field that ends up in a generated document interpret markup?
- `app/capabilities/dotenv_exposure_probe.py` — A `.env` file served as static text discloses the application's secrets.
- `app/capabilities/email_header_injection_probe.py` — An email parameter that accepts a newline reaches the message headers.
- `app/capabilities/esi_marker_probe.py` — Is an ESI marker inside a word processed by the edge?
- `app/capabilities/etag_inode_probe.py` — An Apache ETag of the form "inode-size-mtime" leaks the filesystem.
- `app/capabilities/excessive_data.py` — Excessive data exposure: does a peer object response carry PII?
- `app/capabilities/feature_flag_bypass_probe.py` — Can the client pick which feature flags are on?
- `app/capabilities/firebase_rules_probe.py` — A Firebase Realtime Database that answers without a token has open rules.
- `app/capabilities/format_string_probe.py` — Does a printf-style conversion reach a C format function unchanged?
- `app/capabilities/frame_protection_probe.py` — Can another site put this page in a frame?
- `app/capabilities/graphql_alias_probe.py` — Does one GraphQL request evaluate the same field under three aliases?
- `app/capabilities/graphql_batching_probe.py` — Does the GraphQL endpoint execute an array of operations in one request?
- `app/capabilities/graphql_depth_probe.py` — GraphQL depth: does the server cap a recursive selection?
- `app/capabilities/graphql_introspection_probe.py` — Does a GraphQL endpoint answer the introspection query?
- `app/capabilities/graphql_object_read_probe.py` — GraphQL object read: the same node fetched by its owner and by a peer.
- `app/capabilities/graphql_suggestion_probe.py` — Does a GraphQL endpoint leak schema names through field suggestions?
- `app/capabilities/grpc_reflection_probe.py` — gRPC server reflection: the service catalogue answered without auth.
- `app/capabilities/h2c_smuggling_probe.py` — Does the edge forward an h2c upgrade to a backend it would otherwise deny?
- `app/capabilities/host_header_probe.py` — Is an attacker-chosen host reflected into a link the page hands out?
- `app/capabilities/http_methods_surface_probe.py` — Does a plain route advertise write or WebDAV methods?
- `app/capabilities/internal_property_read.py` — Internal property exposure: does an object response carry server-only fields?
- `app/capabilities/internal_property_update.py` — Internal property update: is a server-only field writable through the object PUT?
- `app/capabilities/jquery_extend_pp_probe.py` — Does the page's jQuery deep-merge write Object.prototype?
- `app/capabilities/jsonp_probe.py` — A JSON endpoint that wraps its response in a caller-chosen function name.
- `app/capabilities/jwt_alg_none.py` — JWT alg=none: does the service accept an unsigned token with a claimed subject?
- `app/capabilities/jwt_claims_probe.py` — Review the claims of a captured JWT without touching its signature.
- `app/capabilities/ldap_injection_probe.py` — Does a filter character reach an LDAP parser instead of being matched literally?
- `app/capabilities/lfi_wrapper_probe.py` — A file parameter that accepts a PHP stream wrapper reads the app's source.
- `app/capabilities/llm_surface_probe.py` — LLM surface: is the model catalogue readable without credentials?
- `app/capabilities/log_injection_probe.py` — Does a value the application logs reappear, verbatim, in its log view?
- `app/capabilities/mass_assignment_probe.py` — Are privileged fields on an object writable straight from the request body?
- `app/capabilities/method_access_bypass_probe.py` — Does a page guarded on GET answer a different method with its content?
- `app/capabilities/method_override_probe.py` — Does a header decide the method instead of the request line?
- `app/capabilities/method_tampering_bypass.py` — Method-based access-control bypass on a protected route.
- `app/capabilities/mfa_step_skip_probe.py` — Is a route that should need the second factor reachable with the first one?
- `app/capabilities/mfa_trust_header_probe.py` — Does a trusted-proxy header carry a pre-OTP session past the second factor?
- `app/capabilities/middleware_subrequest_bypass.py` — Middleware auth bypass through an internal request header.
- `app/capabilities/mixed_content_probe.py` — An HTTPS page that pulls a script or posts a form over plain HTTP.
- `app/capabilities/negative_quantity_probe.py` — A negative quantity accepted by a quote, lowering the total.
- `app/capabilities/nosql_operator_probe.py` — Does a NoSQL operator in one query parameter widen the result set?
- `app/capabilities/numeric_bounds_probe.py` — Numbers outside the declared range, on a read-only endpoint.
- `app/capabilities/oauth_redirect_probe.py` — Does the authorization endpoint redirect to a redirect_uri we chose?
- `app/capabilities/oauth_request_review_probe.py` — Does a captured authorization request drop the parameters that bind it?
- `app/capabilities/oauth_state_probe.py` — Find the authorization request a page publishes and review its bindings.
- `app/capabilities/object_existence_oracle_probe.py` — Does an object endpoint answer "exists" and "does not exist" differently?
- `app/capabilities/oidc_discovery_probe.py` — The OpenID discovery document advertises the identity provider's surface.
- `app/capabilities/open_redirect_probe.py` — Does a redirect parameter carry an attacker-chosen host?
- `app/capabilities/orm_injection_probe.py` — A parameter reaches an ORM query language (HQL/JPQL), not just SQL.
- `app/capabilities/otp_reset_flow.py` — OTP reset flow: is the one-time code disclosed by the reset response?
- `app/capabilities/padding_oracle_probe.py` — Does a decrypting endpoint answer a flipped byte differently from garbage?
- `app/capabilities/parameter_pollution_probe.py` — HTTP parameter pollution, read from the response the application returns.
- `app/capabilities/parser_type_confusion_probe.py` — Does one object identifier survive several numeric parser forms?
- `app/capabilities/password_reset_host_probe.py` — Is the password-reset link built from a caller-supplied host?
- `app/capabilities/path_normalization_bypass.py` — Path-normalization auth bypass on a protected route.
- `app/capabilities/payment_link_probe.py` — A payment link that authorizes by possession alone.
- `app/capabilities/privilege_parameter_probe.py` — Client-supplied privilege flags on a protected GET route.
- `app/capabilities/prssi_probe.py` — Does a stylesheet import another sheet by a path relative to itself?
- `app/capabilities/referer_bypass.py` — Referer-based access control: a protected route that trusts the Referer.
- `app/capabilities/reflected_file_download_probe.py` — A download whose filename is taken from the request, extension included.
- `app/capabilities/reflection_probe.py` — Does a parameter come back as markup instead of text?
- `app/capabilities/refund_without_return.py` — Refund without return: can an order be marked returned and refunded directly?
- `app/capabilities/remember_token_probe.py` — A "remember me" token that can be read back into an identity.
- `app/capabilities/response_header_override_probe.py` — Does a URL parameter rewrite the response headers of a static asset?
- `app/capabilities/response_splitting_probe.py` — Does a CRLF payload write a second status line into one response?
- `app/capabilities/robots_disclosure_probe.py` — robots.txt and sitemap.xml name the paths the owner wanted unlisted.
- `app/capabilities/rounding_probe.py` — Rounding: does a fractional quantity truncate the total in the buyer's favour?
- `app/capabilities/rsql_injection_probe.py` — A filter operator that is evaluated by the query language, not by the app.
- `app/capabilities/saml_metadata_probe.py` — Does a SAML federation metadata document waive response signing?
- `app/capabilities/saml_response_probe.py` — Does a captured SAML assertion waive the checks a federation relies on?
- `app/capabilities/saml_wrap_probe.py` — SAML signature wrapping: does the signed assertion match the used one?
- `app/capabilities/secondary_object_reference.py` — Secondary feature accepts another user's object reference.
- `app/capabilities/secret_pattern_probe.py` — Does a served page carry a credential-shaped string?
- `app/capabilities/security_headers_probe.py` — An HTML page without XCTO/CSP/Referrer-Policy trusts the browser too much.
- `app/capabilities/serialized_blob_probe.py` — Does the application hand back a serialized object blob?
- `app/capabilities/service_worker_import_probe.py` — Does a service worker pull code from an origin the site does not control?
- `app/capabilities/session_fixation_probe.py` — Does the session identifier survive a successful login unchanged?
- `app/capabilities/session_path_segment_probe.py` — Is a session token carried in the path actually validated?
- `app/capabilities/source_map_probe.py` — Do the shipped scripts reference a readable source map?
- `app/capabilities/sri_probe.py` — Third-party scripts without Subresource Integrity can change under you.
- `app/capabilities/sse_stream_probe.py` — A server-sent event stream the page subscribes to is readable without a session.
- `app/capabilities/ssi_injection_probe.py` — Server-side includes: does a directive in user input get evaluated?
- `app/capabilities/ssrf_url_fetch.py` — SSRF URL fetch: does a URL-accepting field make the server fetch our canary?
- `app/capabilities/ssti_probe.py` — Does a parameter reach a server-side template engine?
- `app/capabilities/static_alias_traversal_probe.py` — Does a static prefix escape its directory through an nginx/Apache alias?
- `app/capabilities/tabnabbing_probe.py` — A link that opens a new tab and hands it a reference to this page.
- `app/capabilities/text_interpolation_probe.py` — Commons Text / Commons Configuration interpolate `${prefix:name}` lookups.
- `app/capabilities/tls_hygiene_probe.py` — Does the endpoint negotiate an obsolete TLS version or an untrusted certificate?
- `app/capabilities/token_randomness_probe.py` — Are the tokens the application hands out distinguishable from a counter?
- `app/capabilities/trace_method_probe.py` — Does the server answer TRACE and echo the request back?
- `app/capabilities/traversal_read_probe.py` — Does a file parameter climb out of its directory and read a public file?
- `app/capabilities/trusted_header_bypass.py` — Trusted-header auth bypass on a protected route.
- `app/capabilities/unauth_object_read.py` — Unauthenticated object read: replay object routes with no Authorization.
- `app/capabilities/unicode_normalization_probe.py` — Does the application fold a value into a different form after reading it?
- `app/capabilities/unicode_overflow_probe.py` — Does the application truncate a Unicode codepoint into a single byte?
- `app/capabilities/url_secret_probe.py` — Links on the page carry a token in the query string.
- `app/capabilities/username_enum_probe.py` — Username enumeration by response differential.
- `app/capabilities/uuid_insecurity_probe.py` — Identifiers that carry a timestamp, so the next one can be guessed.
- `app/capabilities/vcs_exposure_probe.py` — Version-control metadata and deployment artifacts served by the web root.
- `app/capabilities/verbose_error_probe.py` — Does a malformed request buy the caller a stack trace?
- `app/capabilities/weak_password_policy_probe.py` — Does registration accept a password any policy should refuse?
- `app/capabilities/webauthn_rp_probe.py` — Is the WebAuthn relying-party id the site the user is actually on?
- `app/capabilities/websocket_origin_probe.py` — Does the WebSocket handshake validate Origin? (CSWSH precondition)
- `app/capabilities/websocket_upgrade_probe.py` — Does the endpoint complete a WebSocket handshake?
- `app/capabilities/xml_tag_injection_probe.py` — Does a value reach a server-built XML document without escaping?
- `app/capabilities/xpath_error_probe.py` — Does a quote in a parameter reach an XPath parser?
- `app/capabilities/xslt_injection_probe.py` — Does a value reach an XSLT transform the server runs?
- `app/capabilities/xssi_probe.py` — A JSON document a browser will execute as a script from another origin.
- `app/capabilities/xxe_entity_probe.py` — Does an XML entity get expanded by the parser that reads the body?
- `app/capture_hints.py` — Passive link hints: the few VALUES a response may disclose that pivot to
- `app/chains.py` — Chain correlation: two or more recognised findings, where a later one is
- `app/chat.py` — Dashboard assistant: read tools plus operator-enabled, project-bound audited actions.
- `app/checks.py` — Check engine (Phase 3): Approve == the tool verifies the issue itself.
- `app/checks_pilot/Buffy_apache_traversal.py` — CVE-2021-41773 Apache HTTP Server 2.4.49 path traversal — confirmation only.
- `app/checks_pilot/Buffy_exchange_proxylogon.py` — CVE-2021-26855 Exchange ProxyLogon SSRF — confirmation only.
- `app/checks_pilot/Buffy_fortinet_auth_bypass.py` — CVE-2022-40684 Fortinet administrative interface bypass — confirmation only.
- `app/checks_pilot/Buffy_grafana_traversal.py` — CVE-2021-43798 Grafana plugin path traversal — confirmation only.
- `app/checks_pilot/Buffy_ivanti_auth_bypass.py` — CVE-2023-46805 Ivanti Connect Secure bypass — confirmation only.
- `app/checks_pilot/Buffy_joomla_api_access.py` — CVE-2023-23752 Joomla webservice access check — confirmation only.
- `app/checks_pilot/Buffy_panos_auth_bypass.py` — CVE-2024-0012 PAN-OS management interface bypass — confirmation only.
- `app/checks_pilot/Buffy_spring4shell.py` — CVE-2022-22965 Spring4Shell data-binding — confirmation only.
- `app/checks_pilot/Buffy_struts_s2045.py` — CVE-2017-5638 Apache Struts 2 (S2-045) Content-Type OGNL — confirmation only.
- `app/checks_pilot/Buffy_superset_default_key.py` — CVE-2023-27524 Superset default SECRET_KEY — confirmation only.
- `app/checks_pilot/Opencode_clickjacking.py` — Pilot confirmation-only check: clickjacking frame protection.
- `app/checks_pilot/Opencode_crlf_header_injection.py` — Pilot confirmation-only check: CRLF response-header injection.
- `app/checks_pilot/Opencode_error_disclosure.py` — Pilot confirmation-only check: verbose error information disclosure.
- `app/checks_pilot/Opencode_host_header_auth_bypass.py` — Pilot confirmation-only check: Host-header authentication bypass.
- `app/checks_pilot/Opencode_host_routing_ssrf.py` — Pilot confirmation-only check: routing-based SSRF via Host header.
- `app/checks_pilot/Opencode_method_access_control.py` — Pilot confirmation-only check: method-based access control bypass.
- `app/checks_pilot/Opencode_nosql.py` — Pilot confirmation-only check: NoSQL injection in a category filter.
- `app/checks_pilot/Opencode_url_access_control.py` — Pilot confirmation-only check: URL-based access control bypass.
- `app/checks_pilot/Opencode_username_enum.py` — Pilot confirmation-only check: username enumeration via different responses.
- `app/checks_pilot/Opencode_web_cache_deception.py` — Pilot confirmation-only check: web cache deception via static extension.
- `app/checks_pilot/__init__.py` — Staging package for pilot confirmation checks; not wired into CHECK_FUNCS.
- `app/checks_pilot/_common.py` — Shared helpers for the Opencode pilot checks (confirmation-only).
- `app/checks_pilot/opencode3_adminer_panel.py` — Pilot confirmation-only check: Adminer panel reachable (rogue-MySQL framing) (H1 #156511).
- `app/checks_pilot/opencode3_aem_crxde.py` — Pilot confirmation-only check: AEM CRXDE Lite exposed (H1 #1095830).
- `app/checks_pilot/opencode3_bash_history_file.py` — Pilot confirmation-only check: .bash_history file exposure (H1 #801437).
- `app/checks_pilot/opencode3_celery_flower.py` — Pilot confirmation-only check: Unrestricted access to Celery Flower instance (H1 #2264960).
- `app/checks_pilot/opencode3_coldfusion_admin.py` — Pilot confirmation-only check: ColdFusion administrative interface exposed (H1 #223948).
- `app/checks_pilot/opencode3_composer_lock.py` — Pilot confirmation-only check: composer.lock file exposure (H1 #294568).
- `app/checks_pilot/opencode3_cortex_api.py` — Pilot confirmation-only check: Exposed Cortex API (H1 #1258871).
- `app/checks_pilot/opencode3_couchdb_unauth.py` — Pilot confirmation-only check: CouchDB unauthenticated API (disc 2016-09-01) (H1 #159536).
- `app/checks_pilot/opencode3_debug_credentials.py` — Pilot confirmation-only check: debug.txt credentials file exposed (H1 #3019290).
- `app/checks_pilot/opencode3_django_debug.py` — Pilot confirmation-only check: Django DEBUG page exposed (H1 #2965143).
- `app/checks_pilot/opencode3_dockerignore.py` — Pilot confirmation-only check: .dockerignore file publicly accessible (informative) (H1 #2888001).
- `app/checks_pilot/opencode3_dropwizard_admin.py` — Pilot confirmation-only check: Dropwizard admin panel unauthenticated (H1 #651355).
- `app/checks_pilot/opencode3_elmah_axd.py` — Pilot confirmation-only check: Elmah.axd publicly accessible (H1 #1139340).
- `app/checks_pilot/opencode3_f5_bigip_cookie.py` — Pilot confirmation-only check: F5 BIG-IP cookie disclosure (H1 #330716).
- `app/checks_pilot/opencode3_firebase_rt_db.py` — Pilot confirmation-only check: Firebase Realtime Database unauth REST read (H1 #736283).
- `app/checks_pilot/opencode3_flink_dashboard.py` — Pilot confirmation-only check: Apache Flink dashboard exposure (H1 #1262907).
- `app/checks_pilot/opencode3_frontpage_vti.py` — Pilot confirmation-only check: Microsoft FrontPage _vti_inf.html disclosure (H1 #761617).
- `app/checks_pilot/opencode3_golang_expvar.py` — Pilot confirmation-only check: Golang expvar endpoint exposed (H1 #1650035).
- `app/checks_pilot/opencode3_groovy_console.py` — Pilot confirmation-only check: Groovy console exposed (RCE framing) (H1 #672243).
- `app/checks_pilot/opencode3_haproxy_stats.py` — Pilot confirmation-only check: HAProxy stats panel exposed externally (H1 #1884372).
- `app/checks_pilot/opencode3_htaccess.py` — Pilot confirmation-only check: .htaccess file exposure (H1 #1241849).
- `app/checks_pilot/opencode3_iis_service_cnf.py` — Pilot confirmation-only check: Microsoft IIS service.cnf disclosure (H1 #767066).
- `app/checks_pilot/opencode3_influxdb_debug.py` — Pilot confirmation-only check: InfluxDB debug stats.json exposed (disc 2022-11-04) (H1 #1643962).
- `app/checks_pilot/opencode3_keybase_txt.py` — Pilot confirmation-only check: keybase.txt configuration disclosure (H1 #1027949).
- `app/checks_pilot/opencode3_kiwi_tcms.py` — Pilot confirmation-only check: Kiwi TCMS open instance (H1 #968402).
- `app/checks_pilot/opencode3_kubernetes_api.py` — Pilot confirmation-only check: Exposed Kubernetes API (H1 #455645).
- `app/checks_pilot/opencode3_laravel_ignition.py` — Pilot confirmation-only check: Laravel debug/Ignition surface exposed (H1 #2765259).
- `app/checks_pilot/opencode3_maildev_webui.py` — Pilot confirmation-only check: MailDev webmail UI exposed unauth (RCE framing) (H1 #1067547).
- `app/checks_pilot/opencode3_mailmap_file.py` — Pilot confirmation-only check: .mailmap file exposure (H1 #2853023).
- `app/checks_pilot/opencode3_phppgadmin_panel.py` — Pilot confirmation-only check: phpPgAdmin panel exposed (H1 #463177).
- `app/checks_pilot/opencode3_phpunit_config.py` — Pilot confirmation-only check: phpunit.xml configuration exposed (H1 #543775).
- `app/checks_pilot/opencode3_presto_coordinator.py` — Pilot confirmation-only check: Open Presto coordinator (H1 #266766).
- `app/checks_pilot/opencode3_s3cmd_attrs.py` — Pilot confirmation-only check: s3cmd x-amz-meta attribute header disclosure (H1 #262649).
- `app/checks_pilot/opencode3_sentry_instance.py` — Pilot confirmation-only check: Sentry instance exposed without authentication (H1 #697512).
- `app/checks_pilot/opencode3_sharepoint_web_services.py` — Pilot confirmation-only check: SharePoint web services anonymous access (H1 #300539).
- `app/checks_pilot/opencode3_sidekiq_dashboard.py` — Pilot confirmation-only check: Sidekiq dashboard exposed (H1 #1405673).
- `app/checks_pilot/opencode3_slinky_admin_panel.py` — Pilot confirmation-only check: Exposed Slinky instance admin panel (H1 #808762).
- `app/checks_pilot/opencode3_sonarqube_open.py` — Pilot confirmation-only check: SonarQube open instance (disc 2020-09-03) (H1 #947946).
- `app/checks_pilot/opencode3_splunk_open.py` — Pilot confirmation-only check: Splunk open instance (H1 #1860905).
- `app/checks_pilot/opencode3_spring_actuator.py` — Pilot confirmation-only check: Spring Boot actuator endpoints unauthenticated (H1 #1019367).
- `app/checks_pilot/opencode3_spring_boot_admin.py` — Pilot confirmation-only check: Spring Boot Admin dashboard (default-creds framing) (H1 #1417635).
- `app/checks_pilot/opencode3_tinypilot_kvm.py` — Pilot confirmation-only check: TinyPilot KVM exposed unauthenticated (H1 #2633988).
- `app/checks_pilot/opencode3_tomcat_examples.py` — Pilot confirmation-only check: Tomcat default examples reachable (H1 #1560149).
- `app/checks_pilot/opencode3_trace_axd.py` — Pilot confirmation-only check: ASP.NET trace.axd requests detection (H1 #519418).
- `app/checks_pilot/opencode3_unauth_health.py` — Pilot confirmation-only check: Unauthenticated health endpoint disclosure (H1 #3249406).
- `app/checks_pilot/opencode3_vault_unauth.py` — Pilot confirmation-only check: Publicly exposed HashiCorp Vault (H1 #519044).
- `app/checks_pilot/opencode3_vscode_launch.py` — Pilot confirmation-only check: VSCode launch.json exposed (H1 #2997774).
- `app/checks_pilot/opencode3_webcenter_tools.py` — Pilot confirmation-only check: Oracle WebCenter support tools exposed (H1 #164581).
- `app/checks_pilot/opencode3_wp_rest_users.py` — Pilot confirmation-only check: WordPress REST users disclosure (H1 #1735586).
- `app/checks_pilot/opencode3_xmlrpc_methods.py` — Pilot confirmation-only check: WordPress xmlrpc endpoint served (method-listing framing) (H1 #773888).
- `app/checks_pilot/opencode_actuator.py` — Pilot confirmation-only check: Spring Boot Actuator exposure (H1 #1662474).
- `app/checks_pilot/opencode_adminer_login_page_reachable.py` — Pilot: Adminer Login Page Reachable.
- `app/checks_pilot/opencode_alertmanager_api_endpoint_exposure.py` — Pilot: Alertmanager API Endpoint Exposure.
- `app/checks_pilot/opencode_apache_server_info_exposure.py` — Pilot: Apache mod_info server-info page exposure.
- `app/checks_pilot/opencode_appsettings_json_file_exposure.py` — Pilot: ASP.NET Appsettings JSON Anonymous Read.
- `app/checks_pilot/opencode_auth_response_cacheable.py` — Pilot: authenticated response without anti-caching headers.
- `app/checks_pilot/opencode_aws_access_key_pattern_scan.py` — Pilot: AWS Access Key Pattern Scan.
- `app/checks_pilot/opencode_aws_credentials_file_exposure.py` — Pilot: AWS Shared Credentials File Anonymous Read.
- `app/checks_pilot/opencode_cache_deception.py` — Pilot confirmation-only check: web cache deception via path confusion (H1 #1271944).
- `app/checks_pilot/opencode_clientaccesspolicy_file_exposure.py` — Pilot: Silverlight clientaccesspolicy File Exposure.
- `app/checks_pilot/opencode_coldfusion_administrator_reachable.py` — Pilot: ColdFusion Administrator Reachable.
- `app/checks_pilot/opencode_composer_manifest_exposure.py` — Pilot: PHP Composer Manifest Anonymous Read.
- `app/checks_pilot/opencode_consul_web_ui_reachable.py` — Pilot: Consul Web UI Reachable.
- `app/checks_pilot/opencode_cookie_flags_missing.py` — Pilot: session cookie attribute hygiene (confirmation-only).
- `app/checks_pilot/opencode_couchdb_all_dbs_exposure.py` — Pilot: CouchDB _all_dbs anonymous database-name listing.
- `app/checks_pilot/opencode_crlf.py` — Pilot confirmation-only check: CRLF response splitting (HackerOne #2147132).
- `app/checks_pilot/opencode_crlf_canary_probe.py` — Pilot: CRLF / response-header injection canary probe.
- `app/checks_pilot/opencode_crossdomain_wildcard.py` — Pilot: Flash crossdomain.xml wildcard trust.
- `app/checks_pilot/opencode_cvs_root_file_exposure.py` — Pilot: CVS Root File Anonymous Read.
- `app/checks_pilot/opencode_debug_log.py` — Pilot confirmation-only check: exposed debug.log file (H1 #775504).
- `app/checks_pilot/opencode_dir_listing.py` — Pilot confirmation-only check: directory listing exposure (H1 #1948562).
- `app/checks_pilot/opencode_directory_listing.py` — Pilot: web-root autoindex / directory-listing exposure.
- `app/checks_pilot/opencode_docker_compose_file_exposure.py` — Pilot: Docker Compose File Anonymous Read.
- `app/checks_pilot/opencode_docker_config_auth_file_exposure.py` — Pilot: Docker Config Auth File Anonymous Read.
- `app/checks_pilot/opencode_docker_registry.py` — Pilot confirmation-only check: Docker registry v2 anonymous (H1 #179103).
- `app/checks_pilot/opencode_dockerfile_exposure.py` — Pilot: Dockerfile served from the web root.
- `app/checks_pilot/opencode_ds_store.py` — Pilot confirmation-only check: .DS_Store file exposure (H1 #142549).
- `app/checks_pilot/opencode_ds_store_exposure.py` — Pilot: macOS Finder metadata file exposure (.DS_Store).
- `app/checks_pilot/opencode_elasticsearch.py` — Pilot confirmation-only check: unauthenticated Elasticsearch API (H1 #2231261).
- `app/checks_pilot/opencode_email_address_disclosure_scan.py` — Pilot: Email Address Disclosure Scan.
- `app/checks_pilot/opencode_env_file_exposed.py` — Pilot: exposed .env file anonymous read (confirmation-only).
- `app/checks_pilot/opencode_etcd_v2_keyspace_anonymous_read.py` — Pilot: etcd v2 Keyspace Anonymous Read.
- `app/checks_pilot/opencode_gemfile_lock_exposure.py` — Pilot: Ruby Gemfile Lock Anonymous Read.
- `app/checks_pilot/opencode_git_config_exposed.py` — Pilot: exposed .git/config anonymous read (confirmation-only).
- `app/checks_pilot/opencode_git_exposure.py` — Pilot confirmation-only check: exposed .git configuration (H1 #248693).
- `app/checks_pilot/opencode_gitea_home_page_reachable.py` — Pilot: Gitea Home Page Reachable.
- `app/checks_pilot/opencode_google_api_key_pattern_scan.py` — Pilot: Google API Key Pattern Scan.
- `app/checks_pilot/opencode_grafana.py` — Pilot confirmation-only check: anonymous Grafana dashboards (H1 #764731).
- `app/checks_pilot/opencode_haproxy_stats_page_anonymous_access.py` — Pilot: HAProxy Stats Page Anonymous Access.
- `app/checks_pilot/opencode_harbor_registry_api_anonymous.py` — Pilot: Harbor Registry API Anonymous.
- `app/checks_pilot/opencode_hpp.py` — Pilot confirmation-only check: HTTP parameter pollution (H1 #298265).
- `app/checks_pilot/opencode_hsts_weak_policy.py` — Pilot: weak HSTS policy (short max-age).
- `app/checks_pilot/opencode_htaccess_file_exposure.py` — Pilot: Apache .htaccess File Anonymous Read.
- `app/checks_pilot/opencode_html_comment_sensitive_marker_scan.py` — Pilot: HTML Comment Sensitive Marker Scan.
- `app/checks_pilot/opencode_htpasswd_file_exposure.py` — Pilot: Apache .htpasswd Hash File Anonymous Read.
- `app/checks_pilot/opencode_https_redirect_missing.py` — Pilot: HTTP-to-HTTPS redirect missing (forced-https baseline).
- `app/checks_pilot/opencode_idea_workspace_file_exposure.py` — Pilot: JetBrains IDEA Workspace File Anonymous Read.
- `app/checks_pilot/opencode_idor_reachability.py` — Pilot: horizontal resource reachability (IDOR access-control probe).
- `app/checks_pilot/opencode_iis_web_config_exposure.py` — Pilot: IIS web.config file exposure.
- `app/checks_pilot/opencode_insecure_form_action_scan.py` — Pilot: Insecure HTTP Form Action Scan.
- `app/checks_pilot/opencode_java_web_inf_exposure.py` — Pilot: Java WEB-INF descriptor exposure (web.xml).
- `app/checks_pilot/opencode_jenkins_script.py` — Pilot confirmation-only check: Jenkins script console exposure (H1 #1492447).
- `app/checks_pilot/opencode_jolokia_jmx_http_endpoint_exposure.py` — Pilot: Jolokia JMX HTTP Endpoint Exposure.
- `app/checks_pilot/opencode_jsonp_endpoint.py` — Pilot: JSONP callback endpoint reflection.
- `app/checks_pilot/opencode_kibana_app_endpoint_reachable.py` — Pilot: Kibana App Endpoint Reachable.
- `app/checks_pilot/opencode_kubeconfig_file_exposure.py` — Pilot: Kubernetes Kubeconfig File Anonymous Read.
- `app/checks_pilot/opencode_mercurial_hgrc_file_exposure.py` — Pilot: Mercurial hgrc File Anonymous Read.
- `app/checks_pilot/opencode_methods_allow.py` — Pilot confirmation-only check: HTTP methods allow disclosure (H1 #8242).
- `app/checks_pilot/opencode_mixed_content_inclusion.py` — Pilot: active mixed content on an HTTPS page.
- `app/checks_pilot/opencode_mongo_express_ui_reachable.py` — Pilot: Mongo Express UI Reachable.
- `app/checks_pilot/opencode_mysql_mycnf_file_exposure.py` — Pilot: MySQL Client Config File Anonymous Read.
- `app/checks_pilot/opencode_netrc_file_exposure.py` — Pilot: netrc Credentials File Anonymous Read.
- `app/checks_pilot/opencode_nginx_alias.py` — Pilot confirmation-only check: nginx alias off-by-slash (H1 #317201).
- `app/checks_pilot/opencode_nginx_stub_status_anonymous_access.py` — Pilot: nginx stub_status Anonymous Access.
- `app/checks_pilot/opencode_npmrc_file_exposure.py` — Pilot: npm Auth Configuration File Anonymous Read.
- `app/checks_pilot/opencode_oauth_state.py` — Pilot confirmation-only check: OAuth authorization missing state (H1 #2688).
- `app/checks_pilot/opencode_original_url_bypass.py` — Pilot confirmation-only check: X-Original-Url / X-Rewrite-Url ACL bypass (H1 #737323).
- `app/checks_pilot/opencode_package_manifest_exposure.py` — Pilot: Node package manifest exposure (package.json).
- `app/checks_pilot/opencode_password_autocomplete_attribute_scan.py` — Pilot: Password Field Autocomplete Attribute Scan.
- `app/checks_pilot/opencode_php_fpm_status_page_anonymous_access.py` — Pilot: PHP-FPM Status Page Anonymous Access.
- `app/checks_pilot/opencode_phpinfo.py` — Pilot confirmation-only check: phpinfo page exposure (H1 #907701).
- `app/checks_pilot/opencode_phpinfo_exposure.py` — Pilot: phpinfo() page exposure.
- `app/checks_pilot/opencode_phpmyadmin_login_reachable.py` — Pilot: phpMyAdmin Login Page Reachable.
- `app/checks_pilot/opencode_plesk_login_reachable.py` — Pilot: Plesk Login Page Reachable.
- `app/checks_pilot/opencode_pma_config_file_exposure.py` — Pilot: phpMyAdmin Config File Anonymous Read.
- `app/checks_pilot/opencode_pprof.py` — Pilot confirmation-only check: Golang pprof debug endpoint (H1 #1385906).
- `app/checks_pilot/opencode_private_ip_disclosure_scan.py` — Pilot: Private IP Address Disclosure Scan.
- `app/checks_pilot/opencode_prometheus.py` — Pilot confirmation-only check: Prometheus metrics exposure (H1 #1200583).
- `app/checks_pilot/opencode_prometheus_metrics_exposure.py` — Pilot: Prometheus metrics endpoint exposure.
- `app/checks_pilot/opencode_rabbitmq.py` — Pilot confirmation-only check: RabbitMQ management API (H1 #753602).
- `app/checks_pilot/opencode_registry.py` — Opencode pilot registry: 80 confirmation-only checks (not CHECK_FUNCS).
- `app/checks_pilot/opencode_reverse_tabnabbing_link_scan.py` — Pilot: Reverse Tabnabbing Link Analysis.
- `app/checks_pilot/opencode_rfd.py` — Pilot confirmation-only check: reflected file download readiness (H1 #158505).
- `app/checks_pilot/opencode_robots_txt_disallow.py` — Pilot: robots.txt sensitive Disallow entry disclosure.
- `app/checks_pilot/opencode_s3_listing.py` — Pilot confirmation-only check: S3 bucket public listing (H1 #778931).
- `app/checks_pilot/opencode_security_headers_missing.py` — Pilot: missing response security headers (confirmation-only).
- `app/checks_pilot/opencode_server_banner.py` — Pilot confirmation-only check: server banner version disclosure (H1 #215372).
- `app/checks_pilot/opencode_server_banner_disclosure.py` — Pilot: server version banner disclosure.
- `app/checks_pilot/opencode_server_status_exposure.py` — Pilot: Apache mod_status server-status page exposure.
- `app/checks_pilot/opencode_solr_admin.py` — Pilot confirmation-only check: Apache Solr admin panel (H1 #822002).
- `app/checks_pilot/opencode_sonarqube_login_page_reachable.py` — Pilot: SonarQube Login Page Reachable.
- `app/checks_pilot/opencode_source_map_exposure.py` — Pilot: JavaScript source-map file exposure.
- `app/checks_pilot/opencode_sri_missing.py` — Pilot: Subresource Integrity (SRI) missing on external assets.
- `app/checks_pilot/opencode_svn_entries_file_exposure.py` — Pilot: Subversion Entries File Anonymous Read.
- `app/checks_pilot/opencode_svn_wc_db_exposure.py` — Pilot: Subversion working-copy database exposure (.svn/wc.db).
- `app/checks_pilot/opencode_swagger.py` — Pilot confirmation-only check: Swagger UI exposure (H1 #1736466).
- `app/checks_pilot/opencode_takeover.py` — Pilot confirmation-only check: subdomain takeover via dangling DNS (H1 #665398).
- `app/checks_pilot/opencode_terraform_state_file_exposure.py` — Pilot: Terraform State File Anonymous Read.
- `app/checks_pilot/opencode_tomcat_manager.py` — Pilot confirmation-only check: Tomcat Manager exposure (H1 #1364022).
- `app/checks_pilot/opencode_unauth_protected.py` — Pilot confirmation-only check: unauthenticated protected endpoint reachability (H1 #992618).
- `app/checks_pilot/opencode_user_enum_reset.py` — Pilot confirmation-only check: password reset user enumeration (H1 #806151).
- `app/checks_pilot/opencode_username_enumeration.py` — Pilot: login username enumeration via error-message differential.
- `app/checks_pilot/opencode_verbose_error_disclosure.py` — Pilot: verbose error / stack-trace disclosure marker scan.
- `app/checks_pilot/opencode_vscode_sftp_file_exposure.py` — Pilot: VS Code SFTP Config File Anonymous Read.
- `app/checks_pilot/opencode_weblogic_admin_console_reachable.py` — Pilot: WebLogic Admin Console Reachable.
- `app/checks_pilot/opencode_wordpress_readme_version_disclosure.py` — Pilot: WordPress Readme Version Disclosure.
- `app/checks_pilot/opencode_wordpress_rest_users_exposure.py` — Pilot: WordPress REST API users endpoint anonymous listing.
- `app/checks_pilot/opencode_wp_config_source_served_check.py` — Pilot: WordPress wp-config Source Served Check.
- `app/checks_pilot/opencode_xff_bypass.py` — Pilot confirmation-only check: X-Forwarded-For internal access bypass (H1 #1011767).
- `app/checks_pilot/opencode_xmlrpc_endpoint_enabled.py` — Pilot: WordPress XML-RPC endpoint enabled (system.listMethods probe).
- `app/checks_pilot/opencode_xpath_injection.py` — Pilot: XPath injection error-based differential probe.
- `app/checks_pilot_batch2/Opencode2_2fa_simple_bypass.py` — Pilot confirmation-only check: first-factor session reaches account page.
- `app/checks_pilot_batch2/Opencode2_api_doc_exposure.py` — Pilot confirmation-only check: exposed API documentation.
- `app/checks_pilot_batch2/Opencode2_api_mass_assignment.py` — Pilot confirmation-only check: mass assignment in a checkout API.
- `app/checks_pilot_batch2/Opencode2_api_sspp_query.py` — Pilot confirmation-only check: server-side parameter pollution in a query.
- `app/checks_pilot_batch2/Opencode2_api_unused_endpoint.py` — Pilot confirmation-only check: unused API endpoint with a write method.
- `app/checks_pilot_batch2/Opencode2_info_auth_bypass_header.py` — Pilot confirmation-only check: auth bypass via a disclosed IP header.
- `app/checks_pilot_batch2/Opencode2_info_backup_source.py` — Pilot confirmation-only check: source disclosure via backup files.
- `app/checks_pilot_batch2/Opencode2_info_debug_page.py` — Pilot confirmation-only check: debug page information disclosure.
- `app/checks_pilot_batch2/Opencode2_info_git_history.py` — Pilot confirmation-only check: version-control history disclosure.
- `app/checks_pilot_batch2/Opencode2_websocket_cswsh.py` — Pilot confirmation-only check: cross-site WebSocket hijacking readiness.
- `app/checks_pilot_batch2/__init__.py` — Pilot batch 2 checks (isolated from app.checks_pilot).
- `app/checks_pilot_batch2/opencode2_registry.py` — Pilot batch 2 check registry (not wired into app.checks.CHECK_FUNCS).
- `app/checks_pilot_batch3/Opencode3_cors_credentials.py` — Pilot confirmation-only check: CORS origin reflection with credentials.
- `app/checks_pilot_batch3/Opencode3_graphql_introspection.py` — Pilot confirmation-only check: GraphQL introspection enabled.
- `app/checks_pilot_batch3/Opencode3_idor_anonymous_read.py` — Pilot check: an object that answers without any session at all.
- `app/checks_pilot_batch3/Opencode3_jwt_none_alg.py` — Pilot confirmation-only check: unsigned JWT acceptance.
- `app/checks_pilot_batch3/Opencode3_ldap_error_differential.py` — Pilot confirmation-only check: LDAP filter error differential.
- `app/checks_pilot_batch3/Opencode3_oauth_redirect_uri.py` — Pilot confirmation-only check: weak OAuth redirect_uri validation.
- `app/checks_pilot_batch3/Opencode3_open_redirect.py` — Pilot confirmation-only check: open redirect via a return parameter.
- `app/checks_pilot_batch3/Opencode3_reflected_xss_marker.py` — Pilot confirmation-only check: reflected HTML injection marker.
- `app/checks_pilot_batch3/Opencode3_sqli_boolean_differential.py` — Pilot confirmation-only check: boolean SQL-injection differential.
- `app/checks_pilot_batch3/Opencode3_ssti_arithmetic.py` — Pilot confirmation-only check: server-side template arithmetic.
- `app/checks_pilot_batch3/Opencode3_xxe_file_read.py` — Pilot check: XML external entity file read, proved by differential.
- `app/checks_pilot_batch3/Opencode3_xxe_internal_entity.py` — Pilot confirmation-only check: internal XML entity expansion.
- `app/checks_pilot_batch3/__init__.py` — Pilot batch 3 checks (isolated from earlier batches).
- `app/checks_pilot_batch3/opencode3_registry.py` — Pilot batch 3 check registry (not wired into app.checks.CHECK_FUNCS).
- `app/checks_pilot_batch4/Opencode4_admin_case_bypass.py` — Pilot batch 4 check: Admin case-variation bypass.
- `app/checks_pilot_batch4/Opencode4_admin_dot_segment_bypass.py` — Pilot batch 4 check: Admin dot-segment bypass.
- `app/checks_pilot_batch4/Opencode4_admin_double_encoded_bypass.py` — Pilot batch 4 check: Admin double-encoded bypass.
- `app/checks_pilot_batch4/Opencode4_admin_double_slash_bypass.py` — Pilot batch 4 check: Admin double-slash bypass.
- `app/checks_pilot_batch4/Opencode4_admin_encoded_bypass.py` — Pilot batch 4 check: Admin encoded-path bypass.
- `app/checks_pilot_batch4/Opencode4_admin_semicolon_bypass.py` — Pilot batch 4 check: Admin path-parameter bypass.
- `app/checks_pilot_batch4/Opencode4_admin_static_extension_bypass.py` — Pilot batch 4 check: Admin static-extension bypass.
- `app/checks_pilot_batch4/Opencode4_admin_trailing_slash_bypass.py` — Pilot batch 4 check: Admin trailing-slash bypass.
- `app/checks_pilot_batch4/Opencode4_apache_server_status.py` — Pilot batch 4 check: Apache server-status exposure.
- `app/checks_pilot_batch4/Opencode4_api_version_disclosure.py` — Pilot batch 4 check: API version disclosure.
- `app/checks_pilot_batch4/Opencode4_cache_control_missing_auth.py` — Pilot batch 4 check: Authenticated page cacheable.
- `app/checks_pilot_batch4/Opencode4_composer_json_exposed.py` — Pilot batch 4 check: composer.json exposure.
- `app/checks_pilot_batch4/Opencode4_content_type_confusion.py` — Pilot batch 4 check: JSON body accepted as text/plain.
- `app/checks_pilot_batch4/Opencode4_cookie_domain_broad.py` — Pilot batch 4 check: Broad cookie Domain scope.
- `app/checks_pilot_batch4/Opencode4_cors_expose_headers_wildcard.py` — Pilot batch 4 check: CORS expose-headers wildcard.
- `app/checks_pilot_batch4/Opencode4_cors_http_origin.py` — Pilot batch 4 check: CORS cleartext origin reflection.
- `app/checks_pilot_batch4/Opencode4_cors_methods_wildcard.py` — Pilot batch 4 check: CORS methods wildcard.
- `app/checks_pilot_batch4/Opencode4_cors_null_origin.py` — Pilot batch 4 check: CORS null origin reflection.
- `app/checks_pilot_batch4/Opencode4_cors_wildcard_credentials.py` — Pilot batch 4 check: CORS wildcard with credentials.
- `app/checks_pilot_batch4/Opencode4_csp_report_only.py` — Pilot batch 4 check: CSP report-only mode.
- `app/checks_pilot_batch4/Opencode4_csrf_token_invalid.py` — Pilot batch 4 check: CSRF token not validated.
- `app/checks_pilot_batch4/Opencode4_csrf_token_missing.py` — Pilot batch 4 check: CSRF token missing on state change.
- `app/checks_pilot_batch4/Opencode4_docker_compose_exposed.py` — Pilot batch 4 check: docker-compose.yml exposure.
- `app/checks_pilot_batch4/Opencode4_dockerfile_exposed.py` — Pilot batch 4 check: Dockerfile exposure.
- `app/checks_pilot_batch4/Opencode4_ds_store_exposed.py` — Pilot batch 4 check: macOS .DS_Store exposure.
- `app/checks_pilot_batch4/Opencode4_graphql_batching.py` — Pilot batch 4 check: GraphQL query batching enabled.
- `app/checks_pilot_batch4/Opencode4_graphql_get_query.py` — Pilot batch 4 check: GraphQL GET query enabled.
- `app/checks_pilot_batch4/Opencode4_graphql_suggestions.py` — Pilot batch 4 check: GraphQL field suggestions enabled.
- `app/checks_pilot_batch4/Opencode4_hg_requires_exposed.py` — Pilot batch 4 check: Mercurial metadata exposure.
- `app/checks_pilot_batch4/Opencode4_host_prefix_cookie_insecure.py` — Pilot batch 4 check: __Host- cookie without Secure.
- `app/checks_pilot_batch4/Opencode4_hsts_missing_on_https.py` — Pilot batch 4 check: HSTS missing on HTTPS.
- `app/checks_pilot_batch4/Opencode4_json_accepts_form.py` — Pilot batch 4 check: JSON endpoint accepts form encoding.
- `app/checks_pilot_batch4/Opencode4_jsonp_callback.py` — Pilot batch 4 check: JSONP callback enabled.
- `app/checks_pilot_batch4/Opencode4_method_override_header_bypass.py` — Pilot batch 4 check: Admin method-override bypass.
- `app/checks_pilot_batch4/Opencode4_method_override_param.py` — Pilot batch 4 check: Form method override accepted.
- `app/checks_pilot_batch4/Opencode4_nginx_stub_status.py` — Pilot batch 4 check: nginx stub_status exposure.
- `app/checks_pilot_batch4/Opencode4_package_json_exposed.py` — Pilot batch 4 check: package.json exposure.
- `app/checks_pilot_batch4/Opencode4_permissions_policy_missing.py` — Pilot batch 4 check: Permissions-Policy missing.
- `app/checks_pilot_batch4/Opencode4_rails_runtime_header.py` — Pilot batch 4 check: Rails X-Runtime header.
- `app/checks_pilot_batch4/Opencode4_referrer_policy_missing.py` — Pilot batch 4 check: Referrer-Policy missing.
- `app/checks_pilot_batch4/Opencode4_samesite_missing.py` — Pilot batch 4 check: Session cookie SameSite missing.
- `app/checks_pilot_batch4/Opencode4_server_banner_disclosure.py` — Pilot batch 4 check: Server banner disclosure.
- `app/checks_pilot_batch4/Opencode4_svn_entries_exposed.py` — Pilot batch 4 check: Subversion metadata exposure.
- `app/checks_pilot_batch4/Opencode4_symfony_debug_token.py` — Pilot batch 4 check: Symfony debug token header.
- `app/checks_pilot_batch4/Opencode4_web_inf_web_xml_exposed.py` — Pilot batch 4 check: WEB-INF/web.xml exposure.
- `app/checks_pilot_batch4/Opencode4_x_aspnet_version_disclosure.py` — Pilot batch 4 check: ASP.NET version disclosure.
- `app/checks_pilot_batch4/Opencode4_x_aspnetmvc_version_disclosure.py` — Pilot batch 4 check: ASP.NET MVC version disclosure.
- `app/checks_pilot_batch4/Opencode4_x_generator_disclosure.py` — Pilot batch 4 check: X-Generator disclosure.
- `app/checks_pilot_batch4/Opencode4_x_powered_by_disclosure.py` — Pilot batch 4 check: X-Powered-By disclosure.
- `app/checks_pilot_batch4/Opencode4_x_rewrite_url_bypass.py` — Pilot batch 4 check: Admin X-Rewrite-URL bypass.
- `app/checks_pilot_batch4/__init__.py` — Pilot batch 4 checks (isolated add-only batch).
- `app/checks_pilot_batch4/_engine.py` — Shared confirmation-only engine for pilot batch 4 specs.
- `app/checks_pilot_batch4/_fixtures.py` — Deterministic fake responses for pilot batch 4 unit tests.
- `app/checks_pilot_batch4/_specs.py` — Combined 50-check specifications for pilot batch 4.
- `app/checks_pilot_batch4/_specs_base.py` — Shared spec constructor for pilot batch 4.
- `app/checks_pilot_batch4/_specs_part1.py` — Batch 4 specs part 1: information disclosure.
- `app/checks_pilot_batch4/_specs_part2.py` — Batch 4 specs part 2: configuration and banner headers.
- `app/checks_pilot_batch4/_specs_part3.py` — Batch 4 specs part 3: CORS, cookies, and caching.
- `app/checks_pilot_batch4/_specs_part4.py` — Batch 4 specs part 4: access-control path and method variants.
- `app/checks_pilot_batch4/_specs_part5.py` — Batch 4 specs part 5: API, GraphQL, CSRF, and content-type checks.
- `app/checks_pilot_batch4/opencode4_registry.py` — Pilot batch 4 check registry (not wired into app.checks.CHECK_FUNCS).
- `app/cli.py` — CLI — Phase 2: run recon scans, playbook engine suggests tests. No web UI yet.
- `app/client_desync.py` — Client-side desync and request-queue poisoning, measured on one connection.
- `app/collectors/__init__.py` — Collector package. Each module exposes: run(project, workdir) -> list[Finding].
- `app/collectors/_jsparse.py` — Pure parsing helpers for JS/page relationship extraction (no I/O).
- `app/collectors/_shell.py` — The ONLY place subprocess.run may be called. Every collector uses this.
- `app/collectors/active_web.py` — active_web collectors: safe-by-default and explicit full profiles.
- `app/collectors/authz_matrix.py` — Read-only GET authorization matrix collector.
- `app/collectors/broken_links_check.py` — broken_links_check: dangling outbound references (cheap reuse, no crawl).
- `app/collectors/browser_discovery.py` — browser_discovery: opt-in managed-browser route discovery.
- `app/collectors/bypass_probes.py` — Safe-default access-control bypass probes (read-only verbs).
- `app/collectors/capabilities.py` — Capability collector: run the generic modules against the current project.
- `app/collectors/cdn_bypass.py` — cdn_bypass: guess the real origin IP behind a CDN-fronted host.
- `app/collectors/cdn_detect.py` — cdn_detect: identify CDN-fronting from headers + rDNS + public IP lists.
- `app/collectors/cloud_storage_recon.py` — cloud_storage_recon: probe predictable bucket URLs for target-derived names.
- `app/collectors/cms_scan.py` — cms_scan: droopescan enumeration for CMS hosts already fingerprinted.
- `app/collectors/cname_policy.py` — cname_policy: record third-party CNAME hosts and fail closed ([7]).
- `app/collectors/config_surface.py` — config_surface: per-route configuration evidence (the A5/A9 surface).
- `app/collectors/content_discovery.py` — content_discovery: bounded path discovery with feroxbuster (dirsearch fallback).
- `app/collectors/crawler.py` — Parallel hakrawler + katana discovery, bounded Python crawl, one merged endpoint stream.
- `app/collectors/dns_enum.py` — dns_enum: dnsx first, stdlib socket fallback. Passive — no scope check needed.
- `app/collectors/dns_recon.py` — dns_recon: DNS depth beyond A records (separate file from dns_enum ON PURPOSE).
- `app/collectors/favicon_cms.py` — favicon_cms: favicon hashing + CMS signatures (active -> scope-checked).
- `app/collectors/form_probe.py` — form_probe: GET forms become endpoints and each parameter is probed safely.
- `app/collectors/gateway.py` — Metered loopback gateway: the only transport an external crawler may use.
- `app/collectors/github_actions_audit.py` — github_actions_audit: GitHub Actions attack-surface audit (gato-equivalent).
- `app/collectors/github_recon.py` — github_recon: GitHub-surface recon for the target (API search + gitleaks).
- `app/collectors/graphql_detect.py` — graphql_detect: probe common paths, confirm the path answers a `{__typename}` POST.
- `app/collectors/graphql_scan.py` — graphql_scan: bounded graphql-cop audit of endpoints graphql_detect confirmed.
- `app/collectors/interactive_discovery.py` — interactive_discovery: opt-in, one-shot form interaction.
- `app/collectors/js_analysis.py` — js_analysis: fetch pages + same-domain JS, extract the attack-surface graph.
- `app/collectors/live_hosts.py` — live_hosts: httpx first, pure-Python HTTP fallback.
- `app/collectors/mail_hygiene.py` — mail_hygiene: SPF/DMARC/DKIM posture via pure DNS TXT on the root domain.
- `app/collectors/menu_routes.py` — menu_routes: server-declared routes behind a POST <select> menu.
- `app/collectors/nikto_scan.py` — nikto_scan: opt-in read-only web-server configuration scan.
- `app/collectors/nuclei_scan.py` — nuclei_scan: nuclei + nuclei-templates as-is (separate collector, opt-in).
- `app/collectors/osint_dorks.py` — osint_dorks: operator-openable dork suggestions + GitHub filename dorks.
- `app/collectors/osint_emails.py` — osint_emails: registrant + homepage emails (free core) + theHarvester.
- `app/collectors/osint_metadata.py` — osint_metadata: document metadata from already-crawled endpoints.
- `app/collectors/param_discovery.py` — param_discovery: find hidden/unlinked params on discovered endpoints.
- `app/collectors/passive_http_checks.py` — passive_http_checks: header/cookie/banner/spec checks — no auth, no mutations.
- `app/collectors/pathways.py` — Path-tree shadow collector.
- `app/collectors/port_scan.py` — port_scan: naabu for fast discovery, then nmap -sV for service versions.
- `app/collectors/post_probe.py` — post_probe: POST forms, but only where the operator listed the path.
- `app/collectors/robots_routes.py` — robots_routes: read robots.txt/sitemap.xml and GET-test the routes they name.
- `app/collectors/saas_tool_detect.py` — saas_tool_detect: reachable enterprise-tool fingerprinting (detection only).
- `app/collectors/screenshot.py` — screenshot: gowitness renders each live host (Active -> scope-checked).
- `app/collectors/subdomain_enum.py` — subdomain_enum: wildcard gate, subfinder first, crt.sh fallback, opt-in depth.
- `app/collectors/takeover_check.py` — takeover_check: subdomain-takeover detection via CNAME fingerprints.
- `app/collectors/tech_fingerprint.py` — tech_fingerprint: header + body + asset + cookie signature matching.
- `app/collectors/tls_scan.py` — tls_scan: deep TLS configuration audit (testssl.sh, sslyze fallback).
- `app/collectors/unauth_access.py` — Anonymous object-access collector (GET only, no session required).
- `app/collectors/waf_detect.py` — waf_detect: wafw00f first, header/behavior heuristic fallback (passive).
- `app/collectors/wayback_urls.py` — wayback_urls: archived URLs per host (3-tier fallback, passive).
- `app/collectors/wpscan.py` — wpscan: read-only WordPress enumeration, only on hosts already fingerprinted
- `app/config.py` — Shared paths + constants. Single place for every filesystem location.
- `app/coverage.py` — Per-service x technique coverage ledger (Track C, 2026-11-22).
- `app/crawl_modes.py` — Dual-mode observation: every discovered route is seen TWICE.
- `app/credentials.py` — Per-project credential store — one mechanism for every target.
- `app/data_coverage.py` — Queryable data-coverage index for NVD and Exploit-DB (decision D1).
- `app/db.py` — SQLite helpers — one file per project. Explicit, boring, stdlib only.
- `app/desync.py` — Isolated framing-differential detection; timing alone never confirms.
- `app/detection_probes.py` — Bounded, authenticated web probes; no browser execution or exploit chains.
- `app/diff.py` — Scan diffing (Phase 9): NEW / CHANGED / GONE between two scans.
- `app/differential.py` — Deterministic response fingerprints and shape comparison.
- `app/disambiguation/__init__.py` — Probabilistic disambiguation layer (corpus-driven tie-breaking).
- `app/disambiguation/embed.py` — Embedding providers for the disambiguation layer.
- `app/disambiguation/lexical_v3.py` — lexical-v3: the same deterministic fallback, with TF-IDF instead of flat tf.
- `app/disambiguation/parse.py` — Write-up parsing: raw document in, separated sections out.
- `app/disambiguation/rerank.py` — Probabilistic disambiguation between near-tied playbook candidates.
- `app/disambiguation/schema.py` — Corpus schema for the probabilistic disambiguation layer.
- `app/encoder.py` — Encoder/decoder toolbox: manual payload work plus decode layers reused by scans.
- `app/endpoint_capture.py` — Registration-layer response capture: one dual-mode observation per endpoint.
- `app/evidence.py` — Offline per-scan evidence bundles with coverage, provenance and integrity verification.
- `app/evidence_class.py` — Evidence class: keep a confirmed finding apart from a static lead ([21]).
- `app/evidence_store.py` — Project-local, redacted-before-write immutable evidence and optional FTS5.
- `app/explorer.py` — Read-only view helpers for the endpoint explorer and parameter inventory.
- `app/fuzzer/__init__.py` — Intruder-style fuzzing package (Phase 6): ffuf wrapper + wordlists.
- `app/fuzzer/runner.py` — Fuzz job runner (Phase 6): ffuf first, stdlib fallback when ffuf is missing.
- `app/fuzzer/words.py` — Wordlist manager: inventory by vuln class + merge/dedupe for jobs.
- `app/h2_header.py` — HTTP/2 header injection: a CRLF in a value that becomes a second header.
- `app/har_import.py` — Fully passive HAR import (decision 17.8).
- `app/headers.py` — Named HTTP header profiles, shared by every project on this machine.
- `app/http_signals.py` — Bounded HTTP response signals; a denial alone never proves throttling.
- `app/identity.py` — Identity and object ownership model for authorization testing.
- `app/ingestion/__init__.py` — Write-up ingestion package (Phase 7).
- `app/ingestion/batch.py` — Operator-initiated batch ingestion (A8/A9): files in, draft playbooks out.
- `app/ingestion/extractor.py` — Write-up ingestion: raw write-up in, validated Playbook draft out.
- `app/ingestion/miners.py` — Free-corpora miners (16.4): deterministic parsers, never AI, never raw payloads.
- `app/ingestion/offline.py` — Offline assisted extractor (16.3): deterministic write-up parsing, no LLM.
- `app/ingestion/prompts.py` — Fixed prompts for LLM features. The extraction prompt below is verbatim
- `app/ingestion/propose.py` — Model-proposed drafts: schema-validated, denylisted, drafts-only (A10).
- `app/ingestion/provenance.py` — One canonical provenance block and the four machine source prefixes.
- `app/ingestion/safety.py` — Shared Hard Rule 7 safety: the weapon-content denylist and lane gates.
- `app/inputs.py` — Value-free form and query-parameter extraction from captured responses.
- `app/interceptor.py` — Manual request interceptor (repeater) helpers for the dashboard.
- `app/llm.py` — Shared LLM client (Phase 7 ingestion + Phase 8 chat). OPTIONAL by design.
- `app/llm_verdict.py` — Optional Anthropic second opinion for the matcher's documentation gray zone.
- `app/localdb.py` — Scan a local mirror of a project DB and export it atomically.
- `app/localrun.py` — Execute the server from a local copy of the tree, not the shared mount.
- `app/logs.py` — Bounded, redacted terminal/application log capture.
- `app/matrix_adapter.py` — Scope/session bridge for the authorization matrix runner (Track D2).
- `app/matrix_runner.py` — Execute a MatrixPlan through an injected, read-only fetcher.
- `app/mcp_server.py` — MCP server (Phase 8): exposes every tools.py function as an MCP tool.
- `app/models.py` — Pydantic schemas + the Project handle. Every schema goes through Pydantic.
- `app/mutation.py` — The one gate every state-changing request has to pass.
- `app/normalize.py` — Conservative endpoint identities; preserve path case, query and trailing slash.
- `app/notify.py` — Notifications webhook (Phase 9): optional POST on key events, never blocking.
- `app/nvd_feed.py` — One disciplined gateway to the NVD CVE API 2.0.
- `app/oast.py` — Opt-in interactsh control client and project-local, redacted correlation.
- `app/object_ids.py` — Generic object-identifier extraction from JSON bodies and route paths.
- `app/onboarding.py` — One-shot, gated onboarding POSTs for a bound session.
- `app/oracles.py` — Small, deterministic oracles and the rule that turns them into a verdict.
- `app/origins.py` — The origin (scheme + explicit port) a project declared for its root host.
- `app/param_map.py` — Which query parameters does an endpoint actually read? (GET only)
- `app/pathways/__init__.py` — Path-tree knowledge and chain discovery.
- `app/pathways/engine.py` — Automatic chain discovery over produces/consumes ports (PD-11).
- `app/pathways/loader.py` — Load the promoted trees and expose the only production entry points.
- `app/pathways/model.py` — Path-tree model v2 (post-approval): ports, layered DAG, no names.
- `app/pathways/registry.py` — Classification-backed registry: external nodes and outside detectors.
- `app/pathways/shadow.py` — Shadow mode: discover chains, run only through a no-network runner.
- `app/pathways/trees_a1.py` — Batch A1 — first conversion batch (PD-10 class A).
- `app/pathways/trees_a2.py` — Batch A2 — the remaining class-A detectors (78), one structural step each.
- `app/playbook_engine.py` — Playbook engine (Phase 2): fixed-schema YAML, hot-reload loader, keyword matcher.
- `app/policy_suite.py` — Independent policy checks on operator-owned disposable canary fixtures.
- `app/prioritization.py` — Explainable local SSVC decisions and bounded graph hypotheses; never executes.
- `app/probe_http.py` — Scope-neutral HTTP probe primitives used by the dashboard route.
- `app/program.py` — Per-project program rules (RoE) read from ``program.yaml``.
- `app/project_settings.py` — Per-project settings — one file, one format, no per-target glue.
- `app/proxy.py` — Burp-style MITM proxy: local mitmdump child, project CA, intercept queue.
- `app/proxy_addon.py` — mitmproxy addon for Udjat's local MITM proxy.
- `app/prune.py` — Retention: remove old ``projects/<name>/runs/<timestamp>`` directories.
- `app/race.py` — Opt-in single-use canary race harness; shared-budget reservations only.
- `app/race_window.py` — Precise-timing request races, measured against an isolated fixture only.
- `app/raw_http.py` — One bounded HTTP/1 probe per connection, without environment proxies.
- `app/recon_leak_formats.py` — Body formats for the 2026-07 hackbot write-up review (2026-10-28).
- `app/report.py` — Engagement report (Phase 9): one builder, two renderings.
- `app/request_model.py` — Request shape for one injectable parameter.
- `app/research_sources.py` — Research-source catalog: what was read, what became code, what stayed a dossier.
- `app/restart.py` — Self-restart: reload edited code without an operator on the box.
- `app/retest.py` — Phase 17.10 (decision 10) — retest lifecycle for findings.
- `app/role_diff.py` — Role-diff candidates (decision 17.8): crawl A vs crawl B differences.
- `app/round3_formats.py` — Body-format signatures for the round-3 scenario library (2026-10-27).
- `app/runtime.py` — Per-run context, collector outcomes, and shared project execution locks.
- `app/scan.py` — Scan orchestrator: project setup, parallel dependency tiers, DB persistence,
- `app/scan_targets.py` — P3: per-target scan isolation for collectors.
- `app/scheduler.py` — Scheduled re-scanning (Phase 8.5): plain thread + sleep.
- `app/scope.py` — Validated deny-first host/URL policy and redirect-safe target HTTP.
- `app/scope_import.py` — Offline, fail-closed program-scope import previews; never performs network IO.
- `app/security.py` — Local-only by default; opt-in remote access uses HTTP Basic and same-origin writes.
- `app/services.py` — Versioned service identities and conservative migration of historical endpoints.
- `app/sessions.py` — Operator session store (decision 17.8): cookies per role/service, host-locked.
- `app/signals.py` — Value-free signals extracted from one captured response.
- `app/target_budget.py` — Per-project request-budget settings for a target.
- `app/target_export.py` — Single-file Target export.
- `app/target_graph.py` — Unified, domain-centered target graph.
- `app/target_map.py` — Read-only Target Map: paths, methods, forms, findings and known relations.
- `app/target_snapshot.py` — Target Model v2: one read-only projection of the discovered target.
- `app/tech_confidence.py` — Decision 7: confidence-scored technology observations and probe-family gating.
- `app/tech_fusion.py` — One product, one row: fuse technology observations from every engine.
- `app/tech_metrics.py` — Technique-run metrics: read ``metrics/technique_runs.jsonl``, never write.
- `app/technique_live.py` — Live transport for technique packs: scope-gated HTTP, nothing else.
- `app/technique_runner.py` — Execute one technique pack against a target context (Track D1).
- `app/techniques/__init__.py` — Technique packs: schema, validation and YAML loading (Track C).
- `app/techniques/auto.py` — Automatic technique-card stage after recon.
- `app/techniques/classify.py` — Technique-card classifier: one deterministic output kind per card (Track C3).
- `app/techniques/context.py` — Per-host target context for technique cards.
- `app/techniques/coverage.py` — Which technique card already has a capability module? (measured, not claimed)
- `app/techniques/extract.py` — Deterministic write-up prefill: text in, card form fields out (no model).
- `app/techniques/loader.py` — Technique-pack YAML loader (Track C).
- `app/techniques/manual.py` — Manual technique-card entry: no write-up, no model call (Track C2).
- `app/techniques/planner.py` — Planner v1: which cards apply to which discovered route, and why.
- `app/techniques/policies.py` — Structural checks over one response body (Track D3).
- `app/techniques/run.py` — Run one technique pack against a project, under an explicit policy.
- `app/techniques/schema.py` — Technique pack schema v1 (Track C, 2026-11-22).
- `app/techniques/target_model.py` — Target Model v1: the facts a planner may match a card against.
- `app/third_party.py` — Third-party CNAME policy (round item [7], 2026-12-09).
- `app/tls_policy.py` — Process-wide TLS verification, but only for as long as one scan needs it.
- `app/tools.py` — AI-visible data access (Phase 8): plain functions, clear docstrings.
- `app/unauth_access.py` — Generic unauthenticated object-access detector (GET only).
- `app/verify_claims.py` — verify_claims: one independent re-request per recorded claim ([11]).
- `app/watchlist/__init__.py` — Cross-project watchlist package (Phase 5).
- `app/watchlist/store.py` — Global watchlist store: one tiny SQLite file for ALL projects.
- `app/watchlist/sync.py` — Exploit-DB / NVD / CISA KEV / OSV.dev / EPSS sync (Phase 5 + 14.5).
- `app/web.py` — Dashboard core (Phase 3): FastAPI + Jinja2 (+ HTMX via CDN).
- `app/ws_probe.py` — Generic WebSocket / Socket.IO probe.
- `app/zip_builder.py` — Deterministic stored-ZIP builder.
- `scripts/build_curriculum_index.py` — Generate curriculum/CURRICULUM_INDEX.md (A1 census + SKILL CARDs).
- `scripts/catalog_tree.py` — Render the research catalog as a standalone HTML tree.
- `scripts/check.py` — One local verification command: documentation freshness, tests and template syntax.
- `scripts/detector_levels.py` — Run a capability detector against every level of the local fixture.
- `scripts/gate.py` — Fast gate for a change: focused tests and generated docs.
- `scripts/pat_fetch.py` — Fetch agent-2's PAT half, classify text vs binary, write a manifest.
- `scripts/read_round_gh.py` — Round-1 items from the HackTricks source repo (current Markdown, not the
- `scripts/update_coverage.py` — Write ``labs/techniques/coverage.json`` from the classifier.
- `scripts/update_docs.py` — Generate navigation documentation from the current source without importing the app.
- `tests/_bypass_fixture.py` — Local HTTP fixture for the read-only bypass capabilities.
- `tests/capability_support.py` — Shared fixture transport for capability regression tests.
- `tests/pilot_buffy_fixture.py` — Shared mocked-HTTP fixture for the Buffy CVE pilot tests (no network).
- `tests/pilot_opencode_fixture.py` — Shared mocked-HTTP fixture for the opencode pilot tests (plus scope setup).
- `tests/test_a16_a35_a36.py` — A-16 fail counter/comment, A-35 validation order, A-36 auto_try refusal.
- `tests/test_a19_fallbacks.py` — A-19: in-house SQLi/XSS fallback probes when the binaries are blocked.
- `tests/test_a20_open_redirect.py` — A-20: generic open-redirect probe + discovered-param bridge.
- `tests/test_a21_cors_hygiene.py` — A-21: live-target CORS companion + cookie/CSP/HSTS hygiene checks.
- `tests/test_a22_upload.py` — A-22: two-request file-upload probe (inert marker + fetch-back).
- `tests/test_a23_engine.py` — A-23 / A-24 / A-28 / A-29 engine batch.
- `tests/test_a25_wiring.py` — A-25: stranded playbooks wired + applies_to declarations.
- `tests/test_a27_prefill.py` — A-27: stored sessions prefill the approve path without rendering values.
- `tests/test_a2a_agent_card_probe.py` — Current and legacy agent-card paths, a lookalike JSON, and a 404 host.
- `tests/test_a30_markers.py` — A-30: verdict-marker contracts pinned with the adapter snapshot machinery.
- `tests/test_a37_business_logic.py` — A-37: bounded suggest-only price-reflect business-logic lane.
- `tests/test_a38_session_workflow.py` — A-38 / MiMo 2.1-2.3: URL-param fixation probe and invalidation replay.
- `tests/test_a39_a40_ws_token.py` — A-39/A-40: header-class WS token, mandatory WS Origin, opt-in HTTP Origin.
- `tests/test_a41_persistence.py` — A-41: actual cross-process persistence, corruption and recovery admission.
- `tests/test_a6_jwt_controls.py` — A-6 negative twins for generic Bearer middleware and baseline failures.
- `tests/test_a9_a10_a14.py` — A-9 (reproduction draft), A-10 (render/export redaction boundary),
- `tests/test_absence_evidence.py` — G-17: a draft whose claim is ABSENCE must be able to observe absence.
- `tests/test_account_lockout_scope_probe.py` — Lockout scope: dossier, an account that keeps answering, a real lockout.
- `tests/test_account_setup.py` — Generic account provisioning: one explicit POST, never a credential store.
- `tests/test_accounts.py` — Test accounts belong to one project and one target — never global.
- `tests/test_active_web.py` — Local-fixture tests for app.active_web: true positives and clean negatives.
- `tests/test_active_web_controls.py` — Controls for active_web: safe default, per-check toggles, history, API/UI.
- `tests/test_active_web_cors_matrix.py` — CORS matrix: null and sibling-subdomain reflections, plus the URL spellings.
- `tests/test_active_web_graphql_post.py` — GraphQL introspection on a POST-only endpoint, without opening the gate.
- `tests/test_active_web_meta_refresh.py` — Regression: open redirect must see an HTML meta refresh, not only 3xx.
- `tests/test_adapters.py` — Phase 17 decision 6 — adapter contracts: bounded local probes, pinned
- `tests/test_api_schema_exposure_probe.py` — API schema exposure: three spellings of the same disclosure, plus controls.
- `tests/test_api_specs.py` — Phase 17 decision 9 — API schema import (OpenAPI / GraphQL / .well-known)
- `tests/test_api_version_rollback.py` — Older version, unknown-version control and hardened twin for the version probe.
- `tests/test_article_corpus.py` — One parametrized test over every article fixture.
- `tests/test_auth_crawl_har.py` — Phase 17 decision 8 — authenticated crawling + role-diff + passive HAR import.
- `tests/test_auth_stage.py` — Regression tests for the run-scoped authenticated-request stage.
- `tests/test_authenticated_cache_probe.py` — Five authenticated pages: private, shareable, silent, revalidated, denied.
- `tests/test_authlogin.py` — A1: operator-supplied authenticated testing.
- `tests/test_authz.py` — Real loopback authorization matrix, denial controls and pre-send refusals.
- `tests/test_authz_capture_url.py` — The authz bridge must skip malformed capture URLs, not crash the scan.
- `tests/test_authz_matrix.py` — Regression tests for the GET-only object-id + authorization matrix.
- `tests/test_autocomplete_probe.py` — Autocomplete: only password inputs without the attribute are reported.
- `tests/test_backup_file_probe.py` — Backup files: a real archive, a clean 404, and a soft-404 that answers HTML.
- `tests/test_backup_wsdl_checks.py` — Fixtures for the backup-file and WSDL checks (2026-11-12).
- `tests/test_body_format_guard.py` — Response content-type / header guards for body-format evidence (2026-10-27).
- `tests/test_bridge_queue.py` — The suggestion queue must describe probes, not pages.
- `tests/test_browser_auth.py` — Auth-header plumbing for the browser verifier.
- `tests/test_browser_client_probe.py` — Browser-backed client-side probes: unit proof plus one live page.
- `tests/test_browser_discovery.py` — Fake-page contracts for generic DOM route navigation.
- `tests/test_browser_discovery_collector.py` — Collector and bridge contracts for browser_discovery.
- `tests/test_browser_guard_port.py` — The browser guard's allowlist must be able to name a port.
- `tests/test_browser_layer.py` — Config, guard, instrumentation and the confirmation rule.
- `tests/test_browser_recorder.py` — Unit contracts for the browser discovery request recorder.
- `tests/test_browser_session_install.py` — A rejected cookie jar must stop the observation, not silently anonymise it.
- `tests/test_browser_token_keys.py` — The browser must not assume one localStorage key for the bearer token.
- `tests/test_bucket_listing_probe.py` — Object store: an open listing, a denial, an empty listing, no target.
- `tests/test_budget.py` — Real cross-process admission and deterministic cooldown state-machine tests.
- `tests/test_budget_http_transport.py` — budget_http.provider_urlopen: the provider pin is what keeps third-party
- `tests/test_budget_recovery.py` — A damaged request-budget store must not block every request forever.
- `tests/test_budget_store_doctor.py` — The store doctor must not inherit the failure it exists to repair.
- `tests/test_bypass_probes_collector.py` — The default-plan collector wiring for the read-only bypass modules.
- `tests/test_cache_deception_probe.py` — Cache deception: a gated dossier, a cached private page, a hardened twin.
- `tests/test_cache_poisoning_probe.py` — cache-poisoning-probe: critical live cache-key probe (operator directive 2026-10-20).
- `tests/test_cache_signal.py` — A cache-status HIT is the last gate before "confirmed cache poisoning".
- `tests/test_capability_admin_bfla.py` — Admin BFLA: OPTIONS is safe; DELETE runs only with explicit state-change opt-in.
- `tests/test_capability_balance_inflation.py` — Balance inflation: the client quantity, not the product price, drives the refund.
- `tests/test_capability_bola_identity.py` — BOLA identity proof: exact JSON scalar plus a soft-404 control.
- `tests/test_capability_bola_object_read.py` — BOLA object read: peer 2xx is a candidate, peer 403 is a negative.
- `tests/test_capability_bola_query_read.py` — BOLA query read: owner/peer replay of an id-named query parameter.
- `tests/test_capability_bola_transport.py` — BOLA reads follow the transport the server advertises, or prove ownership.
- `tests/test_capability_client_side_path_traversal.py` — Client-side path traversal: source + sink + prefix, and the guards that stop it.
- `tests/test_capability_coupon_sqli.py` — Coupon SQLi: a quote-triggered database error is confirmed, a clean echo is not.
- `tests/test_capability_dynamic_price.py` — Dynamic price: catalog first, create response second, profile last.
- `tests/test_capability_excessive_data.py` — Excessive data: peer object PII fields are reported, values are not.
- `tests/test_capability_graphql_object_read.py` — GraphQL object read: a peer 200 only counts when the object is proved.
- `tests/test_capability_intent.py` — A probe declares its intent; the HTTP method no longer decides it alone.
- `tests/test_capability_internal_property_read.py` — Internal property read: declared field confirms, heuristic stays candidate.
- `tests/test_capability_internal_property_update.py` — Internal property update: dossier by default; marker round-trip confirms.
- `tests/test_capability_jwt_alg_none.py` — JWT alg=none: dossier by default; a matching 2xx for the forged subject confirms.
- `tests/test_capability_jwt_preflight.py` — JWT preflight: expired or rejected sessions stop the check with a clear message.
- `tests/test_capability_mfa_trust_header.py` — The MFA trust-header branch, proved against the real loopback lab.
- `tests/test_capability_otp_reset_flow.py` — OTP reset: gated by default; a disclosed code is confirmed, not guessed.
- `tests/test_capability_refund_without_return.py` — Refund without return: dossier by default, exact credit delta when allowed.
- `tests/test_capability_secondary_object_reference.py` — Secondary object reference is dossier-only: it must never send the write.
- `tests/test_capability_session_path_segment.py` — Session tokens in the path: unbound, enforced, public, and the /bin dossier.
- `tests/test_capability_ssrf_url_fetch.py` — SSRF: dossier by default; the callback canary is the only confirmation.
- `tests/test_capability_static_alias_traversal.py` — Static alias traversal: a real outside file, a control, and the safe form.
- `tests/test_capability_suggestion.py` — A capability finding admits its playbook as a suggestion, not just a finding.
- `tests/test_capability_unauth_object_read.py` — Anonymous object read: no Authorization header, empty JSON is not evidence.
- `tests/test_captcha_reuse.py` — Fixtures for the captcha-reuse check (2026-11-12).
- `tests/test_capture_contradiction.py` — The capture may contradict a draft's own confirmation rule.
- `tests/test_capture_hints.py` — Unit tests for app/capture_hints.py.
- `tests/test_catalog_implementations.py` — No ``implemented`` pattern may be only a description.
- `tests/test_chains.py` — Unit tests for app/chains.py — the dependency contract, not the YAML.
- `tests/test_chains_no_double_use.py` — D-C: one finding must not satisfy two steps of the same chain.
- `tests/test_checkpoint_detail_2026_12_15.py` — C5: partial/failed collector reasons survive the scan in scan_checkpoints.detail.
- `tests/test_checks_evidence.py` — A-7/A-8 honest-evidence tests: full tool-log artifacts + structured fields.
- `tests/test_class_detectors_2026_11_11.py` — Fixtures for the three class detectors added on 2026-11-11.
- `tests/test_class_detectors_2026_11_14.py` — Fixtures for the 2026-11-14 class detectors.
- `tests/test_client_desync.py` — Client-side desync: a victim request cut by a declared Content-Length.
- `tests/test_cms_scan.py` — cms_scan (droopescan) and the ghauri manual-only contract.
- `tests/test_collector_capabilities.py` — Collector helpers: env gating, profile match, origin and finding mapping.
- `tests/test_collector_preflight.py` — Collector preflight: the tool's own help flag, and what a probe failure means.
- `tests/test_command_echo_probe.py` — The harmless echo is gated, confirms execution, and rejects reflection.
- `tests/test_command_injection_probe.py` — Command injection: a shell error is the signal, never an executed command.
- `tests/test_comment_disclosure_probe.py` — Comments: only the sensitive ones are reported, and the text is truncated.
- `tests/test_config_disclosure_probe.py` — Config disclosure: JSON, YAML, properties, public JSON, HTML, catch-all.
- `tests/test_config_surface.py` — config_surface: method/WebDAV/framing/policy evidence per route.
- `tests/test_confirmed_promotion.py` — A confirmed check must survive as a security finding, not just a log line.
- `tests/test_content_discovery_resume.py` — content_discovery budget-safe resume (2026-12-15).
- `tests/test_content_nikto_collectors.py` — content_discovery (feroxbuster/dirsearch), nikto_scan and paramspider.
- `tests/test_cookie_evidence.py` — Phase 2 / REQUEST-002: cookie attribute evidence, and its measured FP class.
- `tests/test_cookie_prefix_probe.py` — Cookie prefix rules: a conforming ``__Host-`` cookie is not a finding, and a
- `tests/test_cors_misconfig_probe.py` — CORS: reflected with credentials, reflected alone, wildcard, and fixed.
- `tests/test_coverage.py` — Tests for the service x technique coverage ledger (Track C).
- `tests/test_crawl_modes.py` — Dual-mode observation (operator rule 2026-10-24): anon + session, both.
- `tests/test_crawler_gateway.py` — The metered gateway is the transport half of crawler admission.
- `tests/test_crawler_retry_2026_12_15.py` — Regression tests for the crawler defects fixed on 2026-12-15.
- `tests/test_crawler_seed_budget.py` — بدون وصف على مستوى الملف
- `tests/test_credential_stuffing_probe.py` — Credential stuffing: dossier without approval, uniform answers, a throttle.
- `tests/test_credentials.py` — One credential store for every project, never in the DB or a report.
- `tests/test_crlf_reflection_probe.py` — CRLF reflection: canary-only header, a header that always fires, a hardened twin.
- `tests/test_crossdomain_policy_probe.py` — Policy surfaces: wildcard, named origins, absent, empty, unparsable, fallback.
- `tests/test_csp_execution_probe.py` — CSP execution: a same-origin JSONP script runs, while no CSP is negative.
- `tests/test_csp_nonce_reuse_probe.py` — CSP nonce: a static value is reused, a per-response value is not, cache HIT.
- `tests/test_csp_weakness_probe.py` — CSP: unsafe-inline plus a wildcard, a nonce policy, and an absent header.
- `tests/test_cspt_alias_lab.py` — Run both detectors against the loopback CSPT/alias lab on three levels each.
- `tests/test_csrf_execution_probe.py` — CSRF execution: low accepts any origin, medium checks Referer, token wins.
- `tests/test_csrf_form_surface_probe.py` — The CSRF surface is the form's structure, read once and never submitted.
- `tests/test_csrf_phpinfo_second_order.py` — Three read-only verdicts, each judged from the response it actually read.
- `tests/test_csrf_token_suppression.py` — A draft that says "no anti-CSRF token" must not fire when one is visible.
- `tests/test_css_injection_probe.py` — CSS injection: style block, style attribute, plain text, filtered braces.
- `tests/test_csv_injection_probe.py` — Three exports: armed, guarded, and one that drops the field.
- `tests/test_curriculum_index.py` — Curriculum census/card regression tests (A1).
- `tests/test_cypher_injection_probe.py` — Cypher injection: the engine's own error is the signal, never a MATCH.
- `tests/test_dalfox_verdict.py` — A tool verdict is a count, not an English sentence.
- `tests/test_dangling_markup_probe.py` — Dangling markup: a swallow, a closed attribute, an encoded tag, no echo.
- `tests/test_data_coverage.py` — Offline tests for the NVD / Exploit-DB data-coverage index.
- `tests/test_db_query_indexes.py` — Hot-path indexes: presence, query plan, and the lazy upgrade for old DBs.
- `tests/test_debug_surface_probe.py` — Management surfaces: a real signature, a bare 200, and a clean host.
- `tests/test_default_credentials_probe.py` — Default credentials: dossier without approval, one pass with it, a denying twin.
- `tests/test_desync.py` — Bounded framing checks: inert controls, admission, isolation and honest coverage.
- `tests/test_detection_probes.py` — Regression controls for the live-lab detection gaps; no external network.
- `tests/test_detector_levels_harness.py` — The four-level detector harness must keep every level where it belongs.
- `tests/test_differential.py` — Regression tests for app.differential: labels, masking, bounds, secrets.
- `tests/test_directory_listing_probe.py` — Directory listing: Apache-style, nginx-style, a denial, and derivation.
- `tests/test_disambiguation.py` — Tests for the probabilistic disambiguation layer.
- `tests/test_dns_recon_bounds.py` — Regression tests for dns_recon PTR bounds and run-context propagation.
- `tests/test_doc_copy_guard.py` — Documentation-copy guard: the artifact vs a quotation of it (2026-10-28).
- `tests/test_document_render_probe.py` — Four document renderers: raw, escaping, stripping, and one that hides text.
- `tests/test_dom_xss_csp.py` — A CSP refusal is evidence; a guess between "CSP or inert sink" is not.
- `tests/test_dotenv_exposure_probe.py` — A public .env is proven by key names, never by copying the values.
- `tests/test_email_header_injection_probe.py` — Email header injection: reflection is the oracle, never a sent message.
- `tests/test_encoder.py` — Encoder toolbox tests: codec round-trips, scan reuse, web UI and CLI.
- `tests/test_encoding_oracle.py` — `encoding-oracle-probe` could not be suggested on ANY target.
- `tests/test_endpoint_capture.py` — Registration-layer capture: once per endpoint, dual mode, priority backfill.
- `tests/test_endpoint_inputs.py` — Passive form/parameter extraction, inventory, matcher evidence, gated test.
- `tests/test_esi_marker_probe.py` — Three ESI surfaces: evaluating, echoing, and dropping the payload.
- `tests/test_etag_inode_probe.py` — ETag: the inode triple is the finding; a hex ETag is not.
- `tests/test_evidence.py` — Evidence acceptance: secrets before disk, immutable hashes, retention and failure modes.
- `tests/test_evidence_class.py` — Evidence class ([21]): a lead is not a finding and inventory is not noise.
- `tests/test_evidence_kind_gate.py` — Evidence-kind gate ([12]): a static document cannot feed an injection draft.
- `tests/test_explorer_ui_2026_12_22.py` — Endpoint explorer, parameters page, scan history and interceptor (2026-12-22).
- `tests/test_failure_marker_paging.py` — Failure marker outside the DB + paged project list.
- `tests/test_feature_flag_bypass_probe.py` — An invented flag name that changes the page means the client picks flags.
- `tests/test_firebase_rules_probe.py` — Firebase rules: a shallow read that succeeds is the proof; a denial is not.
- `tests/test_fixes_2026_12_15.py` — Regression tests for the 2026-12-13/14 defect audit (fixed 2026-12-15).
- `tests/test_force_gate.py` — بدون وصف على مستوى الملف
- `tests/test_form_probe.py` — form_probe: only GET forms, only real parameters, and a marker that must survive raw.
- `tests/test_format_string_probe.py` — A conversion that prints something is the finding; a literal echo is not.
- `tests/test_frame_protection_check.py` — Clickjacking is judged from headers, and only from a response that can carry them.
- `tests/test_frame_protection_probe.py` — Frame protection: no header, DENY, frame-ancestors, and the legacy form.
- `tests/test_framework_training.py` — Framework-training ingestion rollout.
- `tests/test_fuzzer_bundles.py` — Saved multi-source wordlist bundles: create, read, uniqueness, delete.
- `tests/test_fuzzer_web.py` — Fuzzer sources page: bundle round-trip and merge preview (no target traffic).
- `tests/test_fuzzer_words.py` — Wordlist manager: merge ordering, sort, regex filters, SecLists discovery.
- `tests/test_gate_script.py` — The fast gate must include the focused suites it claims to run.
- `tests/test_github_recon.py` — github_recon leak engines: trufflehog parser and clean skip behaviour.
- `tests/test_graph_external_2026_12_15.py` — B2: external hosts stay external in the graph data and are hidden by default.
- `tests/test_graphql_depth_probe.py` — GraphQL depth: schema-driven nesting, an unlimited twin and a limited one.
- `tests/test_graphql_introspection_probe.py` — GraphQL introspection: enabled, disabled, and an endpoint that is not GraphQL.
- `tests/test_graphql_probes.py` — GraphQL batching and three-alias amplification: accepted twins and controls.
- `tests/test_graphql_suggestion_probe.py` — GraphQL suggestions: a leaked field name, a plain error, and a gate.
- `tests/test_graphql_tls_collectors.py` — graphql_scan (graphql-cop) and tls_scan (testssl.sh) collectors.
- `tests/test_grpc_reflection_probe.py` — gRPC reflection probe: parser proof and a real h2c server.
- `tests/test_h2_header_injection.py` — HTTP/2 header injection: the naive converter propagates, the strict one does not.
- `tests/test_h2c_smuggling_probe.py` — An edge that forwards h2c upgrades, one that does not, and one that lets
- `tests/test_header_profiles.py` — Named request-header profiles: store, selection, injection and warnings.
- `tests/test_header_route_override.py` — header-route-override: class probe for X-Original-URL-style trust.
- `tests/test_heading_scope.py` — Heading masking under /docs/ must not swallow a real console.
- `tests/test_host_header_probe.py` — Host header: forwarded/host reflection, a fixed-host twin and a control header.
- `tests/test_host_title_gate.py` — “Live host” + HTTP 200 is not a vulnerability signal.
- `tests/test_http_methods_surface_probe.py` — Methods surface: WebDAV, a write-method list, a read-only route, silence.
- `tests/test_identity.py` — Tests for the identity / ownership / matrix planner (Track B).
- `tests/test_idor_anonymous_read.py` — An object served with no session is a finding; a login page is not.
- `tests/test_iis_shortname_echo.py` — IIS shortname: a custom 404 that echoes the path is not a differential.
- `tests/test_ingestion_batch_second_confirm.py` — Batch lane consent rule: AUTHN/SESS drafts must demand a second confirmation.
- `tests/test_instrumentation_canary.py` — The canary must be recognised after the page escapes it.
- `tests/test_instrumentation_syntax.py` — The instrumentation module must import without a SyntaxWarning.
- `tests/test_integration.py` — Local HTTP, persistence, evidence and lifecycle regression tests; no remote traffic.
- `tests/test_interactive_discovery.py` — Regression controls for the opt-in one-shot interactive form stage.
- `tests/test_jquery_extend_gadget.py` — jQuery 3.3.1 deep-extend gadget, reproduced in Chromium on Kali.
- `tests/test_jquery_extend_pp_probe.py` — jQuery extend pollution: the verdict comes from the running library.
- `tests/test_js_api_extraction.py` — Static JS API extraction: method + body field names, never values.
- `tests/test_js_client_rules.py` — Two client-side shapes: a message listener with no origin check and a
- `tests/test_js_sink_inventory.py` — Client-side sinks are inventory, not match evidence.
- `tests/test_js_source_versions.py` — A version is only useful if the URL shape that carries it is recognised.
- `tests/test_js_version_parse.py` — A version we cannot order must not look like a library with no CVEs.
- `tests/test_json_endpoint_precondition.py` — JSON/form-confusion checks need a served JSON document, not a form.
- `tests/test_jsonp_probe.py` — JSONP: a reflected callback, a fixed one, and a JavaScript non-wrapper.
- `tests/test_jsparse_templates.py` — بدون وصف على مستوى الملف
- `tests/test_jwt_claims_probe.py` — JWT claim review: alg=none, an external key URL, kid metacharacters, a clean token.
- `tests/test_lab_training_ground_truth.py` — Decision 17.11 acceptance tests: the training-lab ground-truth stage.
- `tests/test_ldap_idor_detectors.py` — Fixtures for the LDAP-injection and IDOR detectors (2026-11-11).
- `tests/test_ldap_injection_probe.py` — LDAP filter break: error signal, widened count, hardened and always-error twins.
- `tests/test_lfi_probe.py` — A-18: fuzz-hit class bridge + bounded lfi/path-traversal reflect probe.
- `tests/test_lfi_wrapper_probe.py` — PHP wrapper read: a base64 blob that decodes to `<?php` is the proof.
- `tests/test_llm_isolation.py` — A reviewer-restored format is evidence for its finding, not for the corpus.
- `tests/test_llm_surface_probe.py` — LLM surface: open catalogue, gated catalogue, empty catalogue and no route.
- `tests/test_llm_verdict.py` — The optional Anthropic gray-zone reviewer (app/llm_verdict.py).
- `tests/test_localdb.py` — بدون وصف على مستوى الملف
- `tests/test_location_evidence.py` — `hdr:location` is stable evidence, not an admission signal (2026-10-28).
- `tests/test_log_injection_probe.py` — Log injection: the sent line is in the view, absent, or has no viewer.
- `tests/test_login_identity_slot.py` — Which field a login form uses as the identity slot.
- `tests/test_logs.py` — Focused checks for the dashboard's redacted terminal log surface.
- `tests/test_mass_assignment_probe.py` — Mass assignment: dossier, a persisted privileged field, and an ignoring twin.
- `tests/test_match_all_token_index.py` — PD-2 regression: the token index must pick exactly the pairs a full scan picks.
- `tests/test_matcher_evidence.py` — Evidence-scoring matcher tests (2026-10-22 redesign).
- `tests/test_matrix_adapter.py` — Tests for the scope/session matrix adapter (Track D2).
- `tests/test_matrix_runner.py` — Tests for the matrix runner.
- `tests/test_matrix_runner_live.py` — Live integration test for the matrix runner.
- `tests/test_menu_routes.py` — menu_routes: a POST <select> menu declares routes the crawler cannot see.
- `tests/test_method_access_bypass_probe.py` — A guard written against GET only, and WebDAV answering PROPFIND.
- `tests/test_method_override_probe.py` — A header that changes the applied method is the finding.
- `tests/test_method_tampering_bypass.py` — HEAD-only method tampering, a missing-route control and a hardened twin.
- `tests/test_mfa_step_skip_probe.py` — MFA step skip: pre-OTP session served, still denied, and an open route.
- `tests/test_middleware_subrequest_bypass.py` — Three structural shapes of the same middleware bypass, plus controls.
- `tests/test_mitm_proxy_2026_12_22.py` — MITM proxy (mitmdump child + CA + intercept queue + Repeater hand-off).
- `tests/test_mixed_content_probe.py` — Mixed content: only an HTTPS page can mix, and the reference is the finding.
- `tests/test_multi_target.py` — Multi-target projects: one project, one scan per root, grouped results.
- `tests/test_mutation_gate.py` — The mutation gate: deny by default, never approve itself, always audit.
- `tests/test_negative_quantity_probe.py` — Three quote surfaces: a negative total, a rejection, and a flat total.
- `tests/test_new_capability_suggestions.py` — A detector that never surfaces is dead code.
- `tests/test_nosql_operator_probe.py` — NoSQL operator: widened result set, literal treatment, a count that never tracks.
- `tests/test_numeric_bounds_probe.py` — Numeric bounds: an accepted negative, a rejected range, a bad baseline.
- `tests/test_nvd_feed.py` — NVD gateway: the key, the pacing, the floor and the lock.
- `tests/test_oast.py` — OAST protocol interoperability fixture, consent, privacy and correlation.
- `tests/test_oauth_redirect_probe.py` — OAuth redirect_uri: an external Location, a hardened endpoint, a missing client.
- `tests/test_oauth_request_review_probe.py` — OAuth authorize review: missing state/PKCE, implicit flow, bad redirects.
- `tests/test_oauth_state_probe.py` — OAuth: an authorize request the page publishes is judged by the shared review.
- `tests/test_object_existence_oracle_probe.py` — Existence oracle: the same route must answer a known and an unknown id alike.
- `tests/test_object_ids.py` — Regression tests for the generic object-identifier grammar.
- `tests/test_oidc_discovery_probe.py` — OIDC discovery: a deprecated grant is the finding, not the document.
- `tests/test_oidc_tenant_path.py` — A tenant base path must reach its own discovery document, not the root one.
- `tests/test_onboarding.py` — Regression tests for the one-shot, gated onboarding POST.
- `tests/test_open_redirect_bypass_levels.py` — Before/after: the open-redirect spellings against three filter shapes.
- `tests/test_open_redirect_precondition.py` — A form field named `url` is not, by itself, a redirect sink.
- `tests/test_open_redirect_probe.py` — Open redirect: a Location the caller chose, a meta refresh, and a refusal.
- `tests/test_oracles.py` — Regression tests for app.oracles: every branch of the decision rule.
- `tests/test_origins.py` — بدون وصف على مستوى الملف
- `tests/test_orm_injection_probe.py` — ORM injection: the parser's own error is the signal, never a valid clause.
- `tests/test_pacing_regressions.py` — Pacing regressions measured on a live program (coindcx_vdp, 2026-12-13).
- `tests/test_padding_oracle_probe.py` — Padding oracle: dossier, a distinct padding error, and a generic rejection.
- `tests/test_param_discovery_deadline.py` — بدون وصف على مستوى الملف
- `tests/test_param_entity_decode.py` — G-14: an escaped ampersand must not invent a parameter.
- `tests/test_param_map.py` — The parameter map must separate "not read" from "read but silent".
- `tests/test_parameter_pollution_probe.py` — Three duplicate-parameter semantics, plus the two non-answers.
- `tests/test_parser_type_confusion_probe.py` — Parser type confusion: coerced spellings, a hardened twin, an unbounded route.
- `tests/test_passive_http_checks.py` — passive_http_checks must report what it measured, and only what it measured.
- `tests/test_password_reset_host_probe.py` — Reset host: dossier, a link built from X-Forwarded-Host, and a fixed link.
- `tests/test_path_normalization_bypass.py` — Normalization shapes of the same access-control bypass, plus controls.
- `tests/test_path_normalization_variants.py` — The normalization spellings a WAF and an origin can disagree about.
- `tests/test_pathways_shadow.py` — Regression tests for the promoted path-tree shadow integration.
- `tests/test_pattern_text_hygiene.py` — Recorded pattern text must not name a product, company or live domain.
- `tests/test_payment_link_probe.py` — Three payment links: anonymous with data, session-bound, and expired.
- `tests/test_pending_2026_11_12.py` — Unit regressions for the 2026-11-12 pending-row primitives.
- `tests/test_phase14.py` — Phase 14 detection-depth tests: one class per sub-section, offline fixtures only.
- `tests/test_phase16.py` — Phase 16 skill-system tests (16.1: schema v2 + filters + dual-dir loader).
- `tests/test_phase17.py` — Phase 17 regressions: real loopback evidence plus explicit negative controls.
- `tests/test_pilot_Buffy_apache_traversal.py` — Mocked-response tests for the CVE-2021-41773 pilot check. No network.
- `tests/test_pilot_Buffy_exchange_proxylogon.py` — Mocked-response tests for the CVE-2021-26855 pilot check. No network.
- `tests/test_pilot_Buffy_fortinet_auth_bypass.py` — Mocked-response tests for the CVE-2022-40684 pilot check. No network.
- `tests/test_pilot_Buffy_grafana_traversal.py` — Mocked-response tests for the CVE-2021-43798 pilot check. No network.
- `tests/test_pilot_Buffy_ivanti_auth_bypass.py` — Mocked-response tests for the CVE-2023-46805 pilot check. No network.
- `tests/test_pilot_Buffy_joomla_api_access.py` — Mocked-response tests for the CVE-2023-23752 pilot check. No network.
- `tests/test_pilot_Buffy_panos_auth_bypass.py` — Mocked-response tests for the CVE-2024-0012 pilot check. No network.
- `tests/test_pilot_Buffy_spring4shell.py` — Mocked-response tests for the CVE-2022-22965 pilot check. No network.
- `tests/test_pilot_Buffy_struts_s2045.py` — Mocked-response tests for the CVE-2017-5638 pilot check. No network.
- `tests/test_pilot_Buffy_superset_default_key.py` — Mocked-response tests for the CVE-2023-27524 pilot check. No network.
- `tests/test_pilot_Opencode2_2fa_simple_bypass.py` — Pilot batch 2 unit tests: 2FA first-factor bypass (mocked HTTP only).
- `tests/test_pilot_Opencode2_api_doc_exposure.py` — Pilot batch 2 unit tests: API documentation exposure (mocked HTTP only).
- `tests/test_pilot_Opencode2_api_mass_assignment.py` — Pilot batch 2 unit tests: checkout mass assignment (mocked HTTP only).
- `tests/test_pilot_Opencode2_api_sspp_query.py` — Pilot batch 2 unit tests: query-string SSPP (mocked HTTP only).
- `tests/test_pilot_Opencode2_api_unused_endpoint.py` — Pilot batch 2 unit tests: hidden API endpoint (mocked HTTP only).
- `tests/test_pilot_Opencode2_info_auth_bypass_header.py` — Pilot batch 2 unit tests: auth bypass via disclosed header (mocked HTTP).
- `tests/test_pilot_Opencode2_info_backup_source.py` — Pilot batch 2 unit tests: backup source disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode2_info_debug_page.py` — Pilot batch 2 unit tests: debug page disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode2_info_git_history.py` — Pilot batch 2 unit tests: Git history disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode2_websocket_cswsh.py` — Pilot batch 2 unit tests: CSWSH handshake (mocked HTTP only).
- `tests/test_pilot_Opencode3_cors_credentials.py` — Pilot batch 3 unit tests: CORS credentials (mocked HTTP only).
- `tests/test_pilot_Opencode3_graphql_introspection.py` — Pilot batch 3 unit tests: GraphQL introspection (mocked HTTP only).
- `tests/test_pilot_Opencode3_jwt_none_alg.py` — Pilot batch 3 unit tests: JWT alg none (mocked HTTP only).
- `tests/test_pilot_Opencode3_ldap_error_differential.py` — Pilot batch 3 unit tests: LDAP error differential (mocked HTTP only).
- `tests/test_pilot_Opencode3_oauth_redirect_uri.py` — Pilot batch 3 unit tests: OAuth redirect_uri (mocked HTTP only).
- `tests/test_pilot_Opencode3_open_redirect.py` — Pilot batch 3 unit tests: open redirect (mocked HTTP only).
- `tests/test_pilot_Opencode3_reflected_xss_marker.py` — Pilot batch 3 unit tests: reflected HTML marker (mocked HTTP only).
- `tests/test_pilot_Opencode3_sqli_boolean_differential.py` — Pilot batch 3 unit tests: boolean SQLi differential (mocked HTTP only).
- `tests/test_pilot_Opencode3_ssti_arithmetic.py` — Pilot batch 3 unit tests: SSTI arithmetic (mocked HTTP only).
- `tests/test_pilot_Opencode3_xxe_internal_entity.py` — Pilot batch 3 unit tests: internal XXE entity (mocked HTTP only).
- `tests/test_pilot_Opencode4_admin_case_bypass.py` — Pilot batch 4 unit tests: Admin case-variation bypass (mocked HTTP only).
- `tests/test_pilot_Opencode4_admin_dot_segment_bypass.py` — Pilot batch 4 unit tests: Admin dot-segment bypass (mocked HTTP only).
- `tests/test_pilot_Opencode4_admin_double_encoded_bypass.py` — Pilot batch 4 unit tests: Admin double-encoded bypass (mocked HTTP only).
- `tests/test_pilot_Opencode4_admin_double_slash_bypass.py` — Pilot batch 4 unit tests: Admin double-slash bypass (mocked HTTP only).
- `tests/test_pilot_Opencode4_admin_encoded_bypass.py` — Pilot batch 4 unit tests: Admin encoded-path bypass (mocked HTTP only).
- `tests/test_pilot_Opencode4_admin_semicolon_bypass.py` — Pilot batch 4 unit tests: Admin path-parameter bypass (mocked HTTP only).
- `tests/test_pilot_Opencode4_admin_static_extension_bypass.py` — Pilot batch 4 unit tests: Admin static-extension bypass (mocked HTTP only).
- `tests/test_pilot_Opencode4_admin_trailing_slash_bypass.py` — Pilot batch 4 unit tests: Admin trailing-slash bypass (mocked HTTP only).
- `tests/test_pilot_Opencode4_apache_server_status.py` — Pilot batch 4 unit tests: Apache server-status exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_api_version_disclosure.py` — Pilot batch 4 unit tests: API version disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode4_cache_control_missing_auth.py` — Pilot batch 4 unit tests: Authenticated page cacheable (mocked HTTP only).
- `tests/test_pilot_Opencode4_composer_json_exposed.py` — Pilot batch 4 unit tests: composer.json exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_content_type_confusion.py` — Pilot batch 4 unit tests: JSON body accepted as text/plain (mocked HTTP only).
- `tests/test_pilot_Opencode4_cookie_domain_broad.py` — Pilot batch 4 unit tests: Broad cookie Domain scope (mocked HTTP only).
- `tests/test_pilot_Opencode4_cors_expose_headers_wildcard.py` — Pilot batch 4 unit tests: CORS expose-headers wildcard (mocked HTTP only).
- `tests/test_pilot_Opencode4_cors_http_origin.py` — Pilot batch 4 unit tests: CORS cleartext origin reflection (mocked HTTP only).
- `tests/test_pilot_Opencode4_cors_methods_wildcard.py` — Pilot batch 4 unit tests: CORS methods wildcard (mocked HTTP only).
- `tests/test_pilot_Opencode4_cors_null_origin.py` — Pilot batch 4 unit tests: CORS null origin reflection (mocked HTTP only).
- `tests/test_pilot_Opencode4_cors_wildcard_credentials.py` — Pilot batch 4 unit tests: CORS wildcard with credentials (mocked HTTP only).
- `tests/test_pilot_Opencode4_csp_report_only.py` — Pilot batch 4 unit tests: CSP report-only mode (mocked HTTP only).
- `tests/test_pilot_Opencode4_csrf_token_invalid.py` — Pilot batch 4 unit tests: CSRF token not validated (mocked HTTP only).
- `tests/test_pilot_Opencode4_csrf_token_missing.py` — Pilot batch 4 unit tests: CSRF token missing on state change (mocked HTTP only).
- `tests/test_pilot_Opencode4_docker_compose_exposed.py` — Pilot batch 4 unit tests: docker-compose.yml exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_dockerfile_exposed.py` — Pilot batch 4 unit tests: Dockerfile exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_ds_store_exposed.py` — Pilot batch 4 unit tests: macOS .DS_Store exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_graphql_batching.py` — Pilot batch 4 unit tests: GraphQL query batching enabled (mocked HTTP only).
- `tests/test_pilot_Opencode4_graphql_get_query.py` — Pilot batch 4 unit tests: GraphQL GET query enabled (mocked HTTP only).
- `tests/test_pilot_Opencode4_graphql_suggestions.py` — Pilot batch 4 unit tests: GraphQL field suggestions enabled (mocked HTTP only).
- `tests/test_pilot_Opencode4_hg_requires_exposed.py` — Pilot batch 4 unit tests: Mercurial metadata exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_host_prefix_cookie_insecure.py` — Pilot batch 4 unit tests: __Host- cookie without Secure (mocked HTTP only).
- `tests/test_pilot_Opencode4_hsts_missing_on_https.py` — Pilot batch 4 unit tests: HSTS missing on HTTPS (mocked HTTP only).
- `tests/test_pilot_Opencode4_json_accepts_form.py` — Pilot batch 4 unit tests: JSON endpoint accepts form encoding (mocked HTTP only).
- `tests/test_pilot_Opencode4_jsonp_callback.py` — Pilot batch 4 unit tests: JSONP callback enabled (mocked HTTP only).
- `tests/test_pilot_Opencode4_method_override_header_bypass.py` — Pilot batch 4 unit tests: Admin method-override bypass (mocked HTTP only).
- `tests/test_pilot_Opencode4_method_override_param.py` — Pilot batch 4 unit tests: Form method override accepted (mocked HTTP only).
- `tests/test_pilot_Opencode4_nginx_stub_status.py` — Pilot batch 4 unit tests: nginx stub_status exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_package_json_exposed.py` — Pilot batch 4 unit tests: package.json exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_permissions_policy_missing.py` — Pilot batch 4 unit tests: Permissions-Policy missing (mocked HTTP only).
- `tests/test_pilot_Opencode4_rails_runtime_header.py` — Pilot batch 4 unit tests: Rails X-Runtime header (mocked HTTP only).
- `tests/test_pilot_Opencode4_referrer_policy_missing.py` — Pilot batch 4 unit tests: Referrer-Policy missing (mocked HTTP only).
- `tests/test_pilot_Opencode4_samesite_missing.py` — Pilot batch 4 unit tests: Session cookie SameSite missing (mocked HTTP only).
- `tests/test_pilot_Opencode4_server_banner_disclosure.py` — Pilot batch 4 unit tests: Server banner disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode4_svn_entries_exposed.py` — Pilot batch 4 unit tests: Subversion metadata exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_symfony_debug_token.py` — Pilot batch 4 unit tests: Symfony debug token header (mocked HTTP only).
- `tests/test_pilot_Opencode4_web_inf_web_xml_exposed.py` — Pilot batch 4 unit tests: WEB-INF/web.xml exposure (mocked HTTP only).
- `tests/test_pilot_Opencode4_x_aspnet_version_disclosure.py` — Pilot batch 4 unit tests: ASP.NET version disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode4_x_aspnetmvc_version_disclosure.py` — Pilot batch 4 unit tests: ASP.NET MVC version disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode4_x_generator_disclosure.py` — Pilot batch 4 unit tests: X-Generator disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode4_x_powered_by_disclosure.py` — Pilot batch 4 unit tests: X-Powered-By disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode4_x_rewrite_url_bypass.py` — Pilot batch 4 unit tests: Admin X-Rewrite-URL bypass (mocked HTTP only).
- `tests/test_pilot_Opencode_clickjacking.py` — Pilot unit tests: clickjacking frame protection (mocked HTTP only).
- `tests/test_pilot_Opencode_crlf_header_injection.py` — Pilot unit tests: CRLF response-header injection (mocked HTTP only).
- `tests/test_pilot_Opencode_error_disclosure.py` — Pilot unit tests: verbose error disclosure (mocked HTTP only).
- `tests/test_pilot_Opencode_host_header_auth_bypass.py` — Pilot unit tests: Host-header auth bypass (mocked HTTP only).
- `tests/test_pilot_Opencode_host_routing_ssrf.py` — Pilot unit tests: Host-header routing SSRF (mocked HTTP only).
- `tests/test_pilot_Opencode_method_access_control.py` — Pilot unit tests: method-based access control bypass (mocked HTTP only).
- `tests/test_pilot_Opencode_nosql.py` — Pilot unit tests: NoSQL injection detection (mocked HTTP only).
- `tests/test_pilot_Opencode_url_access_control.py` — Pilot unit tests: URL-based access control bypass (mocked HTTP only).
- `tests/test_pilot_Opencode_username_enum.py` — Pilot unit tests: username enumeration (mocked HTTP only).
- `tests/test_pilot_Opencode_web_cache_deception.py` — Pilot unit tests: web cache deception (mocked cache headers only).
- `tests/test_pilot_opencode3_adminer_panel.py` — Mocked tests for the opencode3 adminer_panel pilot (H1 #156511).
- `tests/test_pilot_opencode3_aem_crxde.py` — Mocked tests for the opencode3 aem_crxde pilot (H1 #1095830).
- `tests/test_pilot_opencode3_bash_history_file.py` — Mocked tests for the opencode3 bash_history_file pilot (H1 #801437).
- `tests/test_pilot_opencode3_celery_flower.py` — Mocked tests for the opencode3 celery_flower pilot (H1 #2264960).
- `tests/test_pilot_opencode3_coldfusion_admin.py` — Mocked tests for the opencode3 coldfusion_admin pilot (H1 #223948).
- `tests/test_pilot_opencode3_composer_lock.py` — Mocked tests for the opencode3 composer_lock pilot (H1 #294568).
- `tests/test_pilot_opencode3_cortex_api.py` — Mocked tests for the opencode3 cortex_api pilot (H1 #1258871).
- `tests/test_pilot_opencode3_couchdb_unauth.py` — Mocked tests for the opencode3 couchdb_unauth pilot (H1 #159536).
- `tests/test_pilot_opencode3_debug_credentials.py` — Mocked tests for the opencode3 debug_credentials pilot (H1 #3019290).
- `tests/test_pilot_opencode3_django_debug.py` — Mocked tests for the opencode3 django_debug pilot (H1 #2965143).
- `tests/test_pilot_opencode3_dockerignore.py` — Mocked tests for the opencode3 dockerignore pilot (H1 #2888001).
- `tests/test_pilot_opencode3_dropwizard_admin.py` — Mocked tests for the opencode3 dropwizard_admin pilot (H1 #651355).
- `tests/test_pilot_opencode3_elmah_axd.py` — Mocked tests for the opencode3 elmah_axd pilot (H1 #1139340).
- `tests/test_pilot_opencode3_f5_bigip_cookie.py` — Mocked tests for the opencode3 f5_bigip_cookie pilot (H1 #330716).
- `tests/test_pilot_opencode3_firebase_rt_db.py` — Mocked tests for the opencode3 firebase_rt_db pilot (H1 #736283).
- `tests/test_pilot_opencode3_flink_dashboard.py` — Mocked tests for the opencode3 flink_dashboard pilot (H1 #1262907).
- `tests/test_pilot_opencode3_frontpage_vti.py` — Mocked tests for the opencode3 frontpage_vti pilot (H1 #761617).
- `tests/test_pilot_opencode3_golang_expvar.py` — Mocked tests for the opencode3 golang_expvar pilot (H1 #1650035).
- `tests/test_pilot_opencode3_groovy_console.py` — Mocked tests for the opencode3 groovy_console pilot (H1 #672243).
- `tests/test_pilot_opencode3_haproxy_stats.py` — Mocked tests for the opencode3 haproxy_stats pilot (H1 #1884372).
- `tests/test_pilot_opencode3_htaccess.py` — Mocked tests for the opencode3 htaccess pilot (H1 #1241849).
- `tests/test_pilot_opencode3_iis_service_cnf.py` — Mocked tests for the opencode3 iis_service_cnf pilot (H1 #767066).
- `tests/test_pilot_opencode3_influxdb_debug.py` — Mocked tests for the opencode3 influxdb_debug pilot (H1 #1643962).
- `tests/test_pilot_opencode3_keybase_txt.py` — Mocked tests for the opencode3 keybase_txt pilot (H1 #1027949).
- `tests/test_pilot_opencode3_kiwi_tcms.py` — Mocked tests for the opencode3 kiwi_tcms pilot (H1 #968402).
- `tests/test_pilot_opencode3_kubernetes_api.py` — Mocked tests for the opencode3 kubernetes_api pilot (H1 #455645).
- `tests/test_pilot_opencode3_laravel_ignition.py` — Mocked tests for the opencode3 laravel_ignition pilot (H1 #2765259).
- `tests/test_pilot_opencode3_maildev_webui.py` — Mocked tests for the opencode3 maildev_webui pilot (H1 #1067547).
- `tests/test_pilot_opencode3_mailmap_file.py` — Mocked tests for the opencode3 mailmap_file pilot (H1 #2853023).
- `tests/test_pilot_opencode3_phppgadmin_panel.py` — Mocked tests for the opencode3 phppgadmin_panel pilot (H1 #463177).
- `tests/test_pilot_opencode3_phpunit_config.py` — Mocked tests for the opencode3 phpunit_config pilot (H1 #543775).
- `tests/test_pilot_opencode3_presto_coordinator.py` — Mocked tests for the opencode3 presto_coordinator pilot (H1 #266766).
- `tests/test_pilot_opencode3_s3cmd_attrs.py` — Mocked tests for the opencode3 s3cmd_attrs pilot (H1 #262649).
- `tests/test_pilot_opencode3_sentry_instance.py` — Mocked tests for the opencode3 sentry_instance pilot (H1 #697512).
- `tests/test_pilot_opencode3_sharepoint_web_services.py` — Mocked tests for the opencode3 sharepoint_web_services pilot (H1 #300539).
- `tests/test_pilot_opencode3_sidekiq_dashboard.py` — Mocked tests for the opencode3 sidekiq_dashboard pilot (H1 #1405673).
- `tests/test_pilot_opencode3_slinky_admin_panel.py` — Mocked tests for the opencode3 slinky_admin_panel pilot (H1 #808762).
- `tests/test_pilot_opencode3_sonarqube_open.py` — Mocked tests for the opencode3 sonarqube_open pilot (H1 #947946).
- `tests/test_pilot_opencode3_splunk_open.py` — Mocked tests for the opencode3 splunk_open pilot (H1 #1860905).
- `tests/test_pilot_opencode3_spring_actuator.py` — Mocked tests for the opencode3 spring_actuator pilot (H1 #1019367).
- `tests/test_pilot_opencode3_spring_boot_admin.py` — Mocked tests for the opencode3 spring_boot_admin pilot (H1 #1417635).
- `tests/test_pilot_opencode3_tinypilot_kvm.py` — Mocked tests for the opencode3 tinypilot_kvm pilot (H1 #2633988).
- `tests/test_pilot_opencode3_tomcat_examples.py` — Mocked tests for the opencode3 tomcat_examples pilot (H1 #1560149).
- `tests/test_pilot_opencode3_trace_axd.py` — Mocked tests for the opencode3 trace_axd pilot (H1 #519418).
- `tests/test_pilot_opencode3_unauth_health.py` — Mocked tests for the opencode3 unauth_health pilot (H1 #3249406).
- `tests/test_pilot_opencode3_vault_unauth.py` — Mocked tests for the opencode3 vault_unauth pilot (H1 #519044).
- `tests/test_pilot_opencode3_vscode_launch.py` — Mocked tests for the opencode3 vscode_launch pilot (H1 #2997774).
- `tests/test_pilot_opencode3_webcenter_tools.py` — Mocked tests for the opencode3 webcenter_tools pilot (H1 #164581).
- `tests/test_pilot_opencode3_wp_rest_users.py` — Mocked tests for the opencode3 wp_rest_users pilot (H1 #1735586).
- `tests/test_pilot_opencode3_xmlrpc_methods.py` — Mocked tests for the opencode3 xmlrpc_methods pilot (H1 #773888).
- `tests/test_pilot_opencode_actuator.py` — Mocked tests for the opencode Spring-actuator pilot (H1 #1662474).
- `tests/test_pilot_opencode_adminer_login_page_reachable.py` — Pilot acceptance: Adminer Login Page Reachable.
- `tests/test_pilot_opencode_alertmanager_api_endpoint_exposure.py` — Pilot acceptance: Alertmanager API Endpoint Exposure.
- `tests/test_pilot_opencode_apache_server_info_exposure.py` — Pilot acceptance: Apache mod_info page exposure.
- `tests/test_pilot_opencode_appsettings_json_file_exposure.py` — Pilot acceptance: ASP.NET Appsettings JSON Anonymous Read.
- `tests/test_pilot_opencode_auth_response_cacheable.py` — Pilot acceptance: authenticated response without anti-caching headers.
- `tests/test_pilot_opencode_aws_access_key_pattern_scan.py` — Pilot acceptance: AWS Access Key Pattern Scan.
- `tests/test_pilot_opencode_aws_credentials_file_exposure.py` — Pilot acceptance: AWS Shared Credentials File Anonymous Read.
- `tests/test_pilot_opencode_cache_deception.py` — Mocked tests for the opencode web-cache-deception pilot (H1 #1271944).
- `tests/test_pilot_opencode_clientaccesspolicy_file_exposure.py` — Pilot acceptance: Silverlight clientaccesspolicy File Exposure.
- `tests/test_pilot_opencode_coldfusion_administrator_reachable.py` — Pilot acceptance: ColdFusion Administrator Reachable.
- `tests/test_pilot_opencode_composer_manifest_exposure.py` — Pilot acceptance: PHP Composer Manifest Anonymous Read.
- `tests/test_pilot_opencode_consul_web_ui_reachable.py` — Pilot acceptance: Consul Web UI Reachable.
- `tests/test_pilot_opencode_cookie_flags_missing.py` — Pilot acceptance: session cookie attribute hygiene.
- `tests/test_pilot_opencode_couchdb_all_dbs_exposure.py` — Pilot acceptance: CouchDB _all_dbs anonymous database-name listing.
- `tests/test_pilot_opencode_crlf.py` — Mocked tests for the opencode CRLF pilot check (H1 #2147132).
- `tests/test_pilot_opencode_crlf_canary_probe.py` — Pilot acceptance: CRLF response-header injection canary probe.
- `tests/test_pilot_opencode_crossdomain_wildcard.py` — Pilot acceptance: crossdomain.xml wildcard trust.
- `tests/test_pilot_opencode_cvs_root_file_exposure.py` — Pilot acceptance: CVS Root File Anonymous Read.
- `tests/test_pilot_opencode_debug_log.py` — Mocked tests for the opencode debug.log pilot (H1 #775504).
- `tests/test_pilot_opencode_dir_listing.py` — Mocked tests for the opencode directory-listing pilot (H1 #1948562).
- `tests/test_pilot_opencode_directory_listing.py` — Pilot acceptance: web-root autoindex / directory-listing exposure.
- `tests/test_pilot_opencode_docker_compose_file_exposure.py` — Pilot acceptance: Docker Compose File Anonymous Read.
- `tests/test_pilot_opencode_docker_config_auth_file_exposure.py` — Pilot acceptance: Docker Config Auth File Anonymous Read.
- `tests/test_pilot_opencode_docker_registry.py` — Mocked tests for the opencode Docker-registry pilot (H1 #179103).
- `tests/test_pilot_opencode_dockerfile_exposure.py` — Pilot acceptance: Dockerfile served from the web root.
- `tests/test_pilot_opencode_ds_store.py` — Mocked tests for the opencode .DS_Store pilot (H1 #142549).
- `tests/test_pilot_opencode_ds_store_exposure.py` — Pilot acceptance: .DS_Store exposure.
- `tests/test_pilot_opencode_elasticsearch.py` — Mocked tests for the opencode Elasticsearch pilot (H1 #2231261).
- `tests/test_pilot_opencode_email_address_disclosure_scan.py` — Pilot acceptance: Email Address Disclosure Scan.
- `tests/test_pilot_opencode_env_file_exposed.py` — Pilot acceptance: exposed .env file anonymous read.
- `tests/test_pilot_opencode_etcd_v2_keyspace_anonymous_read.py` — Pilot acceptance: etcd v2 Keyspace Anonymous Read.
- `tests/test_pilot_opencode_gemfile_lock_exposure.py` — Pilot acceptance: Ruby Gemfile Lock Anonymous Read.
- `tests/test_pilot_opencode_git_config_exposed.py` — Pilot acceptance: exposed .git/config anonymous read.
- `tests/test_pilot_opencode_git_exposure.py` — Mocked tests for the opencode git-config pilot (H1 #248693).
- `tests/test_pilot_opencode_gitea_home_page_reachable.py` — Pilot acceptance: Gitea Home Page Reachable.
- `tests/test_pilot_opencode_google_api_key_pattern_scan.py` — Pilot acceptance: Google API Key Pattern Scan.
- `tests/test_pilot_opencode_grafana.py` — Mocked tests for the opencode Grafana pilot (H1 #764731).
- `tests/test_pilot_opencode_haproxy_stats_page_anonymous_access.py` — Pilot acceptance: HAProxy Stats Page Anonymous Access.
- `tests/test_pilot_opencode_harbor_registry_api_anonymous.py` — Pilot acceptance: Harbor Registry API Anonymous.
- `tests/test_pilot_opencode_hpp.py` — Mocked tests for the opencode parameter-pollution pilot (H1 #298265).
- `tests/test_pilot_opencode_hsts_weak_policy.py` — Pilot acceptance: weak HSTS policy (short max-age).
- `tests/test_pilot_opencode_htaccess_file_exposure.py` — Pilot acceptance: Apache .htaccess File Anonymous Read.
- `tests/test_pilot_opencode_html_comment_sensitive_marker_scan.py` — Pilot acceptance: HTML Comment Sensitive Marker Scan.
- `tests/test_pilot_opencode_htpasswd_file_exposure.py` — Pilot acceptance: Apache .htpasswd Hash File Anonymous Read.
- `tests/test_pilot_opencode_https_redirect_missing.py` — Pilot acceptance: HTTP-to-HTTPS redirect missing.
- `tests/test_pilot_opencode_idea_workspace_file_exposure.py` — Pilot acceptance: JetBrains IDEA Workspace File Anonymous Read.
- `tests/test_pilot_opencode_idor_reachability.py` — Pilot acceptance: horizontal resource reachability (IDOR probe).
- `tests/test_pilot_opencode_iis_web_config_exposure.py` — Pilot acceptance: IIS web.config exposure.
- `tests/test_pilot_opencode_insecure_form_action_scan.py` — Pilot acceptance: Insecure HTTP Form Action Scan.
- `tests/test_pilot_opencode_java_web_inf_exposure.py` — Pilot acceptance: WEB-INF/web.xml exposure.
- `tests/test_pilot_opencode_jenkins_script.py` — Mocked tests for the opencode Jenkins-script pilot (H1 #1492447).
- `tests/test_pilot_opencode_jolokia_jmx_http_endpoint_exposure.py` — Pilot acceptance: Jolokia JMX HTTP Endpoint Exposure.
- `tests/test_pilot_opencode_jsonp_endpoint.py` — Pilot acceptance: JSONP callback endpoint reflection.
- `tests/test_pilot_opencode_kibana_app_endpoint_reachable.py` — Pilot acceptance: Kibana App Endpoint Reachable.
- `tests/test_pilot_opencode_kubeconfig_file_exposure.py` — Pilot acceptance: Kubernetes Kubeconfig File Anonymous Read.
- `tests/test_pilot_opencode_mercurial_hgrc_file_exposure.py` — Pilot acceptance: Mercurial hgrc File Anonymous Read.
- `tests/test_pilot_opencode_methods_allow.py` — Mocked tests for the opencode methods-allow pilot (H1 #8242).
- `tests/test_pilot_opencode_mixed_content_inclusion.py` — Pilot acceptance: active mixed content on an HTTPS page.
- `tests/test_pilot_opencode_mongo_express_ui_reachable.py` — Pilot acceptance: Mongo Express UI Reachable.
- `tests/test_pilot_opencode_mysql_mycnf_file_exposure.py` — Pilot acceptance: MySQL Client Config File Anonymous Read.
- `tests/test_pilot_opencode_netrc_file_exposure.py` — Pilot acceptance: netrc Credentials File Anonymous Read.
- `tests/test_pilot_opencode_nginx_alias.py` — Mocked tests for the opencode nginx-alias pilot (H1 #317201).
- `tests/test_pilot_opencode_nginx_stub_status_anonymous_access.py` — Pilot acceptance: nginx stub_status Anonymous Access.
- `tests/test_pilot_opencode_npmrc_file_exposure.py` — Pilot acceptance: npm Auth Configuration File Anonymous Read.
- `tests/test_pilot_opencode_oauth_state.py` — Mocked tests for the opencode oauth-state pilot (H1 #2688).
- `tests/test_pilot_opencode_original_url_bypass.py` — Mocked tests for the opencode original-url ACL bypass pilot (H1 #737323).
- `tests/test_pilot_opencode_package_manifest_exposure.py` — Pilot acceptance: package.json manifest exposure.
- `tests/test_pilot_opencode_password_autocomplete_attribute_scan.py` — Pilot acceptance: Password Field Autocomplete Attribute Scan.
- `tests/test_pilot_opencode_php_fpm_status_page_anonymous_access.py` — Pilot acceptance: PHP-FPM Status Page Anonymous Access.
- `tests/test_pilot_opencode_phpinfo.py` — Mocked tests for the opencode phpinfo pilot (H1 #907701).
- `tests/test_pilot_opencode_phpinfo_exposure.py` — Pilot acceptance: phpinfo() page exposure.
- `tests/test_pilot_opencode_phpmyadmin_login_reachable.py` — Pilot acceptance: phpMyAdmin Login Page Reachable.
- `tests/test_pilot_opencode_plesk_login_reachable.py` — Pilot acceptance: Plesk Login Page Reachable.
- `tests/test_pilot_opencode_pma_config_file_exposure.py` — Pilot acceptance: phpMyAdmin Config File Anonymous Read.
- `tests/test_pilot_opencode_pprof.py` — Mocked tests for the opencode pprof pilot (H1 #1385906).
- `tests/test_pilot_opencode_private_ip_disclosure_scan.py` — Pilot acceptance: Private IP Address Disclosure Scan.
- `tests/test_pilot_opencode_prometheus.py` — Mocked tests for the opencode Prometheus pilot (H1 #1200583).
- `tests/test_pilot_opencode_prometheus_metrics_exposure.py` — Pilot acceptance: Prometheus metrics endpoint exposure.
- `tests/test_pilot_opencode_rabbitmq.py` — Mocked tests for the opencode RabbitMQ pilot (H1 #753602).
- `tests/test_pilot_opencode_reverse_tabnabbing_link_scan.py` — Pilot acceptance: Reverse Tabnabbing Link Analysis.
- `tests/test_pilot_opencode_rfd.py` — Mocked tests for the opencode reflected-file-download pilot (H1 #158505).
- `tests/test_pilot_opencode_robots_txt_disallow.py` — Pilot acceptance: robots.txt sensitive Disallow disclosure.
- `tests/test_pilot_opencode_s3_listing.py` — Mocked tests for the opencode S3-listing pilot (H1 #778931).
- `tests/test_pilot_opencode_security_headers_missing.py` — Pilot acceptance: missing response security headers.
- `tests/test_pilot_opencode_server_banner.py` — Mocked tests for the opencode server-banner pilot (H1 #215372).
- `tests/test_pilot_opencode_server_banner_disclosure.py` — Pilot acceptance: server version banner disclosure.
- `tests/test_pilot_opencode_server_status_exposure.py` — Pilot acceptance: Apache mod_status page exposure.
- `tests/test_pilot_opencode_solr_admin.py` — Mocked tests for the opencode Solr-admin pilot (H1 #822002).
- `tests/test_pilot_opencode_sonarqube_login_page_reachable.py` — Pilot acceptance: SonarQube Login Page Reachable.
- `tests/test_pilot_opencode_source_map_exposure.py` — Pilot acceptance: source-map file exposure.
- `tests/test_pilot_opencode_sri_missing.py` — Pilot acceptance: Subresource Integrity missing on external assets.
- `tests/test_pilot_opencode_svn_entries_file_exposure.py` — Pilot acceptance: Subversion Entries File Anonymous Read.
- `tests/test_pilot_opencode_svn_wc_db_exposure.py` — Pilot acceptance: .svn/wc.db exposure.
- `tests/test_pilot_opencode_swagger.py` — Mocked tests for the opencode Swagger-UI pilot (H1 #1736466).
- `tests/test_pilot_opencode_takeover.py` — Mocked tests for the opencode subdomain-takeover pilot (H1 #665398).
- `tests/test_pilot_opencode_terraform_state_file_exposure.py` — Pilot acceptance: Terraform State File Anonymous Read.
- `tests/test_pilot_opencode_tomcat_manager.py` — Mocked tests for the opencode Tomcat-manager pilot (H1 #1364022).
- `tests/test_pilot_opencode_unauth_protected.py` — Mocked tests for the opencode unauth-protected-reachability pilot (H1 #992618).
- `tests/test_pilot_opencode_user_enum_reset.py` — Mocked tests for the opencode password-reset-enumeration pilot (H1 #806151).
- `tests/test_pilot_opencode_username_enumeration.py` — Pilot acceptance: login username enumeration differential.
- `tests/test_pilot_opencode_verbose_error_disclosure.py` — Pilot acceptance: verbose error / stack-trace disclosure scan.
- `tests/test_pilot_opencode_vscode_sftp_file_exposure.py` — Pilot acceptance: VS Code SFTP Config File Anonymous Read.
- `tests/test_pilot_opencode_weblogic_admin_console_reachable.py` — Pilot acceptance: WebLogic Admin Console Reachable.
- `tests/test_pilot_opencode_wordpress_readme_version_disclosure.py` — Pilot acceptance: WordPress Readme Version Disclosure.
- `tests/test_pilot_opencode_wordpress_rest_users_exposure.py` — Pilot acceptance: WordPress REST API users endpoint anonymous listing.
- `tests/test_pilot_opencode_wp_config_source_served_check.py` — Pilot acceptance: WordPress wp-config Source Served Check.
- `tests/test_pilot_opencode_xff_bypass.py` — Mocked tests for the opencode XFF-bypass pilot (H1 #1011767).
- `tests/test_pilot_opencode_xmlrpc_endpoint_enabled.py` — Pilot acceptance: WordPress XML-RPC endpoint enabled.
- `tests/test_pilot_opencode_xpath_injection.py` — Pilot acceptance: XPath injection error-based differential probe.
- `tests/test_playbook_capability_keywords.py` — The two cycle-1 playbook defects stay fixed.
- `tests/test_playbook_category_enum.py` — Guard: no shipped playbook may be silently dead on the category enum.
- `tests/test_playbook_new_scenario.py` — The UI path for adding one scenario by hand: no write-up, no model call.
- `tests/test_policy_suite.py` — Policy suite branch controls, cleanup, redaction and bounded execution.
- `tests/test_port_aware_collectors.py` — Port-qualified projects must not be probed on the default ports.
- `tests/test_port_target_scope.py` — A target that names a port must crawl that port.
- `tests/test_post_probe.py` — post_probe must never POST without an explicit allowlist entry.
- `tests/test_price_stored_header.py` — Business-logic and stored-header checks, and the mapping-table override.
- `tests/test_prioritization.py` — Pinned SSVC, feed freshness and graph hypotheses never imply execution.
- `tests/test_privilege_parameter_probe.py` — Privilege flag, specificity control and hardened twin for the flag probe.
- `tests/test_probe_capabilities.py` — Generic probe engine, WebSocket probe and ZIP builder tests.
- `tests/test_project_index_row.py` — The projects index must cost one connection per project, not five.
- `tests/test_project_settings.py` — بدون وصف على مستوى الملف
- `tests/test_prssi_probe.py` — PRSSI: a relative @import is a candidate, an absolute one is not.
- `tests/test_prune.py` — Retention pruning: only old run directories, dry-run by default.
- `tests/test_quote_error_signal.py` — A quote that breaks the query IS injection evidence.
- `tests/test_quote_reject_gate.py` — A value the application refuses is not an injection candidate.
- `tests/test_race.py` — Race detection acceptance, real parallel sends and atomic budget admission.
- `tests/test_race_window.py` — Race runner: real sockets, real timing, and a control that can fail.
- `tests/test_reconcile_log_message.py` — The interrupted-scan log line must say which kind of death it saw.
- `tests/test_reconcile_loop.py` — Round 4: interrupted scans must be closed while the server keeps running.
- `tests/test_referer_bypass.py` — Referer-only access control, its hardened twin and the any-Referer control.
- `tests/test_reflected_file_download_probe.py` — Three download surfaces: reflected filename, fixed filename, and inline.
- `tests/test_reflected_json_verdict.py` — Escaped in JSON is not the same as safe.
- `tests/test_reflected_script_cookie.py` — The operator's session cookie must actually reach the request.
- `tests/test_reflection_probe.py` — Reflection probe: raw HTML, attribute breakout, escaped twin, absent frame.
- `tests/test_reflection_xxe_detectors.py` — Fixtures for the reflection and XXE detectors (2026-11-11).
- `tests/test_regressions.py` — Offline regressions. No remote target traffic and no writes to engagement databases.
- `tests/test_remember_token_probe.py` — Five tokens: reversible pair, username, opaque, JWT, and none.
- `tests/test_report_sarif.py` — SARIF export: valid shape, assessed levels, one rule per kind, redaction.
- `tests/test_request_model.py` — Request model coverage for query, form and JSON carriers.
- `tests/test_research_sources.py` — The research-source catalog must stay complete and point at real files.
- `tests/test_response_header_override_probe.py` — The header-override probe reads one response against another, nothing else.
- `tests/test_response_splitting_probe.py` — Response splitting: a second status line in one response, and an encoding twin.
- `tests/test_restart.py` — Self-restart (app/restart.py + app/_restart_worker.py): command
- `tests/test_retest_report.py` — Phase 17 decision 10 — retest lifecycle and report templates.
- `tests/test_robots_disclosure_probe.py` — robots.txt: the finding is the disclosed path, not the file's existence.
- `tests/test_robots_evidence.py` — G-16: a robots.txt is a finding for what it DISALLOWS, not for existing.
- `tests/test_robots_routes.py` — robots_routes: robots.txt and sitemap routes are extracted and GET-tested.
- `tests/test_round3_batch.py` — Round-3 batch contract tests: explicit format claims and chain corpus shape.
- `tests/test_round5_fixes.py` — Regression tests for the 2026-12-09 precision and compliance round.
- `tests/test_rounding_probe.py` — Rounding: truncating, rounding-up and integer-only quote endpoints.
- `tests/test_rsql_injection_probe.py` — Three filter surfaces: a wildcard that widens, one that does not, one rejected.
- `tests/test_runner_stdin_and_xst_scope.py` — Regressions from the 2026-11-12 PracticeB mapping run.
- `tests/test_saml_metadata_probe.py` — SAML metadata: signing waived, SHA-1 only, a hardened twin, non-XML.
- `tests/test_saml_response_probe.py` — SAML assertion review is offline: no request leaves the process.
- `tests/test_saml_wrap_probe.py` — SAML signature wrapping: clean, wrapped, duplicate-ID and DOCTYPE inputs.
- `tests/test_scan_liveness_status.py` — The status API must distinguish a working scan from a dead-beat one.
- `tests/test_scan_owner_reconcile.py` — G-28: reconcile closes only scans whose scan thread is really gone.
- `tests/test_scan_session.py` — Session-bound scan pipeline (operator directive: wire sessions into scans).
- `tests/test_scan_targets_2026_12_15.py` — P3: a collector works only on the hosts of its own scan target.
- `tests/test_scheduler_watchlist.py` — Scheduled watchlist sync: due rule and meta bookkeeping (no network).
- `tests/test_scope_auto.py` — Automatic scope selection must not erase explicit deny rules.
- `tests/test_scope_nul_byte_decision.py` — The scope normalizer refuses ``%00`` by decision, not by accident.
- `tests/test_scope_policy.py` — Deny-first URL/path policy and offline import acceptance.
- `tests/test_seclists_detection.py` — SecLists is optional; when present it must appear in the inventory.
- `tests/test_second_order_write.py` — Second-order canary write: one bounded POST, then read-only sink GETs.
- `tests/test_secret_pattern_probe.py` — Secret shapes: a served key is redacted, a documented example is not a finding.
- `tests/test_security_headers_isolation.py` — WSTG 06/12: a page that opens a window and sends no COOP.
- `tests/test_security_headers_probe.py` — Security headers: the finding is the missing name, not the page.
- `tests/test_serialized_blob_probe.py` — Serialized blobs: a Java cookie, a ViewState form, a plain twin, a gate.
- `tests/test_service_worker_import_probe.py` — Cross-origin importScripts is the finding; a same-origin import is normal.
- `tests/test_services.py` — Schema-v3 migration, rollback, service isolation and event accounting.
- `tests/test_session_fixation_probe.py` — Session fixation: dossier, an identifier that survives login, and rotation.
- `tests/test_session_ipv6.py` — IPv6 targets must be able to hold a session.
- `tests/test_session_storage_seed.py` — Operator-supplied localStorage seed for SPA sessions (client_storage live).
- `tests/test_shell_fixes_2026_12_15.py` — Regression tests for the 2026-12-15 _shell.py fixes.
- `tests/test_signal_overrides.py` — Deterministic signal overrides (operator directive, 2026-10-21).
- `tests/test_silent_failures.py` — Infrastructure failures must be loud, not an empty result (2026-10-28).
- `tests/test_source_map_inline.py` — A source map embedded in the bundle is readable without a second request.
- `tests/test_source_map_probe.py` — Source maps: a readable map with sourcesContent, a 404, and no reference.
- `tests/test_sri_probe.py` — SRI: a cross-origin script without integrity is the finding.
- `tests/test_sse_stream_probe.py` — SSE: a stream the page subscribes to is judged by what arrives anonymously.
- `tests/test_ssi_injection_probe.py` — Three SSI surfaces: evaluating, echoing, and dropping the directive.
- `tests/test_ssrf_xxe.py` — A-17: SSRF/XXE OAST-assisted probes.
- `tests/test_ssti_probe.py` — SSTI probe: three engine syntaxes, a literal twin and an absent field.
- `tests/test_ssti_verdict.py` — SSTI must not be confirmed by a number that was already on the page.
- `tests/test_step8_completion.py` — STEP8 negative controls: policy claims, authenticated replay and remote-mode edges.
- `tests/test_step8_operations.py` — Local diagnostics and operator tool-layout regression tests.
- `tests/test_subdomain_enum_policy_fallback.py` — A policy-refused subfinder must fall through to the free passive source.
- `tests/test_subdomain_label_brute.py` — Regression tests for the thin-CT label fallback (TrueLayer round, 2026-12-08).
- `tests/test_subprocess_hygiene.py` — Static hygiene rules for the test suite (2026-11-07).
- `tests/test_suggestion_canonical.py` — One endpoint is one suggestion slot, whatever the crawl called it.
- `tests/test_suggestion_dedupe.py` — The suggestions queue shows slots, not finding rows (operator directive 2026-11-10).
- `tests/test_suggestion_noise.py` — Suggestion-noise gate and collector-coverage regressions (2026-11-07).
- `tests/test_tabnabbing_probe.py` — Links that open a new tab: unprotected, protected, internal, none.
- `tests/test_target_budget.py` — Per-project target budget and automatic-check input tests.
- `tests/test_target_content_diff.py` — The anon/auth comparison keeps a small content shape, never the body.
- `tests/test_target_map.py` — Target Map derives nodes/edges from stored rows; it never invents events.
- `tests/test_target_snapshot.py` — Target Model v2 and the unified graph share one honest projection.
- `tests/test_tech_confidence.py` — Phase 17 decision 7 — confidence-scored tech observations and probe-family
- `tests/test_tech_fingerprint_dedup.py` — P12d: tech_fingerprint must wait for live_hosts and skip duplicate httpx -td.
- `tests/test_tech_fusion.py` — Multi-source technology facts: one product per host, best version wins.
- `tests/test_tech_metrics.py` — Technique-run metrics: tolerant JSONL read, counts, latest per card.
- `tests/test_tech_product_scope.py` — G-9: a vendor banner names a product, not every product that vendor ships.
- `tests/test_technique_auto.py` — The post-recon technique stage: policy, caps, host context and findings.
- `tests/test_technique_card_catalog.py` — Every technique card in ``techniques/`` parses, and the dossier classes have one.
- `tests/test_technique_classify.py` — Deterministic card classification: one of four outputs, same answer always.
- `tests/test_technique_context.py` — Per-host technique context: IPs, WAF, DBMS gating and WAF-block verdicts.
- `tests/test_technique_coverage.py` — Card -> capability coverage: the name rule and the measured split.
- `tests/test_technique_manual.py` — Manual technique-card entry: schema as form, no model call, no network.
- `tests/test_technique_oracle_headers.py` — Multi-header oracle checks (schema v3) and the local technique lab.
- `tests/test_technique_oracles_content.py` — The content-policy oracle (``content_match``).
- `tests/test_technique_oracles_multi.py` — Multi-arm oracles and GraphQL matrix resolution (Track D2).
- `tests/test_technique_oracles_reflection.py` — Tests for the reflection and error-signature oracles in the runner.
- `tests/test_technique_oracles_state_timing.py` — The state, timing and OOB oracles in the runner.
- `tests/test_technique_parameter.py` — Parameter discovery for technique cards.
- `tests/test_technique_plan.py` — Schema v2 machine expectations, target facts, planner and the run policy.
- `tests/test_technique_policies.py` — Structural policy oracles: published URLs, origins and JSON host suffixes.
- `tests/test_technique_run_matrix.py` — Matrix identity binding for the technique run path.
- `tests/test_technique_runner.py` — Tests for the technique runner (Track D1).
- `tests/test_technique_safe_methods.py` — RFC 9110 safe methods: OPTIONS and TRACE are read-only, DELETE is not.
- `tests/test_technique_transports.py` — Transports behind the last capability gaps: TRACE, SSE and a browser probe.
- `tests/test_techniques.py` — Tests for technique packs (Track C).
- `tests/test_text_interpolation_probe.py` — Text interpolation: the lookup value appears and the literal disappears.
- `tests/test_third_party_cname.py` — Third-party CNAME policy ([7]): record, refuse, and approve.
- `tests/test_tls_hygiene_probe.py` — TLS hygiene: protocol/cipher grading is pure; a plaintext base is blocked.
- `tests/test_tls_policy.py` — The TLS opt-in must last only for the scans that asked for it.
- `tests/test_token_randomness_probe.py` — Token randomness: a counter, a repeated value, and random samples.
- `tests/test_trace_method_probe.py` — TRACE: an echo is a candidate, a 405 is negative, a bare 200 is not enough.
- `tests/test_transport_profiles.py` — httpx/hakrawler transport profiles: the gate must be passable, not padded.
- `tests/test_traversal_read_probe.py` — Traversal read: a real climb, an ignored parameter, and a missing oracle.
- `tests/test_trusted_header_bypass.py` — Three trusted-header shapes, a hardened twin and a specificity control.
- `tests/test_unauth_access.py` — Regression tests for the generic anonymous object-access detector.
- `tests/test_unicode_normalization_probe.py` — Normalizing and non-normalizing echoes, plus a page that only looks like one.
- `tests/test_unicode_overflow_probe.py` — A single-byte store, its escaped variant, and a page that only looks like one.
- `tests/test_upload_logout_detectors.py` — Fixtures for the upload-canary and logout-invalidation detectors (2026-11-11).
- `tests/test_url_secret_probe.py` — URL secrets: the parameter name is the finding, never the value.
- `tests/test_username_enum_probe.py` — Username enumeration: a leaky login, a hardened twin and the opt-in gate.
- `tests/test_uuid_insecurity_probe.py` — Three identifier surfaces: v1, v4, and none.
- `tests/test_vcs_exposure_probe.py` — Eight VCS/artifact surfaces, a 403-where-404 case, and a soft-404 catch-all.
- `tests/test_verbose_error_probe.py` — Verbose errors: a full trace, a single marker, and a generic answer.
- `tests/test_verify_claims.py` — verify_claims ([11]): the comparison rules that decide confirmed/unverified.
- `tests/test_wayback_origin.py` — بدون وصف على مستوى الملف
- `tests/test_weak_password_policy_probe.py` — Weak password policy: dossier, an accepted weak password, a policy message.
- `tests/test_web_async_db.py` — Async handlers must not run SQLite on the event loop.
- `tests/test_web_exports.py` — Read-only exports: report.json, report.sarif, findings.csv and the graph.
- `tests/test_web_startup.py` — Startup housekeeping the Kali box needed on 2026-10-26.
- `tests/test_webauthn_rp_probe.py` — An RP ID is compared with the host that serves the page.
- `tests/test_websocket_origin_probe.py` — CSWSH Origin probe: open, strict and gated handshake servers.
- `tests/test_websocket_upgrade_probe.py` — WebSocket surface: a real handshake, a wrong digest, a gate, no upgrade.
- `tests/test_wpscan_collector.py` — WPScan collector: read-only parsing, WordPress gating, metered profile.
- `tests/test_write_guard.py` — A project DB that cannot be written must stop a scan, not silence it.
- `tests/test_x8_jsluice_wiring.py` — x8 (metered param discovery) and jsluice (local JS parser) wiring.
- `tests/test_xml_tag_injection_probe.py` — XML tag injection: a parser error, a reflected element, an escaped control.
- `tests/test_xpath_error_probe.py` — XPath errors: quote-only marker, a marker that always fires, a hardened twin.
- `tests/test_xpath_probe.py` — XPath injection: an error differential, never a guessed verdict.
- `tests/test_xslt_injection_probe.py` — XSLT injection: the processor reports itself, and an escaped control.
- `tests/test_xssi_probe.py` — Four JSON surfaces: bare, prefixed, nosniff, and not JSON.
- `tests/test_xxe_entity_probe.py` — Internal entity: expanded, DOCTYPE refused, and a route that echoes the body.
- `tests/test_xxe_file_read.py` — The file-read XXE check must prove a difference, not assert one.
- `tests/test_xxe_php_filter_surface.py` — The XXE php://filter extension must reach the operator through a playbook.
- `tests/test_xxe_php_wrapper.py` — The XXE wrapper step: only a blob that decodes to a PHP header counts.

## Routes

- `GET /` → `app/web.py:974` / `create_app.index`
- `GET /headers` → `app/web.py:980` / `create_app.header_profiles_page`
- `POST /headers` → `app/web.py:990` / `create_app.header_profile_save`
- `POST /headers/{profile_id}/delete` → `app/web.py:1006` / `create_app.header_profile_delete`
- `GET /projects` → `app/web.py:1014` / `create_app.projects`
- `POST /projects` → `app/web.py:1023` / `create_app.create_project`
- `POST /projects/{name}/targets` → `app/web.py:1045` / `create_app.add_project_targets`
- `GET /projects/{name}` → `app/web.py:1060` / `create_app.project_detail`
- `GET /projects/{name}/scope/import` → `app/web.py:1098` / `create_app.scope_import_form`
- `POST /projects/{name}/scope/import` → `app/web.py:1105` / `create_app.scope_import_submit`
- `POST /projects/{name}/schedule` → `app/web.py:1136` / `create_app.set_project_schedule`
- `GET /start` → `app/web.py:1149` / `create_app.start_form`
- `POST /start` → `app/web.py:1158` / `create_app.start_parse`
- `GET /projects/{name}/scan` → `app/web.py:1189` / `create_app.new_scan_form`
- `POST /projects/{name}/scan` → `app/web.py:1252` / `create_app.start_scan_with_fuzz`
- `POST /projects/{name}/preview` → `app/web.py:1381` / `create_app.scan_preview`
- `GET /projects/{name}/scans/{scan_id}` → `app/web.py:1442` / `create_app.scan_detail_page`
- `GET /projects/{name}/scans/{scan_id}/export.json` → `app/web.py:1472` / `create_app.scan_export_download`
- `GET /projects/{name}/scans/{scan_id}/findings.csv` → `app/web.py:1487` / `create_app.scan_findings_csv`
- `GET /projects/{name}/scans/{scan_id}/live` → `app/web.py:1496` / `create_app.live_view`
- `POST /projects/{name}/scans/{scan_id}/stop` → `app/web.py:1507` / `create_app.stop_scan`
- `GET /api/projects/{name}/scans/{scan_id}/status` → `app/web.py:1537` / `create_app.scan_status`
- `POST /api/projects/{name}/captures/refresh` → `app/web.py:1545` / `create_app.captures_refresh`
- `POST /api/projects/{name}/settings` → `app/web.py:1575` / `create_app.project_settings_api`
- `GET /api/projects/{name}/captures` → `app/web.py:1606` / `create_app.captures_api`
- `GET /api/projects/{name}/scans/{scan_id}/config` → `app/web.py:1612` / `create_app.scan_config_api`
- `GET /api/projects/{name}/scans/{scan_id}/findings` → `app/web.py:1631` / `create_app.scan_findings`
- `WEBSOCKET /ws/projects/{name}/scans/{scan_id}` → `app/web.py:1643` / `create_app.scan_ws`
- `GET /projects/{name}/screenshots` → `app/web.py:1666` / `create_app.screenshots_page`
- `GET /projects/{name}/screenshots/{fname}` → `app/web.py:1677` / `create_app.screenshot_file`
- `GET /projects/{name}/graph` → `app/web.py:1697` / `create_app.graph_view`
- `GET /projects/{name}/target-map` → `app/web.py:1705` / `create_app.target_map_view`
- `GET /projects/{name}/map` → `app/web.py:1713` / `create_app.map_view`
- `GET /api/projects/{name}/map` → `app/web.py:1723` / `create_app.target_graph_data`
- `GET /api/projects/{name}/target-map` → `app/web.py:1723` / `create_app.target_graph_data`
- `GET /api/projects/{name}/graph` → `app/web.py:1723` / `create_app.target_graph_data`
- `GET /projects/{name}/target-export.json` → `app/web.py:1731` / `create_app.target_export_download`
- `GET /api/projects/{name}/target-export` → `app/web.py:1743` / `create_app.target_export_api`
- `GET /projects/{name}/active-web` → `app/web.py:1753` / `create_app.active_web_page`
- `POST /projects/{name}/active-web/checks/{check_id}` → `app/web.py:1768` / `create_app.toggle_active_web_check`
- `POST /projects/{name}/active-web/checks/{check_id}/run` → `app/web.py:1783` / `create_app.run_active_web_check`
- `GET /api/projects/{name}/active-web/checks` → `app/web.py:1805` / `create_app.active_web_checks_api`
- `POST /api/projects/{name}/active-web/checks/{check_id}` → `app/web.py:1814` / `create_app.active_web_toggle_api`
- `POST /api/projects/{name}/active-web/checks/{check_id}/run` → `app/web.py:1841` / `create_app.active_web_run_api`
- `GET /api/projects/{name}/active-web/runs` → `app/web.py:1856` / `create_app.active_web_runs_api`
- `GET /projects/{name}/findings` → `app/web.py:1866` / `create_app.findings`
- `POST /projects/{name}/third-party/{host}/decision` → `app/web.py:1945` / `create_app.third_party_decision`
- `GET /projects/{name}/findings.csv` → `app/web.py:1975` / `create_app.findings_csv`
- `GET /projects/{name}/findings/{finding_id}` → `app/web.py:2024` / `create_app.finding_detail`
- `POST /projects/{name}/findings/{finding_id}/lifecycle` → `app/web.py:2034` / `create_app.finding_lifecycle`
- `GET /projects/{name}/suggestions` → `app/web.py:2119` / `create_app.suggestions`
- `POST /api/projects/{name}/suggestions/purge` → `app/web.py:2148` / `create_app.purge_suggestions`
- `POST /api/projects/{name}/suggestions/collapse` → `app/web.py:2161` / `create_app.collapse_suggestions`
- `POST /projects/{name}/suggestions/{match_id}/exclude` → `app/web.py:2177` / `create_app.exclude_save`
- `POST /projects/{name}/suggestions/{match_id}/reject` → `app/web.py:2202` / `create_app.reject_match`
- `GET /projects/{name}/suggestions/{match_id}/approve` → `app/web.py:2223` / `create_app.approve_form`
- `POST /projects/{name}/suggestions/{match_id}/approve` → `app/web.py:2248` / `create_app.approve_run`
- `POST /projects/{name}/suggestions/{match_id}/manual` → `app/web.py:2335` / `create_app.manual_verdict`
- `GET /projects/{name}/oast` → `app/web.py:2363` / `create_app.oast_page`
- `POST /projects/{name}/oast` → `app/web.py:2378` / `create_app.oast_action`
- `GET /projects/{name}/sessions` → `app/web.py:2412` / `create_app.sessions_page`
- `GET /projects/{name}/crawl-modes` → `app/web.py:2424` / `create_app.crawl_modes_page`
- `GET /projects/{name}/endpoints` → `app/web.py:2440` / `create_app.endpoints_page`
- `GET /projects/{name}/parameters` → `app/web.py:2474` / `create_app.parameters_page`
- `GET /projects/{name}/chains` → `app/web.py:2490` / `create_app.chains_page`
- `POST /projects/{name}/chains/recompute` → `app/web.py:2507` / `create_app.chains_recompute`
- `POST /projects/{name}/endpoints/{endpoint_id}/request-test` → `app/web.py:2522` / `create_app.request_endpoint_test`
- `POST /projects/{name}/sessions` → `app/web.py:2592` / `create_app.sessions_action`
- `GET /projects/{name}/api-specs` → `app/web.py:2712` / `create_app.api_specs_page`
- `POST /projects/{name}/api-specs` → `app/web.py:2721` / `create_app.api_specs_action`
- `GET /projects/{name}/advanced` → `app/web.py:2773` / `create_app.advanced_page`
- `POST /projects/{name}/advanced` → `app/web.py:2781` / `create_app.advanced_action`
- `GET /projects/{name}/evidence` → `app/web.py:2808` / `create_app.evidence_page`
- `GET /projects/{name}/evidence/{identifier}` → `app/web.py:2822` / `create_app.evidence_detail`
- `POST /projects/{name}/evidence` → `app/web.py:2834` / `create_app.evidence_action`
- `GET /projects/{name}/priorities` → `app/web.py:2855` / `create_app.priorities_page`
- `POST /projects/{name}/priorities` → `app/web.py:2863` / `create_app.priorities_action`
- `GET /watchlist` → `app/web.py:2880` / `create_app.watchlist_page`
- `POST /watchlist/sync` → `app/web.py:2899` / `create_app.watchlist_sync`
- `GET /api/watchlist/status` → `app/web.py:2948` / `create_app.watchlist_status`
- `POST /watchlist/alerts/{alert_id}/ack` → `app/web.py:2953` / `create_app.watchlist_ack`
- `POST /watchlist/alerts/ack-bulk` → `app/web.py:2961` / `create_app.watchlist_ack_bulk`
- `GET /projects/{name}/fuzzer` → `app/web.py:2983` / `create_app.fuzzer_page`
- `GET /api/projects/{name}/fuzzer/wordlists/preview` → `app/web.py:3016` / `create_app.wordlist_preview`
- `POST /projects/{name}/fuzzer/wordlists` → `app/web.py:3031` / `create_app.wordlist_create`
- `POST /projects/{name}/fuzzer/wordlists/delete` → `app/web.py:3048` / `create_app.wordlist_delete`
- `POST /projects/{name}/fuzzer/bundles` → `app/web.py:3063` / `create_app.bundle_create`
- `POST /projects/{name}/fuzzer/bundles/{bundle_id}/delete` → `app/web.py:3086` / `create_app.bundle_delete`
- `POST /projects/{name}/fuzzer/presets` → `app/web.py:3093` / `create_app.preset_create`
- `POST /projects/{name}/fuzzer/presets/{preset_id}/delete` → `app/web.py:3156` / `create_app.preset_delete`
- `POST /projects/{name}/fuzzer` → `app/web.py:3163` / `create_app.fuzzer_start`
- `POST /projects/{name}/fuzzer/lfi-sweep` → `app/web.py:3267` / `create_app.fuzzer_lfi_sweep`
- `GET /projects/{name}/fuzzer/jobs/{job_id}` → `app/web.py:3290` / `create_app.fuzz_job_page`
- `GET /api/projects/{name}/fuzzer/jobs/{job_id}/status` → `app/web.py:3301` / `create_app.fuzz_job_status`
- `WEBSOCKET /ws/projects/{name}/fuzzer/jobs/{job_id}` → `app/web.py:3315` / `create_app.fuzz_job_ws`
- `GET /playbooks` → `app/web.py:3345` / `create_app.playbook_library`
- `GET /playbooks/new` → `app/web.py:3378` / `create_app.playbook_new_form`
- `GET /playbooks/import` → `app/web.py:3396` / `create_app.import_form`
- `POST /playbooks/import` → `app/web.py:3405` / `create_app.import_run`
- `POST /playbooks/import-offline` → `app/web.py:3471` / `create_app.import_offline_run`
- `POST /playbooks/save-raw` → `app/web.py:3526` / `create_app.save_raw`
- `POST /playbooks/save-form` → `app/web.py:3555` / `create_app.playbook_draft_save`
- `GET /playbooks/{playbook_id}` → `app/web.py:3584` / `create_app.playbook_view`
- `POST /playbooks/{playbook_id}/reject` → `app/web.py:3602` / `create_app.playbook_reject`
- `POST /playbooks/bulk-reject` → `app/web.py:3632` / `create_app.playbook_bulk_reject`
- `GET /playbooks/{playbook_id}/edit` → `app/web.py:3669` / `create_app.playbook_edit_form`
- `POST /playbooks/{playbook_id}/edit` → `app/web.py:3683` / `create_app.playbook_edit_save`
- `GET /techniques` → `app/web.py:3725` / `create_app.technique_library`
- `GET /techniques/new` → `app/web.py:3739` / `create_app.technique_new_form`
- `POST /techniques/new` → `app/web.py:3745` / `create_app.technique_new_save`
- `GET /projects/{name}/techniques` → `app/web.py:3788` / `create_app.project_techniques`
- `POST /projects/{name}/techniques` → `app/web.py:3801` / `create_app.project_techniques_action`
- `GET /projects/{name}/diff` → `app/web.py:3836` / `create_app.diff_view`
- `GET /projects/{name}/report` → `app/web.py:3859` / `create_app.report_view`
- `GET /projects/{name}/report.md` → `app/web.py:3869` / `create_app.report_markdown`
- `GET /projects/{name}/report.csv` → `app/web.py:3879` / `create_app.report_csv`
- `GET /projects/{name}/report.json` → `app/web.py:3891` / `create_app.report_json`
- `GET /projects/{name}/report.sarif` → `app/web.py:3899` / `create_app.report_sarif`
- `GET /projects/{name}/report-jira.csv` → `app/web.py:3911` / `create_app.report_jira_csv`
- `GET /chat` → `app/web.py:3927` / `create_app.chat_form`
- `GET /api/projects/{name}/ai/actions` → `app/web.py:3944` / `create_app.ai_actions`
- `POST /chat` → `app/web.py:3949` / `create_app.chat_run`
- `GET /tools/encoder` → `app/web.py:4006` / `create_app.encoder_form`
- `POST /tools/encoder` → `app/web.py:4014` / `create_app.encoder_run`
- `POST /api/encode` → `app/web.py:4032` / `create_app.encode_api`
- `GET /api/system/mutation` → `app/web.py:4055` / `create_app.system_mutation`
- `POST /system/mutation` → `app/web.py:4061` / `create_app.configure_mutation`
- `GET /system/budgets` → `app/web.py:4072` / `create_app.system_budgets`
- `POST /system/budgets` → `app/web.py:4077` / `create_app.configure_budget`
- `GET /projects/{name}/browser` → `app/web.py:4095` / `create_app.browser_page`
- `POST /projects/{name}/browser` → `app/web.py:4111` / `create_app.browser_run`
- `GET /projects/{name}/http-probe` → `app/web.py:4186` / `create_app.http_probe_page`
- `POST /projects/{name}/http-probe` → `app/web.py:4198` / `create_app.http_probe_run`
- `GET /projects/{name}/interceptor` → `app/web.py:4301` / `create_app.interceptor_page`
- `POST /projects/{name}/interceptor` → `app/web.py:4347` / `create_app.interceptor_run`
- `GET /projects/{name}/proxy` → `app/web.py:4453` / `create_app.proxy_page`
- `POST /projects/{name}/proxy/start` → `app/web.py:4462` / `create_app.proxy_start`
- `POST /projects/{name}/proxy/stop` → `app/web.py:4474` / `create_app.proxy_stop`
- `POST /projects/{name}/proxy/config` → `app/web.py:4484` / `create_app.proxy_config`
- `GET /projects/{name}/proxy/ca/{filename}` → `app/web.py:4505` / `create_app.proxy_ca`
- `GET /api/projects/{name}/proxy/state` → `app/web.py:4518` / `create_app.proxy_state`
- `POST /api/projects/{name}/proxy/tx/{tx_id}/forward` → `app/web.py:4525` / `create_app.proxy_tx_forward`
- `POST /api/projects/{name}/proxy/tx/{tx_id}/drop` → `app/web.py:4543` / `create_app.proxy_tx_drop`
- `POST /api/proxy/{name}/incoming` → `app/web.py:4558` / `create_app.proxy_incoming`
- `GET /api/proxy/{name}/tx/{tx_id}` → `app/web.py:4576` / `create_app.proxy_tx_poll`
- `POST /api/proxy/{name}/tx/{tx_id}/timeout` → `app/web.py:4590` / `create_app.proxy_tx_timeout`
- `POST /projects/{name}/ws-probe` → `app/web.py:4604` / `create_app.ws_probe_run`
- `GET /metrics/techniques` → `app/web.py:4661` / `create_app.technique_metrics_page`
- `GET /system` → `app/web.py:4669` / `create_app.system_page`
- `GET /system/logs` → `app/web.py:4682` / `create_app.system_logs`
- `GET /api/system/logs` → `app/web.py:4698` / `create_app.system_logs_api`
- `POST /system/restart` → `app/web.py:4705` / `create_app.system_restart`

## Collectors: dependencies and binaries

| Collector | Dependencies | Binaries / Python modules |
|---|---|---|
| `subdomain_enum` | — | subfinder (fallback: crt.sh), alterx (deep), gotator (deep), dnsx (resolve tier) |
| `github_recon` | — | git, gitleaks, noseyparker, trufflehog |
| `live_hosts` | subdomain_enum | httpx (fallback: python probe) |
| `dns_enum` | subdomain_enum | dnsx (fallback: socket) |
| `crawler` | subdomain_enum | hakrawler (parallel engine), katana (parallel engine; fallback: python crawler) |
| `robots_routes` | subdomain_enum | py:urllib (GET-only robots.txt/sitemap probe, no external binary) |
| `crawl_modes` | crawler | py:urllib (anon+auth first-hop probe, no external binary) |
| `wpscan` | tech_fingerprint | wpscan |
| `cms_scan` | tech_fingerprint | droopescan (Drupal/Joomla/SilverStripe/Moodle only) |
| `graphql_scan` | graphql_detect | graphql-cop (only confirmed GraphQL endpoints) |
| `waf_detect` | subdomain_enum | wafw00f (fallback: header heuristic) |
| `passive_http_checks` | subdomain_enum | Python / API |
| `form_probe` | crawler | Python / API |
| `post_probe` | crawler | Python / API |
| `menu_routes` | form_probe | Python / API |
| `config_surface` | crawler, menu_routes | Python / API |
| `cloud_storage_recon` | subdomain_enum | Python / API |
| `takeover_check` | subdomain_enum | py:dnspython (python package) |
| `graphql_detect` | subdomain_enum | Python / API |
| `active_web_safe` | — | Python / API |
| `pathways` | — | Python / API |
| `cdn_detect` | live_hosts | Python / API |
| `tech_fingerprint` | live_hosts, subdomain_enum | httpx -td (optional tier), whatweb (optional second engine) |
| `js_analysis` | crawler | katana (JS-endpoint tier), jsluice (local NDJSON parser) |
| `authz_matrix` | crawler, js_analysis | py:urllib (GET-only A/B replay, no external binary) |
| `unauth_access` | crawler, js_analysis | py:urllib (GET-only anonymous replay, no external binary) |
| `capabilities` | crawler, unauth_access | py:urllib (env-gated capability modules, no external binary) |
| `bypass_probes` | crawler | Python / API |
| `param_discovery` | crawler, menu_routes | x8 (metered; fallback: built-in miner), arjun (unmetered, so refused), paramspider (passive archive seed) |
| `port_scan` | cdn_detect | naabu, nmap (fallback: stdlib connect scan) |

## Environment variables

- `ANTHROPIC_API_KEY` → `app/llm_verdict.py`
- `ANTHROPIC_BASE_URL` → `app/llm_verdict.py`
- `ANTHROPIC_MODEL` → `app/llm_verdict.py`
- `EMBED_API_BASE` → `app/disambiguation/embed.py`
- `EMBED_API_KEY` → `app/disambiguation/embed.py`
- `EMBED_MODEL` → `app/disambiguation/embed.py`
- `GITHUB_TOKEN` → `app/collectors/github_actions_audit.py`
- `GITHUB_TOKEN` → `app/collectors/github_recon.py`
- `GITHUB_TOKEN` → `app/collectors/osint_dorks.py`
- `LLM_API_BASE` → `app/config.py`
- `LLM_API_BASE` → `app/llm_verdict.py`
- `LLM_API_KEY` → `app/config.py`
- `LLM_API_KEY` → `app/llm_verdict.py`
- `LLM_MODEL` → `app/config.py`
- `LLM_MODEL` → `app/llm_verdict.py`
- `LOCALAPPDATA` → `app/collectors/nuclei_scan.py`
- `NOTIFY_ON` → `app/notify.py`
- `NOTIFY_WEBHOOK_URL` → `app/notify.py`
- `PROGRAMFILES` → `app/collectors/nuclei_scan.py`
- `UDJAT_ACCESS_TOKEN` → `app/proxy_addon.py`
- `UDJAT_ACCESS_TOKEN` → `app/security.py`
- `UDJAT_BRIDGE_QUOTE_PROBE` → `app/scan.py`
- `UDJAT_BUDGET_DB` → `app/budget.py`
- `UDJAT_CAPTURE_DRAIN_WAIT` → `app/endpoint_capture.py`
- `UDJAT_CAPTURE_TTL_SECONDS` → `app/db.py`
- `UDJAT_CONTENT_CHUNKS_PER_HOST` → `app/collectors/content_discovery.py`
- `UDJAT_CONTENT_HOSTS` → `app/collectors/content_discovery.py`
- `UDJAT_CONTENT_MAX_HOSTS` → `app/collectors/content_discovery.py`
- `UDJAT_CONTENT_WORDLIST` → `app/collectors/content_discovery.py`
- `UDJAT_DB_DIR` → `app/db.py`
- `UDJAT_DB_DIR` → `app/web.py`
- `UDJAT_DEEP_ENUM` → `app/collectors/subdomain_enum.py`
- `UDJAT_DISABLE_RECONCILE` → `app/web.py`
- `UDJAT_DISABLE_SCHEDULER` → `app/web.py`
- `UDJAT_DNS_PTR_LOOKUPS` → `app/collectors/dns_recon.py`
- `UDJAT_HOST` → `app/web.py`
- `UDJAT_LEXICAL_EMBEDDER` → `app/disambiguation/embed.py`
- `UDJAT_LLM_EXCERPT` → `app/llm_verdict.py`
- `UDJAT_LLM_REVIEW` → `app/llm_verdict.py`
- `UDJAT_LLM_REVIEW_CACHE` → `app/llm_verdict.py`
- `UDJAT_LLM_REVIEW_KEY` → `app/llm_verdict.py`
- `UDJAT_LLM_REVIEW_LOG` → `app/llm_verdict.py`
- `UDJAT_LLM_REVIEW_MODEL` → `app/llm_verdict.py`
- `UDJAT_LLM_REVIEW_PROVIDER` → `app/llm_verdict.py`
- `UDJAT_LLM_REVIEW_URL` → `app/llm_verdict.py`
- `UDJAT_LOCAL_DB_DIR` → `app/localdb.py`
- `UDJAT_LOCK_WAIT` → `app/runtime.py`
- `UDJAT_LOGIN_PASS` → `app/cli.py`
- `UDJAT_LOGIN_URL` → `app/cli.py`
- `UDJAT_LOGIN_USER` → `app/cli.py`
- `UDJAT_LOG_FILE` → `app/logs.py`
- `UDJAT_MENU_OPTIONS` → `app/collectors/menu_routes.py`
- `UDJAT_NAABU_RATE` → `app/collectors/port_scan.py`
- `UDJAT_OOB_CALLBACK` → `app/techniques/run.py`
- `UDJAT_OOB_COUNT_FILE` → `app/techniques/run.py`
- `UDJAT_POST_ALLOW` → `app/collectors/post_probe.py`
- `UDJAT_PROBE_MAX_BODY` → `app/probe_http.py`
- `UDJAT_PROXY_CALLBACK` → `app/proxy.py`
- `UDJAT_PROXY_CALLBACK` → `app/proxy_addon.py`
- `UDJAT_PROXY_PROJECT` → `app/proxy_addon.py`
- `UDJAT_PROXY_TOKEN` → `app/proxy_addon.py`
- `UDJAT_PROXY_UPSTREAM_CA` → `app/proxy.py`
- `UDJAT_REQUIRE_ORIGIN` → `app/security.py`
- `UDJAT_RUN_DIR` → `app/web.py`
- `UDJAT_SCAN_TECHNIQUES` → `app/techniques/auto.py`
- `UDJAT_SECLISTS_DIR` → `app/fuzzer/words.py`
- `UDJAT_SIGNUP_PASS` → `app/cli.py`
- `UDJAT_SRC` → `app/mutation.py`
- `UDJAT_TERMINAL_LOG` → `app/logs.py`
- `UDJAT_TOOLS_ROOT` → `app/config.py`
- `UDJAT_WAF_MAX_HOSTS` → `app/collectors/waf_detect.py`
- `UDYAT_CAPTURE_HINTS` → `app/capture_hints.py`
- `UDYAT_FULL_PORTS` → `app/collectors/port_scan.py`
- `UDYAT_NMAP_VULN` → `app/collectors/port_scan.py`

## Database schema (base tables; later ALTER migrations are in app/db.py)

```sql
CREATE TABLE IF NOT EXISTS project_meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL,
  target TEXT,                  -- scan root (multi-target projects)
  owner_pid INTEGER,             -- process that owns this run (liveness)
  heartbeat_at TEXT              -- last proof that owner is still alive
);

CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY,
  hostname TEXT NOT NULL UNIQUE,
  parent_domain TEXT NOT NULL,
  is_root BOOLEAN DEFAULT 0,
  status TEXT,
  first_seen_scan_id INTEGER REFERENCES scans(id),
  last_seen_scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS endpoints (
  id INTEGER PRIMARY KEY,
  host_id INTEGER REFERENCES hosts(id),
  path TEXT NOT NULL,
  method TEXT,
  source TEXT,
  first_seen_scan_id INTEGER REFERENCES scans(id),
  last_seen_scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS tech_stack (
  id INTEGER PRIMARY KEY,
  host_id INTEGER REFERENCES hosts(id),
  software_name TEXT NOT NULL,
  version TEXT,
  cpe TEXT,
  detection_source TEXT,
  detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  host_id INTEGER REFERENCES hosts(id),
  endpoint_id INTEGER REFERENCES endpoints(id),
  category TEXT NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  raw_json TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relationships (
  id INTEGER PRIMARY KEY,
  source_host_id INTEGER REFERENCES hosts(id),
  target_host_id INTEGER REFERENCES hosts(id),
  relation_kind TEXT NOT NULL,
  evidence TEXT,
  scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS playbook_matches (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER REFERENCES findings(id),
  playbook_id TEXT NOT NULL,
  status TEXT NOT NULL,
  approved_by TEXT,
  approved_at TEXT,
  result TEXT,
  tech_snapshot TEXT              -- 16.2: host tech signature at execution (dedup)
);

CREATE TABLE IF NOT EXISTS scan_diffs (
  id INTEGER PRIMARY KEY,
  finding_value TEXT NOT NULL,
  change_type TEXT NOT NULL,            -- new | changed | gone
  detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fuzz_jobs (
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  mode TEXT NOT NULL,                   -- single | cluster
  keyword1 TEXT NOT NULL,               -- FUZZ
  keyword2 TEXT,                        -- FUZZ2 or NULL
  lists1 TEXT NOT NULL,                 -- JSON array of library names merged
  lists2 TEXT,                          -- JSON array or NULL
  rate INTEGER NOT NULL,
  engine TEXT,                          -- ffuf | python-fallback
  status TEXT NOT NULL,                 -- running | done | failed
  approved_by TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  hits INTEGER DEFAULT 0,
  suggestions INTEGER DEFAULT 0,
  recursion_depth INTEGER NOT NULL DEFAULT 2,
  content_check TEXT
);

CREATE TABLE IF NOT EXISTS crawl_mode_diffs (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  url TEXT NOT NULL,
  classification TEXT NOT NULL,   -- auth-gated | auth-diff | anon-only | auth-blocked | same | uncompared | unreachable
  anon_json TEXT,                 -- {status, final_url, title, length, headers}
  auth_json TEXT,                 -- same shape; NULL when no session was bound
  content_diff_json TEXT,         -- {title_changed, added_links, ...}; never a body
  session_name TEXT,              -- provenance only, never cookies
  role TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(scan_id, host, path)
);

CREATE TABLE IF NOT EXISTS endpoint_captures (
  endpoint_id INTEGER PRIMARY KEY REFERENCES endpoints(id),
  scan_id INTEGER REFERENCES scans(id),
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  url TEXT NOT NULL,
  status TEXT NOT NULL,            -- pending | captured | skipped | error
  classification TEXT,             -- same labels as crawl_mode_diffs
  anon_json TEXT,                  -- redacted observation, never the body
  auth_json TEXT,
  error TEXT,
  captured_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoint_forms (
  id INTEGER PRIMARY KEY,
  endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
  action TEXT NOT NULL,
  action_path TEXT NOT NULL,
  method TEXT NOT NULL,
  fields_json TEXT NOT NULL,
  buttons_json TEXT NOT NULL DEFAULT '[]',  -- submit-button NAMES only
  source_mode TEXT NOT NULL,          -- anon | auth | both
  seen_at TEXT NOT NULL,
  UNIQUE(endpoint_id, action, method)
);

CREATE TABLE IF NOT EXISTS endpoint_params (
  id INTEGER PRIMARY KEY,
  endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
  name TEXT NOT NULL,
  source_mode TEXT NOT NULL,          -- anon | auth | both
  seen_at TEXT NOT NULL,
  UNIQUE(endpoint_id, name)
);

-- Page -> page edges.  `relationships` stays host-level; this table answers
-- the different question "which exact endpoint/page led to which endpoint".
-- target_endpoint_id is nullable because a link can name a URL that has not
-- been registered as an endpoint yet.  target_url is query-free on purpose:
-- query strings may carry tokens and are not needed to identify the edge.
CREATE TABLE IF NOT EXISTS endpoint_edges (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  source_endpoint_id INTEGER REFERENCES endpoints(id),
  source_url TEXT NOT NULL,
  target_endpoint_id INTEGER REFERENCES endpoints(id),
  target_url TEXT NOT NULL,
  relation_kind TEXT NOT NULL,        -- links_to | calls_api | form_submit | redirect | websocket
  method TEXT,
  evidence TEXT,
  source_mode TEXT,                   -- anon | auth | both | unknown
  first_seen_scan_id INTEGER,
  last_seen_scan_id INTEGER,
  seen_at TEXT NOT NULL
);

-- Per-input provenance.  endpoint_forms/endpoint_params keep the input itself;
-- this table keeps WHO discovered it, and allows more than one source for the
-- same parameter/form (the old source_mode column cannot represent that).
CREATE TABLE IF NOT EXISTS endpoint_input_sources (
  id INTEGER PRIMARY KEY,
  endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
  input_kind TEXT NOT NULL,           -- param | form | form_field
  name TEXT NOT NULL,
  action TEXT,
  method TEXT,
  discovery_source TEXT NOT NULL,
  source_mode TEXT,
  first_seen_scan_id INTEGER,
  last_seen_scan_id INTEGER,
  seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS endpoint_forms_endpoint ON endpoint_forms(endpoint_id);
CREATE INDEX IF NOT EXISTS endpoint_params_endpoint ON endpoint_params(endpoint_id);
CREATE INDEX IF NOT EXISTS endpoint_edges_source ON endpoint_edges(source_endpoint_id);
CREATE INDEX IF NOT EXISTS endpoint_edges_target ON endpoint_edges(target_endpoint_id);
CREATE INDEX IF NOT EXISTS endpoint_input_sources_endpoint
  ON endpoint_input_sources(endpoint_id, input_kind, name);
CREATE UNIQUE INDEX IF NOT EXISTS endpoint_edges_identity
  ON endpoint_edges(COALESCE(source_endpoint_id, 0), target_url,
                    relation_kind, COALESCE(method, ''), COALESCE(source_mode, ''));
CREATE UNIQUE INDEX IF NOT EXISTS endpoint_input_sources_identity
  ON endpoint_input_sources(endpoint_id, input_kind, name,
                            COALESCE(action, ''), COALESCE(method, ''),
                            discovery_source, COALESCE(source_mode, ''));

-- Per-check execution history for the bounded active_web collector.  One row
-- per selected family per scan/manual run; no request bodies or tokens.
CREATE TABLE IF NOT EXISTS active_web_runs (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  check_id TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'scan',     -- scan | manual
  status TEXT NOT NULL,                    -- finding|clean|blocked|error
  safe_default BOOLEAN NOT NULL DEFAULT 0,
  findings INTEGER NOT NULL DEFAULT 0,
  requests INTEGER NOT NULL DEFAULT 0,
  detail TEXT,
  checked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS active_web_runs_check
  ON active_web_runs(check_id, checked_at);

-- Object identifiers observed in authenticated GET responses. Each row binds
-- one generic id-shaped value to the exact route and the session that
-- received it, so the read-only authz matrix can replay it under a peer
-- session. Ambient names, emails and full bodies are never stored here.
CREATE TABLE IF NOT EXISTS object_ids (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  endpoint_id INTEGER REFERENCES endpoints(id),
  host TEXT NOT NULL,
  route TEXT NOT NULL,
  url TEXT NOT NULL,
  session TEXT NOT NULL,
  field TEXT NOT NULL,
  object_type TEXT,
  value TEXT NOT NULL,
  source TEXT NOT NULL,                 -- body | path
  seen_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS object_ids_observation
  ON object_ids(COALESCE(scan_id, 0), host, route, field, value, session);
CREATE INDEX IF NOT EXISTS object_ids_session ON object_ids(session, route);
CREATE INDEX IF NOT EXISTS object_ids_scan ON object_ids(scan_id);

-- One authorized onboarding POST per named action and session. The claim row
-- is written BEFORE the request, so a crash cannot turn one attempt into two.
CREATE TABLE IF NOT EXISTS onboarding_actions (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  session TEXT NOT NULL,
  status TEXT NOT NULL,                 -- posting | existing | verified | posted | failed | error
  post_status INTEGER,
  verify_status INTEGER,
  detail TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(name, session)
);

CREATE TABLE IF NOT EXISTS scan_checkpoints (
  scan_id INTEGER NOT NULL REFERENCES scans(id),
  collector_name TEXT NOT NULL,
  status TEXT NOT NULL,                 -- done
  started_at TEXT,                      -- Phase 10: set at tier submit (nullable for old rows)
  finished_at TEXT NOT NULL,
  detail TEXT,                          -- blocking reasons why a row is partial/failed
  UNIQUE(scan_id, collector_name)
);

-- 16.2 skill feedback (per-project — never queried cross-project, same
-- reason the watchlist exists as a separate global index).
CREATE TABLE IF NOT EXISTS playbook_stats (
  playbook_id TEXT NOT NULL,
  tech_key TEXT NOT NULL DEFAULT 'overall',
  suggested INTEGER NOT NULL DEFAULT 0,
  executed INTEGER NOT NULL DEFAULT 0,
  confirmed INTEGER NOT NULL DEFAULT 0,
  rejected INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT,
  PRIMARY KEY (playbook_id, tech_key)
);

CREATE TABLE IF NOT EXISTS playbook_experience (
  id INTEGER PRIMARY KEY,
  playbook_id TEXT NOT NULL,
  tech TEXT,
  marker TEXT,                          -- from REDACTED evidence only, capped
  first_seen TEXT NOT NULL,
  times INTEGER NOT NULL DEFAULT 1
);
```

## templates

- `templates/active_web.html`
- `templates/advanced.html`
- `templates/api_specs.html`
- `templates/approve.html`
- `templates/base.html`
- `templates/browser.html`
- `templates/chains.html`
- `templates/chat.html`
- `templates/check_result.html`
- `templates/crawl_modes.html`
- `templates/diff.html`
- `templates/encoder.html`
- `templates/endpoints.html`
- `templates/evidence.html`
- `templates/finding_detail.html`
- `templates/findings.html`
- `templates/fuzz_job.html`
- `templates/fuzzer.html`
- `templates/graph.html`
- `templates/headers.html`
- `templates/http_probe.html`
- `templates/import.html`
- `templates/interceptor.html`
- `templates/live.html`
- `templates/logs.html`
- `templates/matrix_preview.html`
- `templates/new_scan.html`
- `templates/oast.html`
- `templates/parameters.html`
- `templates/playbook_form.html`
- `templates/playbook_view.html`
- `templates/playbooks.html`
- `templates/preview.html`
- `templates/priorities.html`
- `templates/project_detail.html`
- `templates/projects.html`
- `templates/proxy.html`
- `templates/report.html`
- `templates/scan_detail.html`
- `templates/scope_import.html`
- `templates/screenshots.html`
- `templates/sessions.html`
- `templates/start.html`
- `templates/suggestions.html`
- `templates/system.html`
- `templates/target_graph.html`
- `templates/target_map.html`
- `templates/technique_form.html`
- `templates/technique_metrics.html`
- `templates/techniques.html`
- `templates/techniques_project.html`
- `templates/watchlist.html`

## playbooks

- `playbooks/account-lockout-scope.yaml`
- `playbooks/api-schema-exposure.yaml`
- `playbooks/authorization-matrix.yaml`
- `playbooks/autocomplete.yaml`
- `playbooks/backup-file-probe.yaml`
- `playbooks/backup-file.yaml`
- `playbooks/basket-negative-quantity.yaml`
- `playbooks/boolean-param-access.yaml`
- `playbooks/browser-client.yaml`
- `playbooks/cache-deception.yaml`
- `playbooks/cache-poisoning-probe.yaml`
- `playbooks/captcha-reuse.yaml`
- `playbooks/client-side-path-traversal.yaml`
- `playbooks/client-side-redirect-sink.yaml`
- `playbooks/command-injection-probe.yaml`
- `playbooks/command-injection.yaml`
- `playbooks/comment-disclosure.yaml`
- `playbooks/config-disclosure.yaml`
- `playbooks/cookie-prefix-rules.yaml`
- `playbooks/cors-live-probe.yaml`
- `playbooks/cors-misconfig.yaml`
- `playbooks/credential-stuffing.yaml`
- `playbooks/csp-nonce-reuse.yaml`
- `playbooks/csp-weakness.yaml`
- `playbooks/csrf-detection-methodology-state-changing-endpoint-with-no-a.yaml`
- `playbooks/csrf-form-surface.yaml`
- `playbooks/cypher-injection.yaml`
- `playbooks/dalfox-xss-probe.yaml`
- `playbooks/dbms-error-identification.yaml`
- `playbooks/disclosure-endpoint.yaml`
- `playbooks/dotenv-exposure.yaml`
- `playbooks/email-header-injection.yaml`
- `playbooks/encoding-oracle-probe.yaml`
- `playbooks/esi-markers.yaml`
- `playbooks/etag-inode.yaml`
- `playbooks/feature-flag-bypass.yaml`
- `playbooks/file-upload-probe.yaml`
- `playbooks/firebase-open-rules.yaml`
- `playbooks/forged-feedback.yaml`
- `playbooks/format-string.yaml`
- `playbooks/frame-protection.yaml`
- `playbooks/graphql-depth.yaml`
- `playbooks/graphql-introspection-exposure.yaml`
- `playbooks/graphql-introspection.yaml`
- `playbooks/graphql-suggestion.yaml`
- `playbooks/grpc-reflection.yaml`
- `playbooks/header-route-override.yaml`
- `playbooks/heartbleed-weak-ssl.yaml`
- `playbooks/host-header-injection.yaml`
- `playbooks/http-methods-surface.yaml`
- `playbooks/http-methods-xst.yaml`
- `playbooks/http-smuggling-probe.yaml`
- `playbooks/idor-swap.yaml`
- `playbooks/iis-shortname-enum.yaml`
- `playbooks/java-deserialization-surface.yaml`
- `playbooks/jquery-extend-pp.yaml`
- `playbooks/jwt-alg-none-bypass.yaml`
- `playbooks/ldap-injection.yaml`
- `playbooks/lfi-canary-probe.yaml`
- `playbooks/lfi-traversal-probe.yaml`
- `playbooks/lfi-wrapper-read.yaml`
- `playbooks/llm-surface.yaml`
- `playbooks/log-injection.yaml`
- `playbooks/login-throttle-probe.yaml`
- `playbooks/logout-invalidation.yaml`
- `playbooks/management-surface.yaml`
- `playbooks/mass-assignment.yaml`
- `playbooks/method-access-bypass.yaml`
- `playbooks/method-override.yaml`
- `playbooks/mixed-content.yaml`
- `playbooks/oauth-redirect-uri-check.yaml`
- `playbooks/oauth-refresh-survives-logout.yaml`
- `playbooks/oauth-state-binding.yaml`
- `playbooks/object-existence-oracle.yaml`
- `playbooks/oidc-discovery.yaml`
- `playbooks/open-redirect-probe.yaml`
- `playbooks/open-redirect.yaml`
- `playbooks/orm-injection.yaml`
- `playbooks/otp-rate-limit-check.yaml`
- `playbooks/padding-oracle.yaml`
- `playbooks/password-reset-host.yaml`
- `playbooks/password-spray-check.yaml`
- `playbooks/path-normalization-bypass.yaml`
- `playbooks/path-relative-stylesheet-import.yaml`
- `playbooks/phpinfo-page-exposed.yaml`
- `playbooks/price-tamper-accepted.yaml`
- `playbooks/price-tamper-reflect.yaml`
- `playbooks/product-tampering.yaml`
- `playbooks/prssi.yaml`
- `playbooks/reflected-marker.yaml`
- `playbooks/reflected-script-xss.yaml`
- `playbooks/reflection-context.yaml`
- `playbooks/response-header-override.yaml`
- `playbooks/response-splitting.yaml`
- `playbooks/robots-disclosure.yaml`
- `playbooks/robots-txt-disclosure.yaml`
- `playbooks/role-page-access-probe.yaml`
- `playbooks/rounding.yaml`
- `playbooks/saml-wrap.yaml`
- `playbooks/second-order-injection-candidate.yaml`
- `playbooks/secondary-object-reference.yaml`
- `playbooks/security-headers.yaml`
- `playbooks/service-worker-import.yaml`
- `playbooks/session-fixation-check.yaml`
- `playbooks/session-fixation.yaml`
- `playbooks/session-id-in-url.yaml`
- `playbooks/session-invalidation-replay.yaml`
- `playbooks/shellshock-cgi-probe.yaml`
- `playbooks/source-map.yaml`
- `playbooks/sqlmap-injection-probe.yaml`
- `playbooks/sri.yaml`
- `playbooks/sse-stream.yaml`
- `playbooks/ssrf-oob-probe.yaml`
- `playbooks/ssti-evaluation.yaml`
- `playbooks/ssti-probe.yaml`
- `playbooks/static-alias-traversal.yaml`
- `playbooks/stored-header-markup.yaml`
- `playbooks/stored-markup-probe.yaml`
- `playbooks/text-interpolation.yaml`
- `playbooks/timing-attack-user-enum.yaml`
- `playbooks/trace-method-enabled.yaml`
- `playbooks/trace-method.yaml`
- `playbooks/transport-hygiene-check.yaml`
- `playbooks/traversal-directory-list.yaml`
- `playbooks/traversal-file-read.yaml`
- `playbooks/traversal-read.yaml`
- `playbooks/upload-canary.yaml`
- `playbooks/url-secret.yaml`
- `playbooks/username-enum.yaml`
- `playbooks/weak-password-policy.yaml`
- `playbooks/weak-session-id-probe.yaml`
- `playbooks/webauthn-rp.yaml`
- `playbooks/websocket-origin.yaml`
- `playbooks/wsdl-endpoint.yaml`
- `playbooks/xml-tag-injection.yaml`
- `playbooks/xpath-injection.yaml`
- `playbooks/xslt-injection.yaml`
- `playbooks/xxe-file-read.yaml`
- `playbooks/xxe-oob-probe.yaml`
- `playbooks/xxe-php-filter-source.yaml`

## wordlists

- `wordlists/backups/backups.txt`
- `wordlists/dirs/dirs.txt`
- `wordlists/lfi/lfi.txt`
- `wordlists/params/params.txt`
- `wordlists/sqli/sqli.txt`
- `wordlists/xss/xss.txt`
