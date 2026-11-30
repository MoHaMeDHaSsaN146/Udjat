# CLASSIFICATION.md — all 107 detectors under PD-10

**Seat:** agent-5. **Date:** 2026-11-30. **Status:** classification complete; nothing executed
(Kali unreachable — see `log.md`). This file is the gate the operator asked for: no detector
is converted before its class and reason are written here.

## Method (what was read, not assumed)

- Corpus enumerated from `tests/fixtures/articles/*.json`: **378 fixtures, 107 distinct
  `detector` values**. Every one of the 107 resolves to a capability module (`NAME`), and
  every module with a fixture was read at docstring/mechanism level (135 `NAME` modules
  total, 107 fixture-backed, 28 without a fixture).
- Classification is by **oracle mechanics**, not by category name:
  - **A — tree-able:** the claim is decided by a bounded request/response exchange (even a
    multi-step deterministic one: baseline + control + payload). It can be a path tree.
  - **B — external node:** the claim needs orchestration a step chain cannot represent
    (state that outlives the request, several source addresses, repeated sampling, a
    human/workflow step). It is state-changing, or auth-attempt, or statistical. Its logic
    stays code; it exposes `produces`/`consumes` so it can still be chained.
  - **C — outside:** the claim is not "I sent a value and read the server's answer" at all.
    It is static analysis of served source or offline analysis of an artifact the operator
    supplies. No tree, **no ports**.
- A detector that is class A can still require approval (`jwt_alg_none` is AUTHN-critical)
  or have a dossier-only write branch (`admin_bfla`). That is a safety flag, not class B;
  class B is about *logic shape*.
- Ports use the closed vocabulary in `TREE-DESIGN.md` Appendix A. `-` means the finding is
  terminal: no chain-relevant capability yet. `opt(...)` is an optional consume (a chain
  can use it, the detector does not require it).

## Class counts

| Class | Count | Meaning |
|---|---:|---|
| A — tree-able | **90** | 153+ fixtures, including the first two conversion batches |
| B — external node | **10** | write/auth-attempt/statistical orchestration; dossier-only where state changes |
| C — outside | **7** | offline artifact or served-source analysis; no tree, no ports |
| **Total** | **107** | every fixture-backed detector accounted for |

Class B (10): `ssrf_url_fetch`, `mass_assignment_probe`, `default_credentials_probe`,
`username_enum_probe`, `weak_password_policy_probe`, `token_randomness_probe`,
`password_reset_host_probe`, `cache_deception_probe`, `account_lockout_scope_probe`,
`session_fixation_probe`.

Class C (7): `jwt_claims_probe`, `client_side_path_traversal_probe`,
`service_worker_import_probe`, `oauth_state_probe`, `saml_response_probe`,
`remember_token_probe`, `oauth_request_review_probe`.

---

## Boundary rulings (A vs B, technical reason per detector)

The operator asked for the four ambiguous cases to be fixed before batch A2. "Class A" means
the **claim shape** is a bounded request/response chain; it does **not** mean auto-executable.
Execution policy is a separate field (`safety_class`, `requires_approval`).

| Detector | Ruling | Technical reason |
|---|---|---|
| `username_enum_probe` | **B** (unchanged) | Sends two failed logins. The oracle is a differential, but the effect (failure counter, possible lockout) outlives the response; the engine must not auto-run it as a read-only tree. It stays an external `auth_attempt` node with `username-enumeration` output. |
| `account_lockout_scope_probe` | **B** (unchanged) | Tries one account from three source addresses and compares lockout markers. The claim is about a stateful counter across requests/addresses, not one response; the counter can outlive the run. External `auth_attempt` node. |
| `admin_bfla` | **A**, write branch excluded | The executed half is one `OPTIONS` with the peer session (2xx/405 vs 401/403), read-only and single-response. The `DELETE` branch is a separate state-changing dossier and is **not** part of the tree; if it were included the whole detector would be B. Tree step: `method-surface`, `http-method`, `method-enumeration`, `status-delta`, consumes `peer-session`. |
| `jwt_alg_none` | **A**, approval required | GET-only replay of an unsigned token; no target state changes. Its claim is a bounded preflight+forged comparison, so the shape is A. But it is AUTHN-critical: the A2 step is `safety_class=auth_attempt` and the tree sets `requires_approval`, so the engine never auto-runs it and no state-changing exception is created. |

These rulings are implemented in `pathways_drafts/batch_a2.py` (the two B nodes stay in
`pathways/registry.py`; `admin_bfla` and `jwt_alg_none` are A2 trees).

## The 107 (fixture count measured from the corpus)

| # | Detector | Fix. | Class | Technical reason (what decides the verdict) | Ports produced → consumed |
|---:|---|---:|---|---|---|
| 1 | `serialized_blob_probe` | 22 | A | One GET; serializer wire signature in body/cookie; never deserializes | deserialization-surface → - |
| 2 | `debug_surface_probe` | 20 | A | Fixed management paths; body signature per product, status alone rejected | route-inventory → opt(internal-network-reach) |
| 3 | `verbose_error_probe` | 19 | A | Baseline + 3 malformed shapes; DBMS/framework marker vocabulary in body | parser-error-vocabulary → - |
| 4 | `config_disclosure_probe` | 16 | A | Declared config route + random sibling control; structured doc + credential key | credential-material → - |
| 5 | `reflection_probe` | 14 | A | Budgeted GETs; framed `<b>`/quote marker returns unencoded vs benign frame | html-injection → html-response |
| 6 | `ssrf_url_fetch` | 13 | **B** | Oracle is a callback fetch (outbound, can create a record); state-changing gate | internal-network-reach → - |
| 7 | `host_header_probe` | 10 | A | Plain/XFH/control/Host reads; canary only for forwarding header | host-header-reflection → html-response |
| 8 | `frame_protection_probe` | 10 | A | Header-only judgement: XFO value or CSP frame-ancestors | clickjacking-surface → - |
| 9 | `csrf_form_surface_probe` | 10 | A | Parses POST forms for a hidden token + SameSite; never submits | csrf-surface → html-response |
| 10 | `xxe_entity_probe` | 9 | A | Plain/entity/wrapper POSTs; entity expands, then own-script php filter | file-read → xml-document |
| 11 | `traversal_read_probe` | 8 | A | Public file bytes via parent segments equal direct read; random control | file-read → - |
| 12 | `cors_misconfig_probe` | 8 | A | Canary/null/own origin; ACAO echo + ACAC read together | cross-origin-read → - |
| 13 | `path_normalization_bypass` | 7 | A | Denied baseline + fixed normalizations; unrelated-header control + recheck | restricted-function-access → - |
| 14 | `nosql_operator_probe` | 7 | A | Baseline/control/operator result counts, strict three-way relation | query-language-control → json-response |
| 15 | `graphql_introspection_probe` | 7 | A | One standard `__schema{queryType{name}}` POST; data.__schema | api-schema → - |
| 16 | `websocket_origin_probe` | 6 | A | Two handshakes (foreign/own Origin), accept digest validated | websocket-hijack → opt(authenticated-session) |
| 17 | `mass_assignment_probe` | 6 | **B** | PUT privileged fields then read back; object write is state-changing | privilege-write → owner-session |
| 18 | `command_injection_probe` | 6 | A | Sends only unbalanced shell constructs; shell syntax error vs baseline | command-syntax-oracle → - |
| 19 | `api_schema_exposure_probe` | 6 | A | Definition doc anonymously + documented unauth operations measured | api-schema, route-inventory → - |
| 20 | `vcs_exposure_probe` | 5 | A | .git/.svn/... + random control; soft-404 and 403 separated | source-disclosure → - |
| 21 | `ssti_probe` | 5 | A | Three syntaxes; product appears and literal disappears vs baseline | template-evaluation → html-response |
| 22 | `default_credentials_probe` | 5 | **B** | Login attempts create sessions/lock accounts; declared pairs only | authenticated-session → opt(credential-material) |
| 23 | `backup_file_probe` | 5 | A | Fixed names; archive/dump signature + random soft-404 control | source-disclosure → - |
| 24 | `unauth_object_read` | 4 | A | Anonymous replay of object routes; 2xx object body, empty-JSON rules | cross-tenant-object-read → - |
| 25 | `tabnabbing_probe` | 4 | A | Parses `_blank` anchors without rel; cross-origin only | reverse-tabnabbing → - |
| 26 | `open_redirect_probe` | 4 | A | `.invalid` canary in Location vs same route without the parameter | redirect-target-control → - |
| 27 | `mfa_step_skip_probe` | 4 | A | Pre-OTP session vs anonymous on the post-MFA route | pre-mfa-session-access → authenticated-session |
| 28 | `jwt_claims_probe` | 4 | **C** | Sends nothing; offline claims review of a supplied token | - |
| 29 | `username_enum_probe` | 3 | **B** | Sends two failed logins; differential body/status; lockout risk | username-enumeration → - |
| 30 | `unicode_normalization_probe` | 3 | A | Framed fullwidth/ligature char returns the folded equivalent | input-canonicalization → - |
| 31 | `privilege_parameter_probe` | 3 | A | Fixed route + one benign flag; unrelated parameter/header controls | restricted-function-access → - |
| 32 | `orm_injection_probe` | 3 | A | Unbalanced quotes; Hibernate/JPQL/ANTLR error vs benign baseline | parser-error-vocabulary → - |
| 33 | `object_existence_oracle_probe` | 3 | A | Stored id vs two random ids; status difference, unstable = inconclusive | object-existence-oracle → - |
| 34 | `oauth_redirect_probe` | 3 | A | `.invalid` redirect_uri appears in Location; no follow, no login | redirect-target-control → - |
| 35 | `negative_quantity_probe` | 3 | A | Quote total at qty 1 vs -1, server-computed; never checks out | business-rule-bypass → - |
| 36 | `jwt_alg_none` | 3 | A | Owner vs alg=none token; same 2xx/body; session preflight | token-forgery → captured-token |
| 37 | `http_methods_surface_probe` | 3 | A | One OPTIONS; Allow/DAV advertised, nothing tried | route-inventory → - |
| 38 | `dotenv_exposure_probe` | 3 | A | `/.env` served; key names only, values never stored | credential-material → - |
| 39 | `directory_listing_probe` | 3 | A | Autoindex signatures per server; 200 alone is not a listing | route-inventory → - |
| 40 | `dangling_markup_probe` | 3 | A | Raw marker + attribute runs to next quote/end; no callback | html-injection → html-response |
| 41 | `csp_weakness_probe` | 3 | A | Parses directives: unsafe-inline/eval, allowlist wildcard, base-uri | browser-execution-context → - |
| 42 | `crlf_reflection_probe` | 3 | A | Baseline/marker/encoded CRLF; canary header only in third response | header-injection → - |
| 43 | `cookie_prefix_probe` | 3 | A | Set-Cookie `__Host-`/`__Secure-` rule violation; values never read | cookie-prefix-violation → - |
| 44 | `client_side_path_traversal_probe` | 3 | **C** | Static read of page+JS for source/sink/prefix; no value is sent | - |
| 45 | `xssi_probe` | 2 | A | Bare JSON, no anti-hijack prefix, no nosniff | cross-origin-read → json-response |
| 46 | `xpath_error_probe` | 2 | A | Quote-only parser error, plain token control; generic page excluded | parser-error-vocabulary → - |
| 47 | `weak_password_policy_probe` | 2 | **B** | One registration creates an account | authenticated-session → - |
| 48 | `uuid_insecurity_probe` | 2 | A | One GET; reports v1/v7 identifiers with embedded time | predictable-identity → - |
| 49 | `trusted_header_bypass` | 2 | A | Fixed route + forwarding/override headers; unrelated-header + recheck | restricted-function-access → - |
| 50 | `token_randomness_probe` | 2 | **B** | Repeated sampling; counter/duplicate detection is statistical | predictable-token → session-material |
| 51 | `ssi_injection_probe` | 2 | A | Framed `#echo` directive; evaluated date inside the frame | template-evaluation → html-response |
| 52 | `source_map_probe` | 2 | A | Follows same-origin scripts/maps; map JSON with `sources` | source-disclosure → - |
| 53 | `service_worker_import_probe` | 2 | **C** | Reads worker source for a cross-origin `importScripts` call | - |
| 54 | `robots_disclosure_probe` | 2 | A | Reads robots/sitemap; reports unlinked entries, requests none | route-inventory → - |
| 55 | `password_reset_host_probe` | 2 | **B** | Reset sends mail; XFH canary in body/Location | host-header-poisoning → opt(host-header-reflection) |
| 56 | `parameter_pollution_probe` | 2 | A | A/B/duplicate; both values echoed = parser differential | parameter-parsing-differential → - |
| 57 | `oauth_state_probe` | 2 | **C** | Finds an authorize URL and parses it offline; nothing followed | - |
| 58 | `numeric_bounds_probe` | 2 | A | Quote endpoint baseline + four out-of-range values; no order | business-rule-bypass → - |
| 59 | `lfi_wrapper_probe` | 2 | A | php://filter base64 on the app's own script; decoded `<?php` | file-read → - |
| 60 | `ldap_injection_probe` | 2 | A | Baseline/broken/control; LDAP error or widened count | parser-error-vocabulary → - |
| 61 | `graphql_alias_probe` | 2 | A | 1 vs 3 cheap `__typename` aliases; response growth | graphql-cost-amplification → - |
| 62 | `firebase_rules_probe` | 2 | A | Anonymous `/.json?shallow=true`; rules `true` returns key tree | cross-tenant-object-read → - |
| 63 | `email_header_injection_probe` | 2 | A | Canary + encoded newline reflected in preview/error; mail never sent | header-injection → - |
| 64 | `csv_injection_probe` | 2 | A | Framed `=` cell exported at a cell boundary without a guard | formula-injection → - |
| 65 | `comment_disclosure_probe` | 2 | A | HTML comments parsed, sensitive-keyword match only | source-disclosure → - |
| 66 | `cache_deception_probe` | 2 | **B** | Writes a shared cache entry (outlives the request), gated | shared-cache-entry → authenticated-session |
| 67 | `account_lockout_scope_probe` | 2 | **B** | Failed logins from 3 addresses; counter scope is stateful | distributed-auth-attempt → - |
| 68 | `xslt_injection_probe` | 1 | A | `system-property()` lookup returns processor vendor/version | template-evaluation → xml-document |
| 69 | `xml_tag_injection_probe` | 1 | A | `<` causes parser error or injected element appears as markup | xml-markup-injection → xml-document |
| 70 | `url_secret_probe` | 1 | A | Parses page links; reports credential-shaped query parameter names | credential-material → html-response |
| 71 | `trace_method_probe` | 1 | A | TRACE echo of a canary header; 405/501 and no-echo are negative | request-echo → - |
| 72 | `text_interpolation_probe` | 1 | A | `${date:}`/`${sys:}` lookups replace the literal | template-evaluation → html-response |
| 73 | `static_alias_traversal_probe` | 1 | A | Off-by-slash alias: direct file bytes vs traversal, random control | file-read → - |
| 74 | `sse_stream_probe` | 1 | A | Reads one event stream anonymously | real-time-stream-leak → - |
| 75 | `sri_probe` | 1 | A | Counts cross-origin script/link tags without an integrity hash | supply-chain-execution → - |
| 76 | `session_fixation_probe` | 1 | **B** | Pre-set cookie + real login, compares identifier; auth state change | session-hijack → - |
| 77 | `security_headers_probe` | 1 | A | Missing XCTO/CSP/Referrer-Policy; HSTS only over https | missing-browser-hardening → - |
| 78 | `secret_pattern_probe` | 1 | A | Fixed credential key shapes in body; values redacted; placeholders excluded | credential-material → html-response |
| 79 | `saml_response_probe` | 1 | **C** | Offline base64 assertion field review; nothing sent or re-signed | - |
| 80 | `saml_metadata_probe` | 1 | A | GET metadata; explicit signing waiver or SHA-1 declaration | saml-signing-waiver → - |
| 81 | `rsql_injection_probe` | 1 | A | Exact filter vs wildcard record counts | query-language-control → json-response |
| 82 | `remember_token_probe` | 1 | **C** | Decodes a supplied cookie offline; sends nothing | - |
| 83 | `reflected_file_download_probe` | 1 | A | Content-Disposition filename carries marker and `.html` | content-disposition-control → - |
| 84 | `referer_bypass` | 1 | A | Bare vs own/root/foreign Referer; foreign and 404 stay denied | restricted-function-access → - |
| 85 | `prssi_probe` | 1 | A | Stylesheet parsed for a relative `@import` target | stylesheet-import-control → - |
| 86 | `payment_link_probe` | 1 | A | Bearer link read anonymously vs with session; never pays/cancels | bearer-order-access → - |
| 87 | `oidc_discovery_probe` | 1 | A | One discovery document; weak grants (implicit/password) reported | identity-surface-map → - |
| 88 | `oauth_request_review_probe` | 1 | **C** | Offline parse of a supplied authorize URL; no request, no code | - |
| 89 | `log_injection_probe` | 1 | A | Canary in input route then in log viewer; never-sent canary control | log-injection → - |
| 90 | `llm_surface_probe` | 1 | A | Anonymous GET of the model catalogue; no prompt/token spend | model-catalogue → - |
| 91 | `jsonp_probe` | 1 | A | Random callback name wrapped in the body + JavaScript content type | cross-origin-read → json-response |
| 92 | `graphql_suggestion_probe` | 1 | A | Valid `__typename` then unknown field; suggestion array/error | api-schema → - |
| 93 | `graphql_batching_probe` | 1 | A | One operation vs a JSON array of two executed in one request | graphql-cost-amplification → - |
| 94 | `format_string_probe` | 1 | A | `%s`/`%x`/`%p` conversion output vs inert control | parser-error-vocabulary → - |
| 95 | `feature_flag_bypass_probe` | 1 | A | Invented flag in header/query changes the same GET | restricted-function-access → - |
| 96 | `etag_inode_probe` | 1 | A | `"inode-size-mtime"` ETag parse; header only | filesystem-metadata → - |
| 97 | `esi_marker_probe` | 1 | A | `udjat<!--esi-->mark` joins when the edge evaluates ESI | template-evaluation → html-response |
| 98 | `document_render_probe` | 1 | A | Plain vs `<b>` marker survives in the generated document | document-markup-injection → - |
| 99 | `cypher_injection_probe` | 1 | A | Unbalanced quote; Neo4j exception family vs baseline | parser-error-vocabulary → json-response |
| 100 | `csp_nonce_reuse_probe` | 1 | A | Two no-cache responses; equal nonce, cache HIT excluded | browser-execution-context → html-response |
| 101 | `crossdomain_policy_probe` | 1 | A | Policy root + wildcard grant; named origins are negative | cross-origin-read → - |
| 102 | `coupon_sqli` | 1 | A | Benign vs single quote; DB error delta, no stacking | parser-error-vocabulary → - |
| 103 | `bucket_listing_probe` | 1 | A | S3/Azure/GCS listing markers; access-denied is negative | bucket-enumeration → opt(internal-network-reach) |
| 104 | `bola_object_read` | 1 | A | Owner vs peer session on one object URL; id scalar/owner-field proof | cross-tenant-object-read → owner-session, peer-session |
| 105 | `authenticated_cache_probe` | 1 | A | One session GET; Cache-Control/Expires decide sharing | shared-cache-entry → authenticated-session |
| 106 | `api_version_rollback` | 1 | A | Version segment rewritten; 2xx different content, unrelated version denied | restricted-function-access → - |
| 107 | `admin_bfla` | 1 | A | Safe half OPTIONS with peer session; DELETE only with explicit approval | restricted-function-access → peer-session |

---

## 28 capability modules with **no fixture** (outside the 107, not converted yet)

These are shipped detectors the corpus never exercises. A tree for them would be design
without evidence, so they are listed for the operator rather than silently converted.

`autocomplete_probe`, `balance_inflation`, `bola_query_read`, `browser_client_probe`,
`credential_stuffing_probe`, `excessive_data`, `graphql_depth_probe`,
`grpc_reflection_probe`, `internal_property_read`, `internal_property_update`,
`jquery_extend_pp_probe`, `method_access_bypass_probe`, `method_override_probe`,
`method_tampering_bypass`, `middleware_subrequest_bypass`, `mixed_content_probe`,
`otp_reset_flow`, `padding_oracle_probe`, `parser_type_confusion_probe`,
`refund_without_return`, `response_header_override_probe`, `response_splitting_probe`,
`rounding_probe`, `saml_wrap_probe`, `secondary_object_reference`, `tls_hygiene_probe`,
`webauthn_rp_probe`, `websocket_upgrade_probe`.

Proposed next pass (in `PROPOSALS.md`, not executed): classify these too, add at least one
fixture each where a public write-up exists, then convert the A-shaped ones.

**Operator Q5 (2026-11-30):** no detector without a real fixture may be a chain participant.
`graphql_depth_probe` is therefore barred from chains and was removed from batch A1; it stays
in this gap list until a fixture exists. (`padding_oracle_probe`, `refund_without_return` and
the rest remain outside the tree until they have evidence too.)

## Class C — why no ports (PD-10 reason)

PD-11 says every tree *exit* and every external node declares `produces`. A class C detector
is neither: it is not a route a scanner drives against the target, so there is no capability
it can hand to a chain. `jwt_claims_probe` and `remember_token_probe` decode values the
operator already holds; `saml_response_probe` decodes a captured assertion;
`oauth_request_review_probe` and `oauth_state_probe` parse an authorize URL;
`client_side_path_traversal_probe` and `service_worker_import_probe` read served source text.
Giving them ports would imply an execution path that does not exist.

## Integrity notes

- Fixture counts are from `grep` over `tests/fixtures/articles/*.json`, not from ledgers.
- No file under `app/`, `tests/`, `playbooks/`, `techniques/` or `labs/` was edited.
- Nothing in this file is claimed as tested on a target; this is classification evidence from
  the detector source and the corpus, and it is marked **not executed** because the Kali host
  is down.
