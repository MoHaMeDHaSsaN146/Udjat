# فهرس الدوال — مولّد آليًا

للتحديث: `python scripts/update_docs.py`. للتحقق: أضف `--check`.

يشمل الدوال والـmethods والدوال الداخلية والـroutes؛ أرقام السطور من النسخة الحالية.

## app/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/__main__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/_restart_worker.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `main(argv: list[str] | None=None)` | 19 | راجع التنفيذ والـcallers في الملف. |

## app/account_setup.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_NoRedirect.redirect_request(self, req, fp, code, msg, headers, newurl)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `_read(response)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `_redact(text: str, password: str)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `_message(body: str, password: str)` | 61 | A short, redacted server message for the operator. |
| `_body_failed(payload)` | 77 | Recognise the common explicit failure shapes a 2xx can still carry. |
| `register(project, signup_url: str, fields: dict[str, str], password: str, *, format: str='json', password_field: str='password', timeout: int=DEFAULT_TIMEOUT, insecure: bool=False)` | 94 | Perform exactly one operator-authorized signup POST. |

## app/active_web.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_NoRedirect.redirect_request(self, req, fp, code, msg, headers, newurl)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `_direct(req, timeout=TIMEOUT)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `_text(raw: bytes)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `_json(raw: bytes)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `Probe.__init__(self, opener: Callable | None=None, confirm: Callable | None=None, timeout: int=TIMEOUT, max_requests: int=MAX_REQUESTS, auth: AuthStage | None=None)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `Probe.request(self, method: str, url: str, *, headers: dict | None=None, data: bytes | None=None, reason: str='active web detection', use_auth: bool=True, readonly_query: bool=False)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `_finding(check: str, category: str, title: str, url: str, path: str, status: int, evidence: str, **raw)` | 232 | راجع التنفيذ والـcallers في الملف. |
| `_home_page(probe: Probe, base: str)` | 239 | راجع التنفيذ والـcallers في الملف. |
| `_emails(text: str)` | 244 | راجع التنفيذ والـcallers في الملف. |
| `_token_key(data)` | 251 | راجع التنفيذ والـcallers في الملف. |
| `_login_ok(resp)` | 265 | راجع التنفيذ والـcallers في الملف. |
| `_token_value(data)` | 271 | The actual token value, never logged or returned in evidence. |
| `_post_login(probe: Probe, url: str, identity: str, user: str, password: str)` | 291 | راجع التنفيذ والـcallers في الملف. |
| `_login_bypasses(probe: Probe, base: str)` | 300 | راجع التنفيذ والـcallers في الملف. |
| `_registration(probe: Probe, base: str)` | 384 | راجع التنفيذ والـcallers في الملف. |
| `_exposed_paths(probe: Probe, base: str)` | 439 | راجع التنفيذ والـcallers في الملف. |
| `_cors(probe: Probe, base: str)` | 466 | راجع التنفيذ والـcallers في الملف. |
| `_public_feedback(probe: Probe, base: str)` | 485 | Public feedback that carries user identifiers/email fragments. |
| `_stored_markup(probe: Probe, base: str)` | 523 | A product/API response contains active markup, not just a reflection. |
| `_schema_names(resp)` | 542 | Schema type names from an introspection response; no body is kept. |
| `_graphql_introspection(probe: Probe, base: str)` | 556 | Introspection probe; GET first, then the same fixed query as POST. |
| `_jwt_claims(token: str)` | 600 | راجع التنفيذ والـcallers في الملف. |
| `_authz(probe: Probe, base: str)` | 608 | Read-only object/collection access check with one throwaway account. |
| `_backup_bypass(probe: Probe, base: str)` | 697 | Encoded-NUL suffix bypasses a server-side extension allowlist. |
| `_access_logs(probe: Probe, base: str)` | 728 | A directory listing can expose rotated access logs. |
| `_admin_config(probe: Probe, base: str)` | 758 | راجع التنفيذ والـcallers في الملف. |
| `_scoreboard(probe: Probe, base: str)` | 776 | راجع التنفيذ والـcallers في الملف. |
| `_sql_error_disclosure(probe: Probe, base: str)` | 796 | راجع التنفيذ والـcallers في الملف. |
| `_error_disclosure(probe: Probe, base: str)` | 815 | راجع التنفيذ والـcallers في الملف. |
| `_redirect_host(target: str)` | 833 | Hostname of a redirect target, including the protocol-relative form. |
| `_meta_refresh_targets(body: str)` | 841 | URLs a page navigates to through <meta http-equiv="refresh">. |
| `_open_redirect(probe: Probe, base: str)` | 866 | Report an external navigation sink, whether 3xx or meta refresh. |
| `catalog()` | 969 | JSON-safe check metadata for the API and settings page. |
| `_selected_checks(checks: list[str] | tuple[str, ...] | None)` | 978 | راجع التنفيذ والـcallers في الملف. |
| `run(project, base_url: str, *, opener: Callable | None=None, confirm: Callable | None=None, timeout: int=TIMEOUT, max_requests: int=MAX_REQUESTS, checks: list[str] | tuple[str, ...] | None=None, session_name: str | None=None)` | 988 | Run selected detection families once, bounded, with per-check status. |

## app/active_web_config.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_disabled(project)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `disabled(project)` | 40 | Disabled check ids in catalog order. |
| `_save_disabled(project, values: set[str])` | 46 | راجع التنفيذ والـcallers في الملف. |
| `set_enabled(project, check_id: str, enabled: bool)` | 53 | Persist one toggle; returns the resulting disabled-id list. |
| `selected_ids(project, profile: str='full')` | 66 | Check ids to run for ``safe`` (default scan) or ``full`` (explicit). |
| `overview(project)` | 76 | Catalog + current state + the latest recorded run for each check. |

## app/adapters.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_legacy_snapshot_path()` | 196 | The pre-2026-11 shared store (kept read-only as the migration source). |
| `snapshot_path()` | 202 | Per-host snapshot file. |
| `_note_matches_this_host(note: str)` | 216 | False when the note names another platform in its own text. |
| `_migrate_legacy_snapshot(path: Path)` | 224 | Carry this host's own entries out of the shared file, once. |
| `_empty_entry()` | 261 | راجع التنفيذ والـcallers في الملف. |
| `_load()` | 266 | راجع التنفيذ والـcallers في الملف. |
| `_save(data: dict)` | 294 | راجع التنفيذ والـcallers في الملف. |
| `_now()` | 301 | راجع التنفيذ والـcallers في الملف. |
| `_platform()` | 305 | راجع التنفيذ والـcallers في الملف. |
| `_digest(text: str)` | 309 | راجع التنفيذ والـcallers في الملف. |
| `marker_digest(name: str)` | 313 | A-30: digest of one tool's pinned verdict-marker literals. |
| `marker_pin_status(name: str)` | 319 | A-30: 'no-snapshot' \| 'unpinned' \| 'pinned' \| 'markers-changed'. |
| `_inside_ip(text: str, start: int, end: int)` | 335 | True when this span is one octet-run of an address, not a version. |
| `_version(text: str, prefer_label: bool=False)` | 347 | First real version token, or the one a version banner names. |
| `is_introspection(cmd)` | 364 | راجع التنفيذ والـcallers في الملف. |
| `_failure_tail(stderr: str)` | 371 | Last meaningful line of a failed probe's stderr, for its disable reason. |
| `blocked_by_contract(cmd)` | 389 | Return the disabled adapter stem if cmd must not spawn, else None. |
| `probe(contract: Contract, timeout: int=15)` | 399 | Run the contract's bounded help probe. Local only, no target traffic. |
| `_verify_one(contract: Contract, force: bool=False)` | 447 | راجع التنفيذ والـcallers في الملف. |
| `verify(names, force: bool=False)` | 497 | Probe + snapshot-compare without policy side effects (no disabling). |
| `ensure(names, force: bool=False)` | 508 | verify() + drift policy: unsafe verdicts disable the adapter explicitly. |
| `ensure_collectors(collector_names)` | 534 | Pre-scan preflight: probe every unique executable the selected set uses. |
| `approve(name: str)` | 544 | Promote the observed snapshot to approved (explicit operator review). |
| `_template_reason(evidence: str)` | 568 | Why this note is a fill-in template rather than evidence, else ''. |
| `_contract_name(name: str)` | 586 | Resolve a contract name or any registered binary stem to its contract. |
| `record_live_acceptance(names, evidence: str)` | 597 | Record REAL live verification. Deliberately explicit: nothing sets this |
| `live_verified(name: str)` | 619 | A-42 admission half: does this tool carry an operator live-acceptance note? |
| `revoke_live_acceptance(names)` | 634 | Withdraw recorded live acceptance; the gateway closes again at once. |
| `scan_host_note(verdicts: dict)` | 667 | One line when this box has no scanning toolchain at all, else ''. |
| `report()` | 679 | راجع التنفيذ والـcallers في الملف. |
| `live_claim()` | 698 | Honest one-liner: never claims adapters were tested live without a note. |
| `disabled_names()` | 708 | راجع التنفيذ والـcallers في الملف. |
| `contract_disabled(names)` | 713 | Pure lookup (no probing): which of these adapters are disabled NOW? |
| `reset()` | 727 | Clear memory only; persisted disable decisions survive restart simulation. |
| `disabled_path()` | 735 | Installation-local state, alongside help snapshots; never a Git artifact. |
| `_known_stems()` | 740 | راجع التنفيذ والـcallers في الملف. |
| `_persisted_disabled(strict: bool=False)` | 745 | راجع التنفيذ والـcallers في الملف. |
| `_persist_disable(stem: str, disabled: bool, reason: str='')` | 768 | Transactional across processes; enabling requires readable committed state. |

## app/advanced.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `connect(project)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `preview(project, kind, inputs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `run(project, kind, inputs, approved_by, job_id)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `history(project)` | 76 | راجع التنفيذ والـcallers في الملف. |

## app/ai_control.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `tool_schemas(include_propose: bool=False)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `resolve_project(name: str)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `_connection(project)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `history(project, session_id)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `save_turn(project, session_id, request_id, question, answer)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `get_action(project, action_id)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `list_actions(project)` | 153 | راجع التنفيذ والـcallers في الملف. |
| `_finish(project, action_id, status, result)` | 162 | راجع التنفيذ والـcallers في الملف. |
| `_launch(fn)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `ControlContext.options(self)` | 186 | راجع التنفيذ والـcallers في الملف. |
| `ControlContext.dispatch(self, name, arguments)` | 197 | راجع التنفيذ والـcallers في الملف. |
| `ControlContext.dispatch.work()` | 236 | راجع التنفيذ والـcallers في الملف. |
| `ControlContext._agent_source(self)` | 256 | راجع التنفيذ والـcallers في الملف. |
| `ControlContext._validate(self, name, args)` | 260 | راجع التنفيذ والـcallers في الملف. |
| `ControlContext._execute(self, name, args)` | 282 | راجع التنفيذ والـcallers في الملف. |
| `ControlContext._check(self, match_id)` | 317 | راجع التنفيذ والـcallers في الملف. |

## app/api_specs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_load_doc(doc)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `_pointer(doc, pointer: str)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `_collect_refs(node, out: list, budget: int=MAX_REF_NODES)` | 85 | Bounded walk collecting every $ref string under node. |
| `_resolve_external(project, base_url: str | None, ref: str, stats: dict)` | 100 | Resolve one $ref: internal pointer, or scope-checked bounded fetch. |
| `_completeness(node, doc: dict, project, base_url: str | None, stats: dict)` | 140 | full when every reachable $ref resolves; partial otherwise (counted). |
| `_parameters(item: dict, doc: dict, project, base_url, stats)` | 173 | Parameter names/meta only — default/example VALUES are never copied. |
| `import_openapi(project, doc, label: str='openapi', *, base_url: str | None=None)` | 198 | Parse an OpenAPI/Swagger document into operation entities (local only). |
| `fetch_openapi(project, url: str, label: str='openapi', *, base_url: str | None=None)` | 250 | Fetch a document with the operator's consent — scope+budget checked. |
| `introspect_graphql(project, url: str, label: str='graphql')` | 270 | Authorized introspection: active POST through scope+budget. |
| `fetch_well_known(project, host: str, label: str='well-known')` | 327 | Fetch the fixed .well-known set; endpoint-bearing JSON becomes operations. |
| `record(project, result: dict, scan_id: int | None=None)` | 385 | Persist operations: concrete paths become endpoints, templates stay findings. |
| `list_operations(project, limit: int=200)` | 426 | راجع التنفيذ والـcallers في الملف. |

## app/auth_stage.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AuthStage.__init__(self, project, session_name: str | None=None)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `AuthStage.configured(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `AuthStage.headers_for(self, url: str)` | 46 | Session headers for exactly this URL, or an empty mapping. |
| `AuthStage.apply(self, url: str, headers: dict[str, str] | None=None)` | 80 | Merge session headers under explicit per-request headers. |
| `AuthStage.summary(self)` | 90 | راجع التنفيذ والـcallers في الملف. |

## app/authcrawl.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_login_like(url: str)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `crawl(project, session_name: str, *, max_pages: int=MAX_AUTH_PAGES, max_depth: int=MAX_AUTH_DEPTH, on_item=None)` | 45 | Crawl one host while authenticated as ``session_name``. |
| `run_pair(project, name_a: str, name_b: str, *, max_pages: int=MAX_AUTH_PAGES, max_depth: int=MAX_AUTH_DEPTH, on_item=None)` | 153 | Crawl the same host as two sessions; the diff becomes matrix candidates. |
| `record_run(project, run: dict, scan_id: int | None=None, finish: bool=True)` | 178 | Persist crawled endpoints and diff candidates under one scan row. |

## app/authlogin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_identity_key(name: str)` | 52 | The bare field name behind framework wrappers: ``user[login]`` -> ``login``. |
| `_FormParser.__init__(self, base_url: str)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `_FormParser.handle_starttag(self, tag, attrs)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `_FormParser.handle_endtag(self, tag)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `_FormParser.close(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `_NoRedirect.redirect_request(self, *args, **kwargs)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `parse_forms(body: bytes | str, base_url: str)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `_opener(jar: http.cookiejar.CookieJar, follow: bool, ssl_context=None)` | 170 | Budget-aware when a run context exists, plain otherwise. |
| `_read(response)` | 193 | راجع التنفيذ والـcallers في الملف. |
| `_looks_like_html_page(body: str, content_type: str)` | 200 | Whether the GET answer is an HTML page, even when no form was found. |
| `_credential_form(forms, username_field, password_field)` | 219 | The form that can carry a credential pair, plus its two slots. |
| `_primary_submit(fields)` | 258 | The submit control a legacy login handler expects to be pressed. |
| `_cookie_header(jar: http.cookiejar.CookieJar)` | 276 | راجع التنفيذ والـcallers في الملف. |
| `_scrub(text: str, *secrets: str)` | 283 | راجع التنفيذ والـcallers في الملف. |
| `_find_token(payload)` | 290 | The first bearer-shaped token in a JSON login response. |
| `_json_login(login_url: str, username: str, password: str, *, username_field: str | None, password_field: str | None, timeout: int, context)` | 315 | One JSON credential POST for API/SPA logins that have no HTML form. |
| `login(project, login_url: str, username: str, password: str, *, username_field: str | None=None, password_field: str | None=None, timeout: int=DEFAULT_TIMEOUT, insecure: bool=False, mode: str='auto')` | 375 | Perform the single operator-authorized login POST. |
| `save(project, name: str, role: str, host: str, result: dict, https_only: bool=False)` | 504 | Persist a successful login as a normal session (cookies only). |

## app/authz.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `mutate_known_id(url, mutation)` | 13 | One explicitly selected query parameter; never enumerate unknown IDs. |
| `plan(project, inputs)` | 65 | Validate the complete matrix before any network activity. |
| `execute(finding, inputs, project)` | 163 | راجع التنفيذ والـcallers في الملف. |

## app/authz_matrix.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_default_opener(req, timeout=TIMEOUT)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `_text(raw: bytes)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `_json(raw: bytes)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `_request(opener: Callable, url: str, headers: dict | None=None, timeout: int=TIMEOUT)` | 99 | One bounded GET; every failure shape is data, never an exception. |
| `_ok(resp: dict | None)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `_slash_redirect(url: str, resp: dict | None)` | 141 | Same-origin trailing-slash normalisation only. |
| `_denied(resp: dict | None)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `_id_echo(text: str, value: str)` | 176 | راجع التنفيذ والـcallers في الملف. |
| `_fingerprint(text: str, values: list[str])` | 185 | راجع التنفيذ والـcallers في الملف. |
| `_shape(payload, limit: int=200)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `_shape.walk(node, path: str, depth: int)` | 197 | راجع التنفيذ والـcallers في الملف. |
| `_similarity(owner: dict, peer: dict, values: list[str])` | 215 | Shape/fingerprint comparison; never reads a secret, only structure. |
| `_peers(project, session_name: str, bound_host: str)` | 233 | Other saved sessions bound to the same canonical host. |
| `_rank(route: dict)` | 251 | Fetchable, gateway-prefixed routes first; template-only routes last. |
| `_group_key(route: str)` | 284 | Gateway + API version + resource: identity/api/v2/vehicle. |
| `_shared_object(row: dict)` | 310 | راجع التنفيذ والـcallers في الملف. |
| `_owned(row: dict)` | 314 | Only a body identifier proves this session received the object. |
| `_route_priority(route: dict)` | 325 | Collection routes before action routes, shallower before deeper. |
| `_select_routes(out: list[dict], limit: int)` | 333 | Fair, bounded selection across gateway + resource groups. |
| `_select_routes.fill(rows: list[dict], cap: int)` | 361 | راجع التنفيذ والـcallers في الملف. |
| `_capture_answered_2xx(cap: dict)` | 392 | True when a registration capture observed a 2xx in either mode. |
| `_load_routes(project, limit: int)` | 410 | راجع التنفيذ والـcallers في الملف. |
| `_headers_for(project, name: str, url: str)` | 436 | راجع التنفيذ والـcallers في الملف. |
| `_finding(check: str, title: str, url: str, route: str, status: int, evidence: str, **raw)` | 445 | راجع التنفيذ والـcallers في الملف. |
| `_record(record: dict, session: str, url: str, endpoint_id)` | 452 | راجع التنفيذ والـcallers في الملف. |
| `run(project, *, opener: Callable | None=None, scan_id: int | None=None, session_name: str | None=None, peers: list[str] | None=None, routes: list[dict] | None=None, timeout: int=TIMEOUT, max_routes: int=MAX_ROUTES, max_ids: int=MAX_IDS, max_candidates: int=MAX_CANDIDATES, max_requests: int=MAX_REQUESTS, rate: float=RATE)` | 457 | Mine object ids and evaluate the GET-only A/B/anonymous matrix. |
| `run.fetch(name: str, url: str)` | 509 | راجع التنفيذ والـcallers في الملف. |

## app/auto_checks.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `configured(project)` | 45 | The project's allowlisted playbook IDs, in stable order. |
| `save(project, value)` | 68 | Validate against the loaded library and persist the allowlist. |
| `_project_origin(url: str, project)` | 91 | Use the project's declared origin when a stored URL is on another port. |
| `_static_asset(url: str)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `_all_mode(project)` | 124 | True only when the project explicitly opts into full lab execution. |
| `_stored_cookie_for(project, url: str)` | 133 | The first stored session cookie valid for this exact URL host:port. |
| `_priority(playbook_id: str, row: dict)` | 154 | Rank candidate matches so the single automatic run is the useful one. |
| `inputs_for(playbook_id: str, match: dict, project=None)` | 173 | Build check inputs from a match, or return (None, why-not). |
| `run(project, scan_id: int, approved_by: str=DEFAULT_APPROVER, all_matches: bool=False, max_runs: int=MAX_AUTO_RUNS, only_match_id: int | None=None, inputs_by_match: dict[int, dict] | None=None, session: str='')` | 220 | Execute allowlisted suggested matches for one scan; never raises. |

## app/body_formats_broad.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/browser/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/browser/__main__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/browser/cli.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_candidate_from_url(url: str, params: list[str], source: str='cli')` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_project_candidates(project: str, limit: int, extra_params: list[str])` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_session_headers(project_name: str, session_name: str, url: str)` | 75 | Reuse a saved, host-locked Udjat session without ever printing it. |
| `build_parser()` | 99 | راجع التنفيذ والـcallers في الملف. |
| `main(argv: list[str] | None=None)` | 126 | راجع التنفيذ والـcallers في الملف. |

## app/browser/config.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Pacing.__post_init__(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `Timeouts.__post_init__(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `Runs.__post_init__(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `BrowserOptions.__post_init__(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `LoggingOptions.__post_init__(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `Instrumentation.enabled(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `Instrumentation.__post_init__(self)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `Config.enabled_detectors(self)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `Config.report_dir(self)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `Config.log_dir(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `Config.cve_path(self)` | 176 | راجع التنفيذ والـcallers في الملف. |
| `_as_dict(raw: Any, where: str)` | 187 | راجع التنفيذ والـcallers في الملف. |
| `_section(raw: dict[str, Any], name: str, allowed: Iterable[str])` | 198 | راجع التنفيذ والـcallers في الملف. |
| `_parse_override(value: str)` | 210 | Parse a CLI value as YAML, so ``runs.confirmations=3`` is an int. |
| `_apply_override(raw: dict[str, Any], dotted: str, value: str)` | 219 | راجع التنفيذ والـcallers في الملف. |
| `load_config(path: str | Path | None=None, *, overrides: Iterable[str]=(), allow_hosts: Iterable[str]=(), allow_methods: Iterable[str]=())` | 237 | Load, merge and validate one run configuration. |
| `dump_effective(config: Config)` | 342 | The config as the report records it (no secrets: there are none). |

## app/browser/detectors/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `build_detectors(config: Config)` | 32 | راجع التنفيذ والـcallers في الملف. |

## app/browser/detectors/base.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `encode_param(value: str)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `Candidate.with_param(self, param: str, value: str)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `Finding.key(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `Finding.as_dict(self, confirmations: int)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `Detector.probes(self, candidate: Candidate)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `Detector.evaluate(self, probe: Probe, obs: Observation)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `Detector.evaluate_many(self, probe: Probe, obs: Observation)` | 144 | Most detectors prove at most one finding per probe. |
| `Detector.inconclusive(self, probe: Probe, obs: Observation)` | 149 | Why a probe produced no finding (empty string when nothing to say). |
| `hits_of(obs: Observation, kind: str, token: str)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `sink_events(obs: Observation, token: str)` | 162 | Sink calls whose recorded argument actually contains this run's token. |
| `describe_event(event: dict[str, Any])` | 172 | راجع التنفيذ والـcallers في الملف. |
| `pp_value(obs: Observation)` | 179 | راجع التنفيذ والـcallers في الملف. |
| `text_has(text: str, *needles: str, window: int=40)` | 184 | True when every needle appears, with the first two within ``window``. |

## app/browser/detectors/csti.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CstiDetector.probes(self, candidate: Candidate)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `CstiDetector.evaluate(self, probe: Probe, obs: Observation)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `CstiDetector.inconclusive(self, probe: Probe, obs: Observation)` | 73 | راجع التنفيذ والـcallers في الملف. |

## app/browser/detectors/dom_data_manipulation.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DomDataManipulationDetector.probes(self, candidate: Candidate)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `DomDataManipulationDetector.evaluate(self, probe: Probe, obs: Observation)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `DomDataManipulationDetector.inconclusive(self, probe: Probe, obs: Observation)` | 67 | راجع التنفيذ والـcallers في الملف. |

## app/browser/detectors/dom_manipulation.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DomManipulationDetector.probes(self, candidate: Candidate)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `DomManipulationDetector.evaluate(self, probe: Probe, obs: Observation)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `DomManipulationDetector.inconclusive(self, probe: Probe, obs: Observation)` | 61 | راجع التنفيذ والـcallers في الملف. |

## app/browser/detectors/dom_redirect.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DomRedirectDetector.probes(self, candidate: Candidate)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `DomRedirectDetector.evaluate(self, probe: Probe, obs: Observation)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `DomRedirectDetector.inconclusive(self, probe: Probe, obs: Observation)` | 67 | راجع التنفيذ والـcallers في الملف. |

## app/browser/detectors/dom_xss.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_injects_in_fragment(candidate: Candidate)` | 26 | True when ``with_param`` writes into a client-only hash route. |
| `_page_text(obs: Observation)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `csp_blocked(obs: Observation, token: str)` | 40 | The recorded CSP violation that explains why ``token`` never ran. |
| `DomXssDetector.probes(self, candidate: Candidate)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `DomXssDetector.evaluate(self, probe: Probe, obs: Observation)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `DomXssDetector.inconclusive(self, probe: Probe, obs: Observation)` | 185 | راجع التنفيذ والـcallers في الملف. |

## app/browser/detectors/js_versions.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_normalise(name: str)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `load_cve_db(path: Path)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `parse_version(raw: str)` | 120 | The comparable form of a version string, or ``None``. |
| `matching_cves(version: str, entries: list[CveEntry])` | 148 | راجع التنفيذ والـcallers في الملف. |
| `_read_url(url: str)` | 165 | The (name, version) a single script URL declares, if any. |
| `source_versions(scripts: list[str])` | 179 | راجع التنفيذ والـcallers في الملف. |
| `JsVersionsDetector.__init__(self, cve_db: dict[str, list[CveEntry]] | None=None)` | 196 | راجع التنفيذ والـcallers في الملف. |
| `JsVersionsDetector.probes(self, candidate: Candidate)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `JsVersionsDetector.evaluate_many(self, probe: Probe, obs: Observation)` | 208 | راجع التنفيذ والـcallers في الملف. |
| `JsVersionsDetector.inconclusive(self, probe: Probe, obs: Observation)` | 269 | راجع التنفيذ والـcallers في الملف. |
| `build_detector(cve_db_path: Path)` | 279 | راجع التنفيذ والـcallers في الملف. |

## app/browser/detectors/link_manipulation.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `points_at_payload(value: str, token: str)` | 24 | True when ``value`` actually navigates to the canary host. |
| `LinkManipulationDetector.probes(self, candidate: Candidate)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `LinkManipulationDetector.evaluate(self, probe: Probe, obs: Observation)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `LinkManipulationDetector.inconclusive(self, probe: Probe, obs: Observation)` | 82 | راجع التنفيذ والـcallers في الملف. |

## app/browser/detectors/prototype_pollution.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PrototypePollutionDetector.probes(self, candidate: Candidate)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `PrototypePollutionDetector.evaluate(self, probe: Probe, obs: Observation)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `PrototypePollutionDetector.inconclusive(self, probe: Probe, obs: Observation)` | 69 | راجع التنفيذ والـcallers في الملف. |

## app/browser/discovery.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `parse_links(raw: Any, origin: str)` | 95 | Defensive Python mirror of the DOM filter (also unit-testable). |
| `DiscoveryNavigator.__init__(self, page, origin: str, settle_ms: int=SETTLE_MS, max_links: int=MAX_LINKS)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `DiscoveryNavigator.links(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `DiscoveryNavigator.open(self, href: str)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `DiscoveryNavigator.settle(self)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `DiscoveryNavigator.run(self)` | 171 | Open client-side route links, re-reading links after each click. |

## app/browser/guard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `BlockedRequest.as_dict(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `NetworkGuard.host_allowed(self, host: str, port: int | None=None)` | 70 | True when the host is allowlisted, and the port too if one is named. |
| `NetworkGuard.decide(self, url: str, method: str)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `NetworkGuard.wait(self)` | 112 | Block until the next probe request is permitted. |
| `NetworkGuard.note_allowed(self, resource_type: str)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `NetworkGuard.attach_log(self, directory: Path, name: str)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `NetworkGuard._log(self, record: dict[str, Any])` | 136 | راجع التنفيذ والـcallers في الملف. |
| `NetworkGuard.close(self)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `NetworkGuard.route(self, route, request)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `NetworkGuard.observe_response(self, response)` | 167 | راجع التنفيذ والـcallers في الملف. |
| `NetworkGuard.summary(self)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `_split_authority(entry: str)` | 198 | ``host:port`` -> (host, port); a bare host keeps port None (any). |
| `_response_resource_type(response)` | 220 | The request's resource type, or "" when the response does not expose it. |
| `install_guard(context, guard: NetworkGuard)` | 226 | Attach the guard to a Playwright context. |

## app/browser/instrumentation.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `new_token(prefix: str='udjat')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `prototype_property(token: str)` | 26 | A JS-identifier-safe property name derived from the run canary. |
| `build_init_script(instrumentation: Instrumentation, token: str)` | 32 | Return the init script for one probe. |

## app/browser/manager.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Observation.events(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `Observation.hits(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `Observation.text(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `Observation.blocked_navigation(self, needle: str)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `BrowserManager.__init__(self, config: Config, guard: NetworkGuard, cookies: list[dict[str, str]] | None=None, headers: dict[str, str] | None=None)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `BrowserManager.__enter__(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `BrowserManager.__exit__(self, *exc_info)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `BrowserManager.discovery_page(self, url: str, *, settle_ms: int=0, on_page=None)` | 104 | One authenticated page for DOM-driven discovery. |
| `BrowserManager.observe(self, url: str, token: str, action: str='')` | 173 | راجع التنفيذ والـcallers في الملف. |

## app/browser/recorder.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_origin_parts(url: str)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `same_origin(origin: str, url: str)` | 43 | Exact scheme/host/port match; default ports are normalised. |
| `same_origin.port(value: tuple[str, str, int | None])` | 50 | راجع التنفيذ والـcallers في الملف. |
| `_clean_name(value: Any)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `_flatten_json(value: Any, prefix: str='', depth: int=0)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `_body_names(post_data: str | bytes | None, content_type: str='')` | 78 | راجع التنفيذ والـcallers في الملف. |
| `_safe_url(url: str)` | 108 | The request URL with query values removed, never with their contents. |
| `_query_names(url: str)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `_segments(path: str)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `_path_shape(segments: list[str])` | 138 | A route shape with every identifier-shaped segment wildcarded. |
| `_path_params(path: str, observed_paths: Iterable[str]=(), repeated: bool=False)` | 144 | Names for path segments that are actually object selectors. |
| `RecordedRequest.path(self)` | 208 | راجع التنفيذ والـcallers في الملف. |
| `RecordedRequest.names(self)` | 215 | راجع التنفيذ والـcallers في الملف. |
| `EndpointObservation.params(self)` | 236 | راجع التنفيذ والـcallers في الملف. |
| `EndpointObservation.endpoint_path(self)` | 244 | Path plus empty query names; values never enter DB identity. |
| `EndpointObservation.observation(self, mode: str='auth')` | 251 | راجع التنفيذ والـcallers في الملف. |
| `EndpointObservation.to_finding_raw(self, host: str, param: str)` | 266 | Finding-shaped evidence for the existing prefill reader. |
| `RequestRecorder.__init__(self, origin: str, max_requests: int=MAX_REQUESTS)` | 291 | راجع التنفيذ والـcallers في الملف. |
| `RequestRecorder._refresh_path_params(self)` | 299 | Re-evaluate path selectors after a new route value arrives. |
| `RequestRecorder.record(self, method: str, url: str, resource_type: str='xhr', post_data: str | bytes | None=None, content_type: str='', status: int=0)` | 306 | راجع التنفيذ والـcallers في الملف. |
| `RequestRecorder.on_request(self, request)` | 341 | راجع التنفيذ والـcallers في الملف. |
| `RequestRecorder.on_response(self, response)` | 360 | راجع التنفيذ والـcallers في الملف. |
| `RequestRecorder.attach(self, page)` | 374 | راجع التنفيذ والـcallers في الملف. |
| `RequestRecorder.endpoints(self)` | 379 | راجع التنفيذ والـcallers في الملف. |
| `RequestRecorder.summary(self)` | 401 | راجع التنفيذ والـcallers في الملف. |

## app/browser/report.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `stamp()` | 19 | راجع التنفيذ والـcallers في الملف. |
| `write_reports(config: Config, result: dict[str, Any], *, json_path: str | Path | None=None, markdown_path: str | Path | None=None)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `render_markdown(result: dict[str, Any], config: Config)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `read_report(path: str | Path)` | 142 | راجع التنفيذ والـcallers في الملف. |

## app/browser/runner.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Runner.__post_init__(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `Runner.build_probes(self, candidates: list[Candidate])` | 52 | راجع التنفيذ والـcallers في الملف. |
| `Runner._should_stop(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `Runner._record_note(self, detector: Detector, probe: Probe, note: str)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `Runner._observe(self, manager: BrowserManager, probe: Probe)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `Runner.run(self, candidates: list[Candidate], *, dry_run: bool=False)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `Runner._result(self, candidates: list[Candidate], findings: list[Finding], unconfirmed: list[dict[str, Any]], *, dry_run: bool=False, planned: int=0)` | 182 | راجع التنفيذ والـcallers في الملف. |

## app/browser/session.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `material_for_url(project, session_name: str, url: str)` | 16 | Cookies and non-cookie headers for one browser context. |
| `headers_for_url(project, session_name: str, url: str)` | 45 | Return the session's headers for this URL, or raise SessionError. |

## app/budget.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `store_path()` | 26 | Where the shared token-bucket store lives. |
| `identity(url, headers=None)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `process_alive(pid)` | 68 | Unknown/access denied is alive; never reclaim an unproven live permit. |
| `Budget.__init__(self, path=None, clock=time.time, sleep=time.sleep)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `Budget._assert_healthy(self)` | 139 | ``quick_check`` catches damage that ``CREATE TABLE IF NOT EXISTS`` hides. |
| `Budget._move_sidecars(self, stamp: str)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `Budget._repair_once(self, exc: Exception)` | 169 | Replace an unusable store from the live path. True when it is usable. |
| `Budget._quarantine(self, stamp: str)` | 195 | Move the unusable store aside. True when the path is free again. |
| `Budget._init_schema(self)` | 228 | راجع التنفيذ والـcallers في الملف. |
| `Budget.connect(self)` | 239 | راجع التنفيذ والـcallers في الملف. |
| `Budget.transaction(self)` | 267 | راجع التنفيذ والـcallers في الملف. |
| `Budget.state(self, con, host, now)` | 299 | راجع التنفيذ والـcallers في الملف. |
| `Budget.save(self, con, host, state)` | 307 | راجع التنفيذ والـcallers في الملف. |
| `Budget.event(self, con, host, kind, details)` | 310 | راجع التنفيذ والـcallers في الملف. |
| `Budget.try_acquire(self, host, source, context=None)` | 314 | راجع التنفيذ والـcallers في الملف. |
| `Budget.acquire(self, host, source, context=None, max_wait=125)` | 352 | راجع التنفيذ والـcallers في الملف. |
| `Budget.group_capacity(self, host, count)` | 393 | Read configured group limits; preview never changes a host budget. |
| `Budget.reserve_group(self, host, sources, context=None, max_wait=10)` | 401 | Atomically charge and reserve ALL permits, never a partial group. |
| `Budget.claim_reserved(self, token, host, source)` | 434 | One-use transport claim, bound to owner, host and request profile. |
| `Budget.cancel_reservations(self, tokens)` | 451 | Release unsent slots, without refunding tokens or inventing responses. |
| `Budget.finish(self, token, status=None, headers=None, body=b'', error=False)` | 461 | راجع التنفيذ والـcallers في الملف. |
| `Budget.configure(self, host, rate=2, burst=2, inflight=2)` | 522 | راجع التنفيذ والـcallers في الملف. |
| `Budget.reset_adaptive(self, host, rate=2, burst=2, inflight=2)` | 544 | Explicitly clear a stale adaptive cooldown for one target. |
| `Budget.snapshot(self)` | 578 | راجع التنفيذ والـcallers في الملف. |
| `detect_signal(status, body=b'', previous_status=None)` | 593 | راجع التنفيذ والـcallers في الملف. |
| `check_store(path, *, timeout: float=STORE_CHECK_TIMEOUT, deadline: float=STORE_CHECK_DEADLINE)` | 619 | ('healthy'\|'unusable', detail) for one store file, bounded in time. |
| `check_store._expired()` | 634 | راجع التنفيذ والـcallers في الملف. |
| `main(argv=None)` | 654 | Inspect or repair the request-budget store. |

## app/budget_http.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_open_preserving_case(connection, req, **kwargs)` | 15 | urllib's HTTPHandler.do_open, minus ``headers.title()``. |
| `BudgetTransport.do_open(self, connection, req, **kwargs)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `handlers(context=None)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `provider_urlopen(url, *args, **kwargs)` | 121 | Separate per-provider quota; redirects cannot escape the named provider. |

## app/budget_io.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `unsupported(label)` | 9 | راجع التنفيذ والـcallers في الملف. |
| `dns_call(function, *args, resolver=None, **kwargs)` | 16 | Resolve through nameserver transports that charge every UDP/TCP query. |
| `dns_call.Nameserver.query(self, *query_args, **query_kwargs)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `tcp_connection(address, timeout)` | 68 | One TCP/TLS probe connection, held for its whole lifetime (not HTTP). |

## app/capabilities/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `available()` | 13 | راجع التنفيذ والـcallers في الملف. |
| `run_all(context, names=None)` | 21 | Run the selected capability modules; return their Result objects. |

## app/capabilities/_pricing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_as_price(value)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `_walk(node)` | 22 | Yield every dict in a bounded JSON tree (catalog shapes vary). |
| `catalog_price(ctx: Context, product_id: str)` | 34 | Read one product's price from ``routes.product_catalog`` when present. |
| `response_price(ctx: Context, created: dict | None, before)` | 52 | Use a price field, nested product price, or the credit debited by the order. |
| `resolve_price(ctx: Context, product_id: str, created: dict | None=None, before=None, fallback=0.0)` | 79 | Catalog -> create-order response -> profile fallback; 0 when unknown. |

## app/capabilities/admin_bfla.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `run(ctx: Context)` | 18 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/balance_inflation.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_credit(ctx: Context, route: str, field: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `run(ctx: Context)` | 33 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/base.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Result.as_dict(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `Context.__post_init__(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `Context.__post_init__._open(req, timeout=self.timeout)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `Context.request(self, method: str, url: str, *, headers: dict | None=None, json_body=None, body: bytes | None=None, timeout: int | None=None)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `Context.get(self, url: str, **kw)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `Context.send(self, method: str, url: str, **kw)` | 136 | راجع التنفيذ والـcallers في الملف. |
| `Context.url(self, path: str)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `Context.route(self, key: str, hints=(), methods=('GET',))` | 146 | راجع التنفيذ والـcallers في الملف. |
| `Context.field(self, key: str, default: str='')` | 162 | راجع التنفيذ والـcallers في الملف. |
| `Context.value(self, key: str, default: str='')` | 165 | راجع التنفيذ والـcallers في الملف. |
| `Context.object_id(self, kind: str='')` | 168 | راجع التنفيذ والـcallers في الملف. |
| `Context.setting(self, key: str, default=None)` | 177 | راجع التنفيذ والـcallers في الملف. |
| `IdentityRead._url(self, ident: str)` | 205 | راجع التنفيذ والـcallers في الملف. |
| `IdentityRead.url_for(self, ident: str)` | 212 | راجع التنفيذ والـcallers في الملف. |
| `IdentityRead._send(self, transport: str, ident: str, headers: dict)` | 215 | راجع التنفيذ والـcallers في الملف. |
| `IdentityRead._usable(resp: dict | None)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `IdentityRead.read(self, ident: str, headers: dict)` | 237 | راجع التنفيذ والـcallers في الملف. |
| `owner_attribution(ctx: Context, owner: dict | None, peer: dict | None)` | 264 | The object's declared owner, when it names a different account than the peer. |
| `ok(resp: dict | None)` | 289 | راجع التنفيذ والـcallers في الملف. |
| `denied(resp: dict | None)` | 293 | راجع التنفيذ والـcallers في الملف. |
| `text(resp: dict | None)` | 297 | راجع التنفيذ والـcallers في الملف. |
| `payload(resp: dict | None)` | 302 | راجع التنفيذ والـcallers في الملف. |
| `field_names(node, limit: int=200)` | 309 | Top-level and nested JSON field names, bounded. |
| `field_names.walk(value, depth)` | 313 | راجع التنفيذ والـcallers في الملف. |
| `json_values(node, limit: int=500)` | 329 | Scalar JSON values rendered as strings, bounded and depth-limited. |
| `json_values.walk(value, depth)` | 333 | راجع التنفيذ والـcallers في الملف. |
| `find_key(node, name: str, limit: int=200)` | 354 | First scalar value stored under ``name`` anywhere in a JSON tree. |
| `find_key.walk(value, depth)` | 364 | راجع التنفيذ والـcallers في الملف. |
| `scalar_paths(node, limit: int=400)` | 381 | String scalars with a rendered path (``contacts[].value``). |
| `scalar_paths.walk(value, path, depth)` | 390 | راجع التنفيذ والـcallers في الملف. |
| `carries_value(resp: dict | None, value: str)` | 406 | Does the response carry ``value`` as an exact scalar, not a substring? |
| `absent_id(kind: str='object')` | 424 | An identifier no seeded object can have, for a soft-404 control. |
| `nest_body(path: str, value)` | 429 | Build a JSON body from a dotted field path. |
| `fill(template: str, value: str)` | 446 | Fill exactly one placeholder; return '' when zero or several exist. |
| `similar(owner: dict | None, peer: dict | None, marker: str='')` | 455 | JSON shape overlap plus the owner's marker, without storing bodies. |
| `ReadyRequest.redacted_headers(self)` | 483 | راجع التنفيذ والـcallers في الملف. |
| `ReadyRequest.curl(self)` | 489 | راجع التنفيذ والـcallers في الملف. |
| `_render_dossier(ctx: Context, title: str, steps: list[str], reason: str, requests: list[ReadyRequest], expected: str, false_positive: str, limits: list[str])` | 500 | راجع التنفيذ والـcallers في الملف. |
| `dossier(capability: str, category: str, ctx: Context, title: str, steps: list[str], reason: str='', *, requests: list[ReadyRequest] | None=None, expected: str='', false_positive: str='', limits: list[str] | None=None)` | 535 | Evidence-only result for a critical or state-changing capability. |

## app/capabilities/bola_object_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `reader(ctx: Context, template: str)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `run(ctx: Context)` | 45 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/bola_query_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `run(ctx: Context)` | 22 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/coupon_sqli.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `run(ctx: Context)` | 24 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/excessive_data.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pii_values(body, exclude: set[str])` | 37 | (path, kind) for PII-shaped string values, never the value itself. |
| `run(ctx: Context)` | 54 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/internal_property_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `run(ctx: Context)` | 25 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/internal_property_update.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `run(ctx: Context)` | 17 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/jwt_alg_none.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_b64(data: dict)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_payload(token: str)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `run(ctx: Context)` | 40 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/otp_reset_flow.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_declared_code(body)` | 26 | A code in a code-named JSON field, never a substring of free text. |
| `run(ctx: Context)` | 40 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/refund_without_return.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_credit(ctx: Context, route: str, field: str)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `run(ctx: Context)` | 34 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/ssrf_url_fetch.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `run(ctx: Context)` | 22 | راجع التنفيذ والـcallers في الملف. |

## app/capabilities/unauth_object_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_routes(ctx: Context)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `run(ctx: Context)` | 36 | راجع التنفيذ والـcallers في الملف. |

## app/capture_hints.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_classify_key(key_l: str)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `enabled()` | 183 | راجع التنفيذ والـcallers في الملف. |
| `_host_with_port(text: str)` | 188 | Validate one host token and split an optional port. |
| `_ident(value: str)` | 217 | راجع التنفيذ والـcallers في الملف. |
| `_add_unique(out: list[str], value: str, cap: int)` | 226 | راجع التنفيذ والـcallers في الملف. |
| `_walk_names(obj, parent: str, depth: int, budget: list[int], names: list[str], repos: list[str])` | 231 | Identifier VALUES only, under an allowlisted key or metadata parent. |
| `_add_host(out: list[dict], seen: set, host: str, port: int | None, key: str)` | 262 | راجع التنفيذ والـcallers في الملف. |
| `_url_parts(value: str)` | 273 | host/port/path of a URL-ish value; userinfo and query are discarded. |
| `_walk(obj, key: str, depth: int, budget: list[int], hosts: list[dict], seen_hosts: set, paths: list[str], creds: list[str], seen_creds: set)` | 297 | راجع التنفيذ والـcallers في الملف. |
| `_parse_env(text: str, hosts: list[dict], seen_hosts: set, paths: list[str], creds: list[str], seen_creds: set)` | 378 | KEY=VALUE lines, classified exactly like JSON keys. |
| `extract(body: bytes | str, content_type: str | None=None, base_url: str | None=None)` | 415 | Return the bounded hint lists for one response body (empty if none). |
| `summarize(hints: dict)` | 545 | One-line operator summary; never prints a credential value. |

## app/chains.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Where._at_least_one(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `ChainSpec._shape(self)` | 167 | راجع التنفيذ والـcallers في الملف. |
| `ChainMatch.as_dict(self)` | 228 | راجع التنفيذ والـcallers في الملف. |
| `ChainMatch.render(self)` | 243 | راجع التنفيذ والـcallers في الملف. |
| `_sides(raw: dict)` | 262 | راجع التنفيذ والـcallers في الملف. |
| `observe(finding: dict)` | 270 | Everything a chain predicate may look at, from what is actually stored. |
| `_where_ok(where: Where, obs: dict)` | 325 | راجع التنفيذ والـcallers في الملف. |
| `_disclosed(step: Step, obs: dict)` | 348 | راجع التنفيذ والـcallers في الملف. |
| `_step_score(step: Step, obs: dict, scores: dict[tuple[int, str], float])` | 389 | راجع التنفيذ والـcallers في الملف. |
| `_link_ok(link: Link, values: list[str], obs: dict)` | 400 | Return the value that verified the link, or None. |
| `_solve(spec: ChainSpec, observations: list[dict], scores: dict[tuple[int, str], float])` | 443 | All valid (bound_steps, verified_links) tuples, bounded by MAX_COMBOS. |
| `_solve.links_into(index: int)` | 449 | راجع التنفيذ والـcallers في الملف. |
| `_solve.walk(index: int)` | 453 | راجع التنفيذ والـcallers في الملف. |
| `match_chains(specs: list[ChainSpec], findings: list[dict], scores: dict[tuple[int, str], float] | None=None)` | 509 | Correlate. `scores` maps (finding_id, playbook_id) -> matcher score. |
| `_load_one(path: Path)` | 568 | راجع التنفيذ والـcallers في الملف. |
| `load_chains(directory: Path | None=None)` | 584 | راجع التنفيذ والـcallers في الملف. |
| `current_findings(db_path: Path, max_scans: int=20)` | 608 | Newest observation of every host in the project (not one scan). |
| `_ensure_table(db_path: Path)` | 635 | Own the table from this module, not from db.py's shared schema blob. |
| `match_and_record(project, findings: list[dict] | None=None, scores: dict[tuple[int, str], float] | None=None, directory: Path | None=None)` | 660 | راجع التنفيذ والـcallers في الملف. |
| `list_recorded(db_path: Path)` | 704 | Persisted chains for the operator page; never raises on a fresh project. |

## app/chat.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `run_conversation(question: str, project: str='', *, allow_control: bool=False, allow_propose: bool=False, writeup: str='', source: str='operator chat message', session_id: str='', request_id: str='')` | 90 | Run a bounded tool loop; history and action authority come from server-side UI context. |
| `run_conversation.finish(answer, error=False)` | 120 | راجع التنفيذ والـcallers في الملف. |

## app/checks.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `needs_second_confirmation(playbook_id: str)` | 93 | Flag-driven (schema field on the playbook file), legacy set as fallback. |
| `CheckResult.audit_line(self, playbook_id: str, approved_by: str)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `_now()` | 155 | راجع التنفيذ والـcallers في الملف. |
| `_redact(text: str, secrets: list[str])` | 159 | A-14: mask every operand secret in the encodings evidence can carry. |
| `_input_secrets(inputs: dict)` | 187 | Scrub operand credentials, cookie components and protected canaries. |
| `_cap_with_note(text: str, note: str='')` | 208 | EVIDENCE_CAP prose cap that preserves a trailing artifact pointer. |
| `_response_excerpt(status: int, headers: dict[str, str], body: str)` | 216 | Bounded, credential-masked HTTP response summary for CheckResult. |
| `_persist_tool_artifact(project: Project, tool_name: str, text: str, secrets: list[str] | None=None)` | 222 | Persist the FULL output of one tool run; project-relative POSIX path. |
| `_NoRedirect.redirect_request(self, req, fp, code, msg, headers, newurl)` | 254 | راجع التنفيذ والـcallers في الملف. |
| `_http(method: str, url: str, headers: dict[str, str] | None=None, body: bytes | None=None, timeout: int=REQ_TIMEOUT, follow_redirects: bool=True, capture: list[HTTPExchange] | None=None, reason: str='')` | 258 | One raw HTTP request. Returns (status, lowercased headers, body head). |
| `_http.ScopedRedirect.redirect_request(self, req, fp, code, msg, headers, newurl)` | 299 | راجع التنفيذ والـcallers في الملف. |
| `_http._record(status: int, resp_headers: dict[str, str], raw: str)` | 313 | راجع التنفيذ والـcallers في الملف. |
| `_base_url(host: str)` | 337 | Prefer the project's declared origin, then https, then http. |
| `_tls_info(host: str, port: int=443)` | 370 | Pure-stdlib TLS handshake facts. Raises OSError/ssl.SSLError on fail. |
| `_detection_tls_context()` | 396 | One-purpose TLS context for the weak-SSL DETECTION probe only. |
| `_https_ports(project: Project, host: str)` | 421 | HTTPS ports live_hosts/port_scan actually saw (never just 443). |
| `check_http_methods_xst(finding: dict, inputs: dict, project: Project)` | 454 | راجع التنفيذ والـcallers في الملف. |
| `check_http_methods_xst.tie(result: CheckResult)` | 482 | راجع التنفيذ والـcallers في الملف. |
| `check_heartbleed_weak_ssl(finding: dict, inputs: dict, project: Project)` | 506 | راجع التنفيذ والـcallers في الملف. |
| `check_shellshock_cgi(finding: dict, inputs: dict, project: Project)` | 553 | راجع التنفيذ والـcallers في الملف. |
| `check_shellshock_cgi.tie(result: CheckResult)` | 578 | راجع التنفيذ والـcallers في الملف. |
| `_b64url_json(segment: str)` | 601 | راجع التنفيذ والـcallers في الملف. |
| `_b64url(obj: dict)` | 608 | راجع التنفيذ والـcallers في الملف. |
| `check_jwt_alg_none(finding: dict, inputs: dict, project: Project)` | 613 | A-6: anonymous and invalid-signature controls before unsigned twins. |
| `check_jwt_alg_none.with_param(value: str)` | 645 | راجع التنفيذ والـcallers في الملف. |
| `check_jwt_alg_none.request(label, bearer=None)` | 654 | راجع التنفيذ والـcallers في الملف. |
| `check_jwt_alg_none.result(verdict, summary, sample=None)` | 667 | راجع التنفيذ والـcallers في الملف. |
| `_jwt_b64url_decode(value: str)` | 715 | راجع التنفيذ والـcallers في الملف. |
| `_jwt_b64url_encode(value: bytes)` | 719 | راجع التنفيذ والـcallers في الملف. |
| `_jwt_hmac(header_b64: str, payload_b64: str, key: bytes, digest)` | 723 | راجع التنفيذ والـcallers في الملف. |
| `check_jwt_weak_secret(finding: dict, inputs: dict, project: Project)` | 728 | Confirm a weak HMAC JWT key only when the endpoint accepts a forged claim. |
| `check_jwt_weak_secret.request(label: str, bearer: str | None=None)` | 801 | راجع التنفيذ والـcallers في الملف. |
| `check_otp_rate_limit(finding: dict, inputs: dict, project: Project)` | 850 | راجع التنفيذ والـcallers في الملف. |
| `check_timing_user_enum(finding: dict, inputs: dict, project: Project)` | 916 | راجع التنفيذ والـcallers في الملف. |
| `check_oauth_redirect(finding: dict, inputs: dict, project: Project)` | 1012 | راجع التنفيذ والـcallers في الملف. |
| `check_oauth_redirect._location_facts(loc: str)` | 1040 | (hostname, marker path?, real code= param?) for a Location header. |
| `check_session_fixation(finding: dict, inputs: dict, project: Project)` | 1109 | راجع التنفيذ والـcallers في الملف. |
| `_parse_cookies(header_value: str)` | 1214 | راجع التنفيذ والـcallers في الملف. |
| `_tag_attrs(tag: str)` | 1246 | راجع التنفيذ والـcallers في الملف. |
| `fetch_form_state(url: str, project: Project, timeout: int=15)` | 1254 | GET a form page → (cookies, hidden_fields). |
| `_cookie_header(jar: dict[str, str])` | 1297 | راجع التنفيذ والـcallers في الملف. |
| `_merge_set_cookie(jar: dict[str, str], headers: dict[str, str])` | 1303 | Fold a response's Set-Cookie into the jar (names kept, values capped). |
| `check_password_spray(finding: dict, inputs: dict, project: Project)` | 1311 | Credential spray with Hard Rule 3 enforced in code, not just UI. |
| `_has_password_input(body: str)` | 1425 | True when the page still serves a password field (login form present). |
| `_looks_authenticated(code: int, headers: dict, body: str, *, login_path: str='', prior_cookies: dict | None=None)` | 1433 | Structural, language-neutral: "granted" = a session was established. |
| `_checked_host(url: str, project: Project, finding_host: str)` | 1535 | Scope-gate a check URL. Returns the hostname or raises CheckResult-shaped errors. |
| `_run_detection_tool(finding: dict, project: Project, url: str, cmd: list[str], timeout: int, tool_name: str, install_hint: str, decide, cmd_alt: list[str] | None=None, alt_note: str='', secrets: list[str] | None=None, tty: bool=False)` | 1544 | Shared shell-out spine for the loud INPVAL checks. |
| `_run_detection_tool.stamp(result: CheckResult, artifact: str, note: str='')` | 1573 | Attach the artifact pointer + enforce the prose cap. |
| `_shell_blocked(res)` | 1650 | Crisp message when the gate refused before the tool ever ran (A-42). |
| `_tool_flag_drift(returncode: int, output: str)` | 1667 | CLI flag-rejection fingerprints across common parsers. |
| `_operator_cookie(inputs: dict, flag: str='--cookie')` | 1685 | Operator-supplied session cookie for the loud INPVAL tool checks. |
| `_sqli_payloads(limit: int=SQLI_WORDLIST_LIMIT)` | 1746 | A balanced sample of the curated corpus, one per technique class. |
| `_is_time_shaped(payload: str)` | 1777 | راجع التنفيذ والـcallers في الملف. |
| `_normalise_dynamic(text: str)` | 1806 | Mask page-rotated values; returns (text, number of masks applied). |
| `_word_delta(a: str, b: str)` | 1815 | Words that changed between two normalised bodies (churn measurement). |
| `_in_house_cookie_header(inputs: dict, cookie_args: list[str], jar: dict)` | 1823 | Cookie header for the in-house probes (values only ride the wire). |
| `_probe_get(url: str, param: str, payload: str, cookie_header: str, exchanges: list)` | 1836 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe(finding: dict, project: Project, url: str, param: str, cookie_header: str, cookie_note: str, reason: str, data: str='', content_type: str='', headers: str='')` | 1845 | Bounded SQLi controls: preserve the benign value, repeat positives (<=6). |
| `_sqli_in_house_probe.send(payload: str)` | 1885 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.probe(label: str, payload: str)` | 1902 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.semantic(body: str, payload: str)` | 1907 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.semantic.Text.__init__(self)` | 1911 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.semantic.Text.handle_starttag(self, tag, attrs)` | 1913 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.semantic.Text.handle_endtag(self, tag)` | 1916 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.semantic.Text.handle_data(self, data)` | 1919 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.result(verdict: str, summary: str, sent: int)` | 1929 | راجع التنفيذ والـcallers في الملف. |
| `_xss_in_house_probe(finding: dict, project: Project, url: str, param: str, cookie_header: str, cookie_note: str, reason: str)` | 2074 | 3-request reflection probe (dalfox unavailable/blocked path). |
| `_external_tool_unavailable(result: CheckResult)` | 2133 | راجع التنفيذ والـcallers في الملف. |
| `_sqlmap_request_file(url: str, cookie_header: str='', data: str='', method: str='', content_type: str='', headers: str='')` | 2139 | A-11: write the raw request to a temp file for `sqlmap -r`. |
| `_complete_submit_field(url: str, project: Project, data: str, cookie_header: str)` | 2169 | Add the form's submit button to a POST body when it is missing. |
| `check_sqlmap_injection(finding: dict, inputs: dict, project: Project)` | 2223 | sqlmap detection-only (level 1, risk 1) against one operator URL+param. |
| `check_sqlmap_injection._decide(technique_note: str, lvl: int, risk_: int)` | 2332 | راجع التنفيذ والـcallers في الملف. |
| `check_sqlmap_injection._decide.decide(out: str, host: str, timeout: int)` | 2333 | راجع التنفيذ والـcallers في الملف. |
| `_dalfox_poc_route(out: str)` | 2477 | The path dalfox's own POC request hit, or "" when it printed none. |
| `_poc_route_note(requested: str, poc_route: str)` | 2494 | Say which route the verdict really belongs to, in the result itself. |
| `check_dalfox_xss(finding: dict, inputs: dict, project: Project)` | 2504 | dalfox reflected/DOM XSS detection against one operator URL+param. |
| `check_dalfox_xss.decide(out: str, host: str, timeout: int)` | 2558 | راجع التنفيذ والـcallers في الملف. |
| `check_ssti_probe(finding: dict, inputs: dict, project: Project)` | 2635 | Polyglot SSTI detection with a FIXED 4-payload set (pure Python, no binary). |
| `check_ssti_probe.send(payload: str)` | 2662 | راجع التنفيذ والـcallers في الملف. |
| `check_commix_injection(finding: dict, inputs: dict, project: Project)` | 2721 | commix detection mode (timing/OOB confirmation only, never a shell). |
| `check_commix_injection.decide(out: str, host: str, timeout: int)` | 2765 | راجع التنفيذ والـcallers في الملف. |
| `check_smuggling_probe(finding: dict, inputs: dict, project: Project)` | 2796 | smuggler.py CL.TE/TE.CL detection probes (high-FP class: confirm twice). |
| `check_smuggling_probe.decide(out: str, host: str, timeout: int)` | 2809 | راجع التنفيذ والـcallers في الملف. |
| `_smuggler_install_hint()` | 2831 | راجع التنفيذ والـcallers في الملف. |
| `_smuggler_entry()` | 2837 | Locate smuggler.py without hardcoding one operator's home layout. |
| `_oast_scan_context(project: Project, finding: dict, url: str)` | 2878 | (scan_id, service_id) for oast.new_probe from a scan-bound finding. |
| `_oast_wait_for_event(project: Project, session_id: str, token: str)` | 2893 | Bounded poll of one OAST session; -> (event_row_for_token, poll_failed). |
| `_with_param(url: str, param: str, value: str)` | 2916 | Replace one query parameter's value (append when absent). |
| `check_ssrf_probe(finding: dict, inputs: dict, project: Project)` | 2929 | راجع التنفيذ والـcallers في الملف. |
| `check_ssrf_probe.replace_param(value: str)` | 2946 | راجع التنفيذ والـcallers في الملف. |
| `check_ssrf_probe.tie(result: CheckResult)` | 2951 | راجع التنفيذ والـcallers في الملف. |
| `check_xxe_probe(finding: dict, inputs: dict, project: Project)` | 3086 | راجع التنفيذ والـcallers في الملف. |
| `check_xxe_probe.tie(result: CheckResult)` | 3139 | راجع التنفيذ والـcallers في الملف. |
| `check_lfi_traversal_probe(finding: dict, inputs: dict, project: Project)` | 3180 | راجع التنفيذ والـcallers في الملف. |
| `_graphql_type_names(body: str)` | 3256 | Schema type names when the body is a real introspection answer. |
| `check_graphql_introspection(finding: dict, inputs: dict, project: Project)` | 3272 | راجع التنفيذ والـcallers في الملف. |
| `check_open_redirect(finding: dict, inputs: dict, project: Project)` | 3335 | Bounded (<=3 requests) open-redirect probe on one chosen parameter. |
| `check_open_redirect._location_host(loc: str)` | 3369 | راجع التنفيذ والـcallers في الملف. |
| `check_cors_live_probe(finding: dict, inputs: dict, project: Project)` | 3425 | Observe origin/credential policy; protected data access needs its own proof. |
| `check_cors_live_probe.result(verdict, summary, exchange=None)` | 3440 | راجع التنفيذ والـcallers في الملف. |
| `_cookie_issue(namelist: list[str], https: bool)` | 3487 | (hard issues, soft notes) from Set-Cookie header text(s), names only. |
| `route_override_probe(project: Project, host: str, url: str='')` | 3517 | Class probe for path-override header trust (4 GETs, read-only). |
| `check_header_route_override(finding: dict, inputs: dict, project: Project)` | 3577 | X-Original-URL / X-Rewrite-URL / X-Forwarded-Prefix trust (read-only). |
| `check_transport_hygiene(finding: dict, inputs: dict, project: Project)` | 3587 | Cookie attributes + CSP + HSTS on one live URL (<=2 requests). |
| `_has_token(body: str, headers: dict[str, str], token: str)` | 3706 | راجع التنفيذ والـcallers في الملف. |
| `_cache_status_hit(value: str)` | 3710 | True when a cache-status header *states* a hit. |
| `_cache_signal(headers: dict[str, str])` | 3731 | (observed shared-cache HIT, human-readable evidence). |
| `check_cache_poisoning_probe(finding: dict, inputs: dict, project: Project)` | 3755 | Detection of unkeyed-header cache poisoning (4 GETs). |
| `check_cache_poisoning_probe.result(verdict, summary, exchange=None)` | 3798 | راجع التنفيذ والـcallers في الملف. |
| `upload_surface_path(path: str)` | 3907 | True when the path itself names an upload surface. |
| `upload_surface_path.stem(segment: str)` | 3920 | راجع التنفيذ والـcallers في الملف. |
| `upload_surface_path.suffix(segment: str)` | 3926 | راجع التنفيذ والـcallers في الملف. |
| `check_upload_probe(finding: dict, inputs: dict, project: Project)` | 3942 | Confirm a stored-HTML upload only from a direct read-back link. |
| `check_iis_shortname(finding: dict, inputs: dict, project: Project)` | 4102 | راجع التنفيذ والـcallers في الملف. |
| `check_price_tamper_reflect(finding: dict, inputs: dict, project: Project)` | 4156 | A-37: bounded (2 requests) price-parameter reflect/compare probe. |
| `check_price_tamper_reflect._json_total(body: str)` | 4210 | راجع التنفيذ والـcallers في الملف. |
| `check_price_tamper_accepted(finding: dict, inputs: dict, project: Project)` | 4270 | Does the server compute the charged total from a client-supplied price? |
| `check_price_tamper_accepted._post(price: str)` | 4359 | راجع التنفيذ والـcallers في الملف. |
| `check_price_tamper_accepted._total(text: str)` | 4368 | راجع التنفيذ والـcallers في الملف. |
| `_validated_cookie_header(raw: str)` | 4419 | راجع التنفيذ والـcallers في الملف. |
| `check_session_invalidation(finding: dict, inputs: dict, project: Project)` | 4426 | Replay an old own-account session against a private canary and controls. |
| `check_session_invalidation.result(verdict, summary)` | 4449 | راجع التنفيذ والـcallers في الملف. |
| `_frame_ancestors(csp: str)` | 4485 | The frame-ancestors directive value, or '' when the policy has none. |
| `check_frame_protection(finding: dict, inputs: dict, project: Project)` | 4491 | Is this HTML page framable from a cross-origin page? One header-only GET. |
| `check_frame_protection._answer(verdict: str, summary: str)` | 4547 | راجع التنفيذ والـcallers في الملف. |
| `_csrf_token_fields(fields: list)` | 4590 | Names of the anti-CSRF fields a form declares (names only, no values). |
| `check_csrf_surface(finding: dict, inputs: dict, project: Project)` | 4600 | Does a state-changing form lack BOTH an anti-CSRF field and SameSite? |
| `check_csrf_surface._answer(verdict: str, summary: str)` | 4655 | راجع التنفيذ والـcallers في الملف. |
| `check_log_injection(finding: dict, inputs: dict, project: Project)` | 4682 | Detect newline-forging into a rendered log/audit view. |
| `check_log_injection.send(value: str)` | 4722 | راجع التنفيذ والـcallers في الملف. |
| `check_phpinfo_page(finding: dict, inputs: dict, project: Project)` | 4782 | Is this route a rendered phpinfo() report? One GET, structure only. |
| `check_phpinfo_page._answer(verdict: str, summary: str)` | 4824 | راجع التنفيذ والـcallers في الملف. |
| `_bound_session_cookie(project: Project, url: str)` | 4855 | The bound session's Cookie header for this URL's host, or "". |
| `check_second_order_sink(finding: dict, inputs: dict, project: Project)` | 4882 | Did an ALREADY-STORED value reappear unescaped in a different sink? |
| `_second_order_headers(inputs: dict, project: Project, url: str)` | 4942 | Cookie header for this exact service, plus a value-free source label. |
| `_second_order_extra_fields(inputs: dict)` | 4956 | Operator-supplied form/JSON fields: a small, safe string map. |
| `_second_order_canary(field: str, field_type: str)` | 4976 | A fresh value shaped for the slot so a normal app will store it. |
| `_second_order_write_rejected(code: int, headers: dict, body: str)` | 4990 | A 2xx is not acceptance if the application marks the write as failed. |
| `_second_order_form_values(url: str, field: str, headers: dict[str, str], exchanges: list[HTTPExchange])` | 5020 | Read the POST form, if this URL serves one. |
| `_second_order_sink_urls(project: Project, finding: dict, action: str, inputs: dict)` | 5073 | Explicit sinks first; otherwise every same-service discovered GET page. |
| `_second_order_sink_urls._service(parts)` | 5086 | راجع التنفيذ والـcallers في الملف. |
| `_second_order_sink_urls.add(candidate: str, *, must_scope: bool=True)` | 5096 | راجع التنفيذ والـcallers في الملف. |
| `_second_order_canary_write(finding: dict, inputs: dict, project: Project)` | 5160 | One approved canary write, then bounded read-only sink checks. |
| `_second_order_read(finding: dict, inputs: dict, project: Project)` | 5360 | راجع التنفيذ والـcallers في الملف. |
| `_second_order_read._answer(verdict: str, summary: str)` | 5425 | راجع التنفيذ والـcallers في الملف. |
| `check_host_header_injection(finding: dict, inputs: dict, project: Project)` | 5468 | Does the app build absolute URLs from the client's Host header? |
| `check_host_header_injection._answer(verdict: str, summary: str, evidence: str)` | 5493 | راجع التنفيذ والـcallers في الملف. |
| `_traversal_payloads(file_name: str)` | 5559 | The fixed spellings, retargeted at the operator's file. |
| `check_traversal_file_read(finding: dict, inputs: dict, project: Project)` | 5573 | Proof-by-read for directory traversal / LFI. |
| `check_traversal_file_read._with(value: str)` | 5615 | راجع التنفيذ والـcallers في الملف. |
| `check_java_deserialization_surface(finding: dict, inputs: dict, project: Project)` | 5681 | Read-only Java-native-deserialization surface detector. |
| `check_java_deserialization_acceptance(finding: dict, inputs: dict, project: Project)` | 5791 | Submit a benign serialized String and require a parse-error control. |
| `check_java_deserialization_acceptance.send(value: str)` | 5823 | راجع التنفيذ والـcallers في الملف. |
| `check_disclosure_endpoint(finding: dict, inputs: dict, project: Project)` | 5889 | Read-only disclosure probe: robots.txt, crossdomain.xml, or version headers. |
| `check_reflected_marker(finding: dict, inputs: dict, project: Project)` | 5965 | Is a marker reflected unescaped into an HTML context? |
| `_json_documents(body: str)` | 6045 | Parse a JSON response, including a JSON string embedded in a page. |
| `_json_contains(value, needle: str)` | 6071 | راجع التنفيذ والـcallers في الملف. |
| `check_reflected_json_marker(finding: dict, inputs: dict, project: Project)` | 6081 | Is a marker reflected raw into a parsed JSON value and a DOM sink? |
| `check_direct_file_access(finding: dict, inputs: dict, project: Project)` | 6164 | Can a file in a page-declared restricted folder be read anonymously? |
| `check_user_agent_access(finding: dict, inputs: dict, project: Project)` | 6237 | Is an access decision made solely from the User-Agent string? |
| `check_cookie_markup_sink(finding: dict, inputs: dict, project: Project)` | 6302 | Does a cookie store raw markup, and does a consumer render it? |
| `check_reflected_script_xss(finding: dict, inputs: dict, project: Project)` | 6383 | Is a raw script payload reflected into an HTML response? |
| `check_reflected_script_xss.send(value: str)` | 6458 | راجع التنفيذ والـcallers في الملف. |
| `check_boolean_param_access(finding: dict, inputs: dict, project: Project)` | 6579 | Does a boolean URL parameter unlock a page that was denied? |
| `check_boolean_param_access.get(value: str)` | 6612 | راجع التنفيذ والـcallers في الملف. |
| `check_boolean_param_access.has_marker(text: str, marker: str)` | 6624 | راجع التنفيذ والـcallers في الملف. |
| `check_session_id_in_url(finding: dict, inputs: dict, project: Project)` | 6660 | Is a live session identifier placed in a redirect URL? |
| `check_session_id_in_url._candidates(target: str)` | 6703 | (name, value, where) for query and path matrix parameters. |
| `check_directory_listing_traversal(finding: dict, inputs: dict, project: Project)` | 6759 | Does a directory parameter list a directory above the web root? |
| `check_directory_listing_traversal.get(value: str)` | 6788 | راجع التنفيذ والـcallers في الملف. |
| `check_directory_listing_traversal.entries(text: str)` | 6792 | راجع التنفيذ والـcallers في الملف. |
| `check_xxe_file_read(finding: dict, inputs: dict, project: Project)` | 6834 | Does an XML endpoint resolve an external entity to a local file? |
| `check_stored_header_markup(finding: dict, inputs: dict, project: Project)` | 6905 | A request header is persisted by the app and rendered on a later GET. |
| `check_stored_header_markup._send(value: str)` | 6946 | راجع التنفيذ والـcallers في الملف. |
| `check_ldap_injection(finding: dict, inputs: dict, project: Project)` | 6983 | Does a wildcard in a directory field widen the search? |
| `check_ldap_injection._post(value: str)` | 7010 | راجع التنفيذ والـcallers في الملف. |
| `check_xpath_injection(finding: dict, inputs: dict, project: Project)` | 7057 | Error-based XPath injection, bounded to two GETs. |
| `check_xpath_injection.answer(verdict: str, summary: str)` | 7102 | راجع التنفيذ والـcallers في الملف. |
| `check_idor_swap(finding: dict, inputs: dict, project: Project)` | 7132 | Read another object through a tampered identifier (assisted). |
| `check_upload_canary(finding: dict, inputs: dict, project: Project)` | 7197 | Upload a harmless text canary and read it back. |
| `check_logout_invalidation(finding: dict, inputs: dict, project: Project)` | 7299 | Does the old session cookie still read a protected page after logout? |
| `_cookie_pairs(raw: str)` | 7417 | Every cookie pair from a combined Set-Cookie header, attributes dropped. |
| `check_captcha_reuse(finding: dict, inputs: dict, project: Project)` | 7432 | Is one valid CAPTCHA value accepted twice? |
| `check_captcha_reuse.submit()` | 7467 | راجع التنفيذ والـcallers في الملف. |
| `check_backup_file(finding: dict, inputs: dict, project: Project)` | 7509 | Is a backup/editor copy of this page served as source? |
| `check_wsdl_endpoint(finding: dict, inputs: dict, project: Project)` | 7569 | Does the SOAP endpoint publish its WSDL without authentication? |
| `needs_input(playbook_id: str)` | 8245 | راجع التنفيذ والـcallers في الملف. |
| `is_automated(playbook_id: str)` | 8249 | راجع التنفيذ والـcallers في الملف. |
| `prefill_fields(finding: dict, fields: list[InputField])` | 8253 | A-26: derive approve-form defaults from the finding's own raw_json. |
| `_validate_inputs(playbook_id: str, inputs: dict)` | 8359 | Returns an error string, or None when inputs are acceptable. |
| `_playbook_labels(playbook_id: str)` | 8403 | (WSTG category, severity) for a playbook id; ("INFO", None) if unknown. |
| `promote_confirmed(project: Project, match_id: int, playbook_id: str, finding_id, result: CheckResult, approved_by: str, secrets: Optional[list[str]]=None)` | 8417 | Record a `confirmed` check result as a finding (never raises upward). |
| `run_check(project: Project, match_id: int, playbook_id: str, finding: dict, inputs: dict, approved_by: str, session: str='')` | 8463 | Central runner: scope first, approve, execute, audit. Never raises. |
| `_audit(project: Project, match_id: int, playbook_id: str, approved_by: str, result: CheckResult, secrets: list[str], executed: bool=True)` | 8572 | Write the audit trail. executed=False = blocked BEFORE anything ran |
| `record_manual_verdict(project: Project, match_id: int, playbook_id: str, verdict: Verdict, note: str, approved_by: str)` | 8594 | For checks with no automation (or assisted ones the operator ran by |

## app/checks_pilot/Buffy_apache_traversal.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 28 | راجع التنفيذ والـcallers في الملف. |
| `check_apache_traversal(finding: dict, inputs: dict, project)` | 37 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Buffy_exchange_proxylogon.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 29 | راجع التنفيذ والـcallers في الملف. |
| `check_exchange_proxylogon(finding: dict, inputs: dict, project)` | 38 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Buffy_fortinet_auth_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 30 | راجع التنفيذ والـcallers في الملف. |
| `check_fortinet_auth_bypass(finding: dict, inputs: dict, project)` | 39 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Buffy_grafana_traversal.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 29 | راجع التنفيذ والـcallers في الملف. |
| `check_grafana_traversal(finding: dict, inputs: dict, project)` | 38 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Buffy_ivanti_auth_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 28 | راجع التنفيذ والـcallers في الملف. |
| `check_ivanti_auth_bypass(finding: dict, inputs: dict, project)` | 37 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Buffy_joomla_api_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 26 | راجع التنفيذ والـcallers في الملف. |
| `check_joomla_api_access(finding: dict, inputs: dict, project)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `check_joomla_api_access.is_json(headers: dict)` | 61 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Buffy_panos_auth_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 22 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 27 | راجع التنفيذ والـcallers في الملف. |
| `check_panos_auth_bypass(finding: dict, inputs: dict, project)` | 36 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Buffy_spring4shell.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_with_param(url: str, name: str, value: str)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `check_spring4shell(finding: dict, inputs: dict, project)` | 45 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Buffy_struts_s2045.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 36 | راجع التنفيذ والـcallers في الملف. |
| `check_struts_s2045(finding: dict, inputs: dict, project)` | 45 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Buffy_superset_default_key.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_checks()` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_b64url(raw: bytes)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `_signing_key(cookie: str, keys=DEFAULT_KEYS)` | 53 | Label of the key that verifies this cookie, else None. |
| `check_superset_default_key(finding: dict, inputs: dict, project)` | 70 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_clickjacking.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_frame_ancestors(csp: str)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `check_clickjacking_frame_protection(finding: dict, inputs: dict, project: Project)` | 37 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_crlf_header_injection.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `check_crlf_header_injection(finding: dict, inputs: dict, project: Project)` | 32 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_error_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_marker(body: str)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `check_verbose_error_disclosure(finding: dict, inputs: dict, project: Project)` | 50 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_host_header_auth_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_admin_url(base: str, path: str)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_allowed(code: int, location: str, admin_path: str)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `check_host_header_auth_bypass(finding: dict, inputs: dict, project: Project)` | 44 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_host_routing_ssrf.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `check_host_header_routing_ssrf(finding: dict, inputs: dict, project: Project)` | 31 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_method_access_control.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `check_method_based_access_control(finding: dict, inputs: dict, project: Project)` | 31 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_nosql.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_error_marker(body: str)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `check_nosql_injection(finding: dict, inputs: dict, project: Project)` | 42 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_url_access_control.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_root(base: str)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_admin_url(base: str, path: str)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `_allowed(code: int, location: str, admin_path: str)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `check_url_based_access_control(finding: dict, inputs: dict, project: Project)` | 49 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_username_enum.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_has(body: str, markers: tuple[str, ...])` | 37 | راجع التنفيذ والـcallers في الملف. |
| `check_username_enumeration(finding: dict, inputs: dict, project: Project)` | 42 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/Opencode_web_cache_deception.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_cache_view(headers: dict[str, str])` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_is_hit(view: dict[str, str])` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_cacheable(view: dict[str, str])` | 45 | راجع التنفيذ والـcallers في الملف. |
| `check_web_cache_deception(finding: dict, inputs: dict, project: Project)` | 50 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot/_common.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_c()` | 14 | راجع التنفيذ والـcallers في الملف. |
| `checked_url(url: str, project, finding_host: str)` | 19 | Scope-gate a URL. Returns (host, None) or (None, CheckResult-error). |
| `result(finding: dict, verdict: str, summary: str, exchanges, evidence: str='')` | 32 | CheckResult with the tail exchange's request line + excerpt attached. |
| `gate_unavailable(code: int)` | 44 | Login/redirect/rate-limit/5xx cannot prove a negative. |

## app/checks_pilot/opencode3_adminer_panel.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_adminer_panel_reachable(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_aem_crxde.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_aem_crxde_lite_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_bash_history_file.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_bash_history_file_exposure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_celery_flower.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_celery_flower_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_coldfusion_admin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_coldfusion_admin_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_composer_lock.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_composer_lock_file_exposure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_cortex_api.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_cortex_api_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_couchdb_unauth.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_couchdb_unauth_api(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_debug_credentials.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_debug_credentials_file(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_django_debug.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_django_debug_page_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_dockerignore.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_dockerignore_file_exposure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_dropwizard_admin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_dropwizard_admin_panel_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_elmah_axd.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_elmah_axd_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_f5_bigip_cookie.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_f5_bigip_cookie_disclosure(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_firebase_rt_db.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_firebase_realtime_db_unauth(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_flink_dashboard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_flink_dashboard_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_frontpage_vti.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_frontpage_vti_inf_disclosure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_golang_expvar.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_golang_expvar_endpoint_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_groovy_console.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_groovy_console_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_haproxy_stats.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_haproxy_stats_panel_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_htaccess.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_htaccess_file_exposure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_iis_service_cnf.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_iis_service_cnf_disclosure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_influxdb_debug.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_influxdb_debug_endpoints_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_keybase_txt.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_keybase_txt_config_disclosure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_kiwi_tcms.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_kiwi_tcms_open_instance(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_kubernetes_api.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_kubernetes_api_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_laravel_ignition.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_laravel_debug_page_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_maildev_webui.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_maildev_webui_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_mailmap_file.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_mailmap_file_exposure(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_phppgadmin_panel.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_phppgadmin_panel_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_phpunit_config.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_phpunit_config_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_presto_coordinator.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_presto_coordinator_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_s3cmd_attrs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_s3cmd_attrs_header_disclosure(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_sentry_instance.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_sentry_instance_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_sharepoint_web_services.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_sharepoint_web_services_anon(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_sidekiq_dashboard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_sidekiq_dashboard_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_slinky_admin_panel.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_slinky_admin_panel_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_sonarqube_open.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_sonarqube_open_instance(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_splunk_open.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_splunk_open_instance(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_spring_actuator.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_spring_actuator_endpoints_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_spring_boot_admin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_spring_boot_admin_panel_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_tinypilot_kvm.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_tinypilot_kvm_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_tomcat_examples.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_tomcat_default_examples_reachable(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_trace_axd.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_aspx_trace_axd_disclosure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_unauth_health.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_unauth_health_endpoint_disclosure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_vault_unauth.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_hashicorp_vault_unauth(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_vscode_launch.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_vscode_launch_json_exposure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_webcenter_tools.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_webcenter_support_tools_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_wp_rest_users.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_wordpress_rest_users_disclosure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode3_xmlrpc_methods.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_xmlrpc_methods_listing(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_actuator.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_spring_actuator_exposure(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_adminer_login_page_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_adminer_login_page_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_alertmanager_api_endpoint_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_alertmanager_api_endpoint_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_apache_server_info_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_apache_server_info_exposure(finding: dict, inputs: dict, project)` | 16 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_appsettings_json_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_appsettings_json_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_auth_response_cacheable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_auth_response_cacheable(finding: dict, inputs: dict, project)` | 16 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_aws_access_key_pattern_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_matches(body: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `check_aws_access_key_pattern_scan(finding: dict, inputs: dict, project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_aws_credentials_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_aws_credentials_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_cache_deception.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_cache_view(headers: dict[str, str])` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_cache_signal(view: dict[str, str])` | 35 | راجع التنفيذ والـcallers في الملف. |
| `check_web_cache_deception_marker(finding: dict, inputs: dict, project: Project)` | 46 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_clientaccesspolicy_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_clientaccesspolicy_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_coldfusion_administrator_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_coldfusion_administrator_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_composer_manifest_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_composer_manifest_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_consul_web_ui_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_consul_web_ui_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_cookie_flags_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_cookie_issue(raw: str, https: bool)` | 20 | (name, hard issues, soft notes) from one Set-Cookie header line. |
| `check_cookie_flags_missing(finding: dict, inputs: dict, project)` | 37 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_couchdb_all_dbs_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_couchdb_all_dbs_exposure(finding: dict, inputs: dict, project)` | 22 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_crlf.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_safe_line(url: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_inject(parts, param: str, tail: str, quote_all: bool)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `check_crlf_response_splitting(finding: dict, inputs: dict, project: Project)` | 49 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_crlf_canary_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_crlf_header_injection(finding: dict, inputs: dict, project)` | 22 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_crossdomain_wildcard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_crossdomain_wildcard(finding: dict, inputs: dict, project)` | 20 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_cvs_root_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_cvs_root_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_debug_log.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_exposed_debug_log_file(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_dir_listing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_directory_listing(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_directory_listing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_directory_listing(finding: dict, inputs: dict, project)` | 25 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_docker_compose_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_docker_compose_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_docker_config_auth_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_docker_config_auth_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_docker_registry.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_docker_registry_v2_anonymous(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_dockerfile_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_dockerfile_exposure(finding: dict, inputs: dict, project)` | 20 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_ds_store.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_ds_store_file_exposed(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_ds_store_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_ds_store_exposure(finding: dict, inputs: dict, project)` | 17 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_elasticsearch.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_elasticsearch_unauth_api(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_email_address_disclosure_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_matches(body: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `check_email_address_disclosure_scan(finding: dict, inputs: dict, project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_env_file_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_env_file_exposed(finding: dict, inputs: dict, project)` | 22 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_etcd_v2_keyspace_anonymous_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_etcd_v2_keyspace_anonymous_read(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_gemfile_lock_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_gemfile_lock_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_git_config_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_git_config_exposed(finding: dict, inputs: dict, project)` | 20 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_git_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_git_config_exposure(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_gitea_home_page_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_gitea_home_page_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_google_api_key_pattern_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_matches(body: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `check_google_api_key_pattern_scan(finding: dict, inputs: dict, project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_grafana.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_grafana_anon_dashboards(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_haproxy_stats_page_anonymous_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_haproxy_stats_page_anonymous_access(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_harbor_registry_api_anonymous.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_harbor_registry_api_anonymous(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_hpp.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_with_param(url: str, query: str)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `check_http_parameter_pollution(finding: dict, inputs: dict, project: Project)` | 36 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_hsts_weak_policy.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_hsts_weak_policy(finding: dict, inputs: dict, project)` | 21 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_htaccess_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_htaccess_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_html_comment_sensitive_marker_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_matches(body: str)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `check_html_comment_sensitive_marker_scan(finding: dict, inputs: dict, project)` | 35 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_htpasswd_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_htpasswd_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_https_redirect_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_https_redirect_missing(finding: dict, inputs: dict, project)` | 14 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_idea_workspace_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_idea_workspace_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_idor_reachability.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_idor_reachability(finding: dict, inputs: dict, project)` | 15 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_iis_web_config_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_iis_web_config_exposure(finding: dict, inputs: dict, project)` | 15 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_insecure_form_action_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_matches(body: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `check_insecure_form_action_scan(finding: dict, inputs: dict, project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_java_web_inf_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_java_web_inf_exposure(finding: dict, inputs: dict, project)` | 15 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_jenkins_script.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_jenkins_script_console_reachable(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_jolokia_jmx_http_endpoint_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_jolokia_jmx_http_endpoint_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_jsonp_endpoint.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_jsonp_endpoint(finding: dict, inputs: dict, project)` | 18 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_kibana_app_endpoint_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_kibana_app_endpoint_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_kubeconfig_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_kubeconfig_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_mercurial_hgrc_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_mercurial_hgrc_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_methods_allow.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_http_methods_allow_disclosure(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_mixed_content_inclusion.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_mixed_content_inclusion(finding: dict, inputs: dict, project)` | 25 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_mongo_express_ui_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_mongo_express_ui_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_mysql_mycnf_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_mysql_mycnf_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_netrc_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_netrc_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_nginx_alias.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_nginx_alias_off_by_slash(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_nginx_stub_status_anonymous_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_nginx_stub_status_anonymous_access(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_npmrc_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_npmrc_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_oauth_state.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_oauth_state_parameter_missing(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_original_url_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_original_url_acl_bypass(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_package_manifest_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_package_manifest_exposure(finding: dict, inputs: dict, project)` | 15 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_password_autocomplete_attribute_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_matches(body: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `check_password_autocomplete_attribute_scan(finding: dict, inputs: dict, project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_php_fpm_status_page_anonymous_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_php_fpm_status_page_anonymous_access(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_phpinfo.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_phpinfo_page_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_phpinfo_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_phpinfo_exposure(finding: dict, inputs: dict, project)` | 15 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_phpmyadmin_login_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_phpmyadmin_login_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_plesk_login_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_plesk_login_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_pma_config_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_pma_config_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_pprof.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_golang_pprof_debug_exposed(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_private_ip_disclosure_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_matches(body: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `check_private_ip_disclosure_scan(finding: dict, inputs: dict, project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_prometheus.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_prometheus_metrics_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_prometheus_metrics_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_prometheus_metrics_exposure(finding: dict, inputs: dict, project)` | 20 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_rabbitmq.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_rabbitmq_management_reachable(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_registry.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot/opencode_reverse_tabnabbing_link_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_matches(body: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `check_reverse_tabnabbing_link_scan(finding: dict, inputs: dict, project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_rfd.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_media_type(headers)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `check_response_file_download_json(finding: dict, inputs: dict, project: Project)` | 35 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_robots_txt_disallow.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_robots_txt_disallow(finding: dict, inputs: dict, project)` | 22 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_s3_listing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_s3_bucket_listing(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_security_headers_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_security_headers_missing(finding: dict, inputs: dict, project)` | 18 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_server_banner.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_server_banner_version_disclosure(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_server_banner_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_server_banner_disclosure(finding: dict, inputs: dict, project)` | 21 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_server_status_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_server_status_exposure(finding: dict, inputs: dict, project)` | 15 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_solr_admin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_solr_admin_panel_reachable(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_sonarqube_login_page_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_sonarqube_login_page_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_source_map_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_source_map_exposure(finding: dict, inputs: dict, project)` | 16 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_sri_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_sri_missing(finding: dict, inputs: dict, project)` | 22 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_svn_entries_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_svn_entries_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_svn_wc_db_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_svn_wc_db_exposure(finding: dict, inputs: dict, project)` | 16 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_swagger.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_swagger_ui_exposed(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_takeover.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 18 | راجع التنفيذ والـcallers في الملف. |
| `check_subdomain_takeover_dangling(finding: dict, inputs: dict, project: Project)` | 25 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_terraform_state_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_terraform_state_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_tomcat_manager.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `check_tomcat_manager_reachable(finding: dict, inputs: dict, project: Project)` | 28 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_unauth_protected.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_unauth_protected_reachable(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_user_enum_reset.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_password_reset_user_enum(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_rate_limited(head: str)` | 91 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_username_enumeration.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_normalize(body: str, usernames: list[str])` | 27 | راجع التنفيذ والـcallers في الملف. |
| `check_username_enumeration(finding: dict, inputs: dict, project)` | 37 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_verbose_error_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_verbose_error_disclosure(finding: dict, inputs: dict, project)` | 24 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_vscode_sftp_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_vscode_sftp_file_exposure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_weblogic_admin_console_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_weblogic_admin_console_reachable(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_wordpress_readme_version_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_wordpress_readme_version_disclosure(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_wordpress_rest_users_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_wordpress_rest_users_exposure(finding: dict, inputs: dict, project)` | 23 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_wp_config_source_served_check.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_wp_config_source_served_check(finding: dict, inputs: dict, project)` | 26 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_xff_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_xff_internal_bypass(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_xmlrpc_endpoint_enabled.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_xmlrpc_endpoint_enabled(finding: dict, inputs: dict, project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot/opencode_xpath_injection.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_signatures(body: str)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `check_xpath_injection(finding: dict, inputs: dict, project)` | 33 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_2fa_simple_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_cookie_pair(set_cookie: str | None)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `check_2fa_simple_bypass(finding: dict, inputs: dict, project: Project)` | 36 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_api_doc_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `check_api_doc_exposure(finding: dict, inputs: dict, project: Project)` | 31 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_api_mass_assignment.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 12 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_discount_error(body: str)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `check_api_mass_assignment(finding: dict, inputs: dict, project: Project)` | 39 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_api_sspp_query.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_marker(body: str)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `check_api_sspp_query(finding: dict, inputs: dict, project: Project)` | 41 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_api_unused_endpoint.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `check_api_unused_endpoint(finding: dict, inputs: dict, project: Project)` | 31 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_info_auth_bypass_header.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_disclosed_header(headers: dict[str, str])` | 31 | راجع التنفيذ والـcallers في الملف. |
| `check_info_auth_bypass_header(finding: dict, inputs: dict, project: Project)` | 39 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_info_backup_source.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 12 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_backup_dir(robots: str)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `check_info_backup_source(finding: dict, inputs: dict, project: Project)` | 40 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_info_debug_page.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 12 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_debug_path(html: str)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `check_info_debug_page(finding: dict, inputs: dict, project: Project)` | 41 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_info_git_history.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 12 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `check_info_git_history(finding: dict, inputs: dict, project: Project)` | 32 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/Opencode2_websocket_cswsh.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 13 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_has_csrf_token(url: str)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `check_websocket_cswsh(finding: dict, inputs: dict, project: Project)` | 39 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch2/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch2/opencode2_registry.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch3/Opencode3_cors_credentials.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `check_cors_credentials(finding: dict, inputs: dict, project: Project)` | 31 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_graphql_introspection.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 12 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `check_graphql_introspection(finding: dict, inputs: dict, project: Project)` | 32 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_idor_anonymous_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 50 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `_digest(body: str)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `_marker_from_url(url: str)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `_looks_like_login(body: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `check_idor_anonymous_read(finding: dict, inputs: dict, project: Project)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `check_idor_anonymous_read.view(use_cookie: bool)` | 101 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_jwt_none_alg.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 13 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_b64url(raw: bytes)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `check_jwt_none_alg(finding: dict, inputs: dict, project: Project)` | 37 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_ldap_error_differential.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_marker(body: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `check_ldap_error_differential(finding: dict, inputs: dict, project: Project)` | 37 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_oauth_redirect_uri.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_with_query(url: str, values: dict[str, str])` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_redirect_host(location: str, base: str)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `check_oauth_redirect_uri(finding: dict, inputs: dict, project: Project)` | 45 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_open_redirect.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_redirect_host(location: str, base: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `check_open_redirect(finding: dict, inputs: dict, project: Project)` | 32 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_reflected_xss_marker.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 13 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `check_reflected_xss_marker(finding: dict, inputs: dict, project: Project)` | 29 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_sqli_boolean_differential.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_sqli_boolean_differential(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_ssti_arithmetic.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `check_ssti_arithmetic(finding: dict, inputs: dict, project: Project)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_xxe_file_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 60 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `_signature(code, body: str)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `_document(template: str, system_id: str)` | 85 | Wrap the caller's element template in a DOCTYPE that defines the entity. |
| `check_xxe_file_read(finding: dict, inputs: dict, project: Project)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `check_xxe_file_read._stable(seen: list[tuple])` | 151 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/Opencode3_xxe_internal_entity.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 12 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `check_xxe_internal_entity(finding: dict, inputs: dict, project: Project)` | 32 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch3/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch3/opencode3_registry.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch4/Opencode4_admin_case_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_admin_case_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_admin_dot_segment_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_admin_dot_segment_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_admin_double_encoded_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_admin_double_encoded_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_admin_double_slash_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_admin_double_slash_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_admin_encoded_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_admin_encoded_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_admin_semicolon_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_admin_semicolon_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_admin_static_extension_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_admin_static_extension_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_admin_trailing_slash_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_admin_trailing_slash_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_apache_server_status.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_apache_server_status(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_api_version_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_api_version_disclosure(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_cache_control_missing_auth.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_cache_control_missing_auth(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_composer_json_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_composer_json_exposed(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_content_type_confusion.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_content_type_confusion(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_cookie_domain_broad.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_cookie_domain_broad(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_cors_expose_headers_wildcard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_cors_expose_headers_wildcard(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_cors_http_origin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_cors_http_origin(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_cors_methods_wildcard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_cors_methods_wildcard(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_cors_null_origin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_cors_null_origin(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_cors_wildcard_credentials.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_cors_wildcard_credentials(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_csp_report_only.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_csp_report_only(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_csrf_token_invalid.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_csrf_token_invalid(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_csrf_token_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_csrf_token_missing(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_docker_compose_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_docker_compose_exposed(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_dockerfile_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_dockerfile_exposed(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_ds_store_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_ds_store_exposed(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_graphql_batching.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_graphql_batching(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_graphql_get_query.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_graphql_get_query(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_graphql_suggestions.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_graphql_suggestions(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_hg_requires_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_hg_requires_exposed(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_host_prefix_cookie_insecure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_host_prefix_cookie_insecure(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_hsts_missing_on_https.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_hsts_missing_on_https(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_json_accepts_form.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_json_accepts_form(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_jsonp_callback.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_jsonp_callback(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_method_override_header_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_method_override_header_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_method_override_param.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_method_override_param(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_nginx_stub_status.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_nginx_stub_status(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_package_json_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_package_json_exposed(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_permissions_policy_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_permissions_policy_missing(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_rails_runtime_header.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_rails_runtime_header(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_referrer_policy_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_referrer_policy_missing(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_samesite_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_samesite_missing(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_server_banner_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_server_banner_disclosure(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_svn_entries_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_svn_entries_exposed(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_symfony_debug_token.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_symfony_debug_token(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_web_inf_web_xml_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_web_inf_web_xml_exposed(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_x_aspnet_version_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_x_aspnet_version_disclosure(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_x_aspnetmvc_version_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_x_aspnetmvc_version_disclosure(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_x_generator_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_x_generator_disclosure(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_x_powered_by_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_x_powered_by_disclosure(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/Opencode4_x_rewrite_url_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `check_x_rewrite_url_bypass(finding: dict, inputs: dict, project: Project)` | 10 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch4/_engine.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_result(verdict: str, summary: str, evidence: str, target: str, request_line: str='', response_excerpt: str='')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_absolute(url: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_endpoint(base: str, path: str)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_Vars.__missing__(self, key)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `_fmt(value: str, variables: dict)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_headers(raw: dict | None, variables: dict)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `_with_query(url: str, values: dict, variables: dict)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `_single_request(spec: dict, base: str, variables: dict)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `_diff_requests(spec: dict, base: str, variables: dict)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `_header_match(headers: dict[str, str], condition: str, variables: dict)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `_matches(code: int, headers: dict[str, str], body: str, rules: dict, variables: dict)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `_evidence(label: str, response)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `_excerpt(label: str, response)` | 160 | راجع التنفيذ والـcallers في الملف. |
| `run_check(spec: dict, finding: dict, inputs: dict, project: Project)` | 166 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/_fixtures.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Vars.__missing__(self, key)` | 6 | راجع التنفيذ والـcallers في الملف. |
| `_fmt(value: str, variables: dict)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `_response(rules: dict, variables: dict)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `_not_found_status(rules_list: list[dict])` | 45 | راجع التنفيذ والـcallers في الملف. |
| `responses(spec: dict, confirmed: bool)` | 52 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/_specs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch4/_specs_base.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `S(slug: str, title: str, category: str, severity: str, source: str, summary: str, tp: str, fp: str, keywords: list[str], confirm: dict, **kw)` | 13 | راجع التنفيذ والـcallers في الملف. |

## app/checks_pilot_batch4/_specs_part1.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch4/_specs_part2.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch4/_specs_part3.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch4/_specs_part4.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch4/_specs_part5.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/checks_pilot_batch4/opencode4_registry.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/cli.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `build_parser()` | 22 | راجع التنفيذ والـcallers في الملف. |
| `_print_dry_run(preview: dict)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `_login_password(args)` | 144 | The password, from a file or an env var — never from argv. |
| `_signup_password(args)` | 169 | The signup password, from a file or an env var — never from argv. |
| `_signup_fields(raw: list[str], password_field: str)` | 192 | Parse NAME=VALUE pairs and refuse secret-looking values in argv. |
| `_signup_account(project, args)` | 214 | Run the one explicitly confirmed signup POST and exit. |
| `_authenticate(project, args)` | 245 | One operator-authorized login POST; returns the session name to use. |
| `_apply_nuclei_opts(project, args)` | 307 | Persist explicit --nuclei-dast/--no-... toggles to project_meta. |
| `_print_suggestions(project, scan_id: int)` | 335 | راجع التنفيذ والـcallers في الملف. |
| `main(argv: list[str] | None=None)` | 358 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/collectors/_jsparse.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_attr_re(tag: str, attr: str)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_attr_val(m: 're.Match')` | 43 | راجع التنفيذ والـcallers في الملف. |
| `extract_gateway_prefixes(text: str)` | 103 | Bare single-segment base paths declared as string literals in JS. |
| `_clean(raw: str)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `_balanced_object(text: str, start: int=0)` | 134 | Return the first balanced `{...}` literal at/after start, or "". |
| `_json_keys(fragment: str)` | 163 | Top-level JSON/object keys only; no values leave this parser. |
| `_method_in_window(window: str)` | 184 | راجع التنفيذ والـcallers في الملف. |
| `_fetch_body(window: str)` | 189 | راجع التنفيذ والـcallers في الملف. |
| `extract_refs(text: str, page_url: str, is_js: bool)` | 195 | All outbound http(s) references in an HTML page or a JS file. |
| `extract_refs.add(kind: str, raw: str, method: str='', body_fields: tuple[str, ...]=(), body_format: str='', tag: str='')` | 200 | راجع التنفيذ والـcallers في الملف. |
| `extract_secrets(text: str)` | 364 | راجع التنفيذ والـcallers في الملف. |
| `host_of(url: str)` | 396 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/_shell.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ShellResult.__post_init__(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `_flag_values(cmd, flag: str)` | 150 | Every value of `flag`, for both `--flag=value` and `--flag value`. |
| `_bounded_profile(cmd, env=None)` | 166 | True when cmd is the pinned bounded detection shape for its binary. |
| `_run_ctx()` | 222 | The bound run context, or None, without importing app.runtime. |
| `_declared_gateway()` | 240 | The gateway this run actually started, if it declared one. |
| `_in_run()` | 251 | True when a scan context is bound (so a budget exists to protect). |
| `_points_at_gateway(cmd, env, profile, expected: str)` | 256 | Does this command's transport target the gateway the run declared? |
| `_start_metering(cmd, env)` | 275 | Attach the run's metered gateway to a transport-profile command. |
| `budget_blocked(cmd, env=None)` | 323 | No installed binary is evidence that its requests share our bucket. |
| `which(tool: str)` | 407 | راجع التنفيذ والـcallers في الملف. |
| `_blocked_note(cmd: list[str])` | 411 | Name the missing binary inside a budget refusal. |
| `_clamp_timeout(value)` | 436 | A positive, bounded timeout for subprocess.run — never None, never 0. |
| `run(cmd: list[str], timeout: int=180, cwd: Path | None=None, env: dict[str, str] | None=None, input_text: str | None=None, tty: bool=False)` | 447 | Run cmd, capturing output. Missing binary -> structured result, no raise. |
| `run_streaming(cmd: list[str], on_line: Callable[[str], None] | None=None, timeout: int=180, cwd: Path | None=None, env: dict[str, str] | None=None)` | 538 | Same contract as run(), but calls on_line(line) as each stdout line |
| `run_streaming._pump_stdout()` | 587 | راجع التنفيذ والـcallers في الملف. |
| `run_streaming._pump_stderr()` | 599 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/active_web.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_opener(req, timeout=active_web.TIMEOUT)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `_base(project: Project)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `_scan_id()` | 63 | راجع التنفيذ والـcallers في الملف. |
| `_record(project: Project, result: dict, *, scan_id: int | None, source: str)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `_findings(project: Project, base: str, result: dict)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `_run(project: Project, profile: str)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 159 | Explicit full profile: safe + gated checks selected by the project. |
| `run_safe(project: Project, workdir: Path)` | 164 | Default-scan profile: GET-only checks, never a gated family. |
| `run_one(project: Project, check_id: str)` | 169 | Run exactly one check for the operator; returns the raw engine result. |

## app/collectors/authz_matrix.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_opener(req, timeout=authz_matrix.TIMEOUT)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `_scan_id()` | 34 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 42 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/broken_links_check.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_resolves(host: str)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `_cname_of(host: str)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `_linked_from(db_path: Path, hostname: str)` | 58 | Where was this hostname referenced? source + evidence snippet. |
| `_already_flagged(db_path: Path, hostname: str)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 88 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/browser_discovery.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_ctx()` | 44 | راجع التنفيذ والـcallers في الملف. |
| `_scan_id()` | 48 | راجع التنفيذ والـcallers في الملف. |
| `_start_url(project: Project)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `_session_name(project: Project, start_url: str)` | 66 | The bound session, or the first saved session valid for this origin. |
| `_config(origin: str)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `_raw_for(observation, host: str, param: str)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `_findings(project: Project, observations: list, host: str)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `_persist_inputs(project: Project, scan_id: int | None, observations: list, host: str)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `_write_summary(workdir: Path | None, summary: dict)` | 162 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path | None=None)` | 174 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/capabilities.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_flag(name: str, default: str='')` | 52 | راجع التنفيذ والـcallers في الملف. |
| `_enabled()` | 56 | راجع التنفيذ والـcallers في الملف. |
| `_allowed(name: str)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `_selected()` | 64 | راجع التنفيذ والـcallers في الملف. |
| `_opener(req, timeout=10)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `_profile_for(base_host: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `_origin(project: Project, profile: dict)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `_sessions(project: Project, host: str)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `_headers(project: Project, session: dict | None, host: str, scheme: str)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `_routes(project: Project, default_scheme: str)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `_findings(results, base_host: str)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 197 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/cdn_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_resolve(host: str)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `_crt_sans(host: str)` | 57 | SAN hostnames from crt.sh for one host (stdlib, free). |
| `_hakoriginfinder(host: str)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `_SNIHTTPSConnection.__init__(self, *args, sni_hostname: str | None=None, **kwargs)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `_SNIHTTPSConnection.connect(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `_SNIHTTPSHandler.__init__(self, sni_hostname: str, **kwargs)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `_SNIHTTPSHandler.https_open(self, req)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `_snapshot(url: str, host_header: str | None=None, sni_hostname: str | None=None)` | 131 | (status, title, content-hash) of one response. Raises on failure. |
| `_snapshot.NoRedirect.redirect_request(self, *args, **kwargs)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `_snapshot._open(r)` | 153 | راجع التنفيذ والـcallers في الملف. |
| `_snapshot._open(r)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `similarity(live: tuple[int, str, str], direct: tuple[int, str, str])` | 179 | 0..1 heuristic (unit-testable): title equality weighs most. |
| `_leak_hunt(host: str, edge_ips: set[str])` | 200 | Mine CDN error pages/headers for leaked origin IPs or internal |
| `run(project: Project, workdir: Path)` | 251 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/cdn_detect.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_fetch_headers(host: str)` | 60 | Returns (lowercased headers, resolved IPs). Raises on unreachable. |
| `_from_headers(headers: dict[str, str])` | 81 | راجع التنفيذ والـcallers في الملف. |
| `_from_rdns(host: str)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `_cloudflare_nets(workdir: Path)` | 112 | Live Cloudflare v4 list, cached per run. [] on any failure. |
| `_in_nets(ip: str, nets: list[str])` | 137 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 153 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/cloud_storage_recon.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `candidate_names(root: str, subdomains: list[str])` | 58 | Target-derived bucket names (unit-testable, no I/O). |
| `candidate_names.add(host: str, bucket: set[str])` | 67 | راجع التنفيذ والـcallers في الملف. |
| `bucket_urls(name: str)` | 93 | (provider, url) for one bucket name across all providers/regions. |
| `classify(status: int, body: str)` | 98 | 200-listing / private / absent — explicit S3/GCS/Azure signals. |
| `_get(url: str)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `run.fetch(job: tuple[str, str, str])` | 152 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/config_surface.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_headers_for(project: Project, host: str, scheme: str)` | 48 | The first stored session usable for this exact host (never cross-host). |
| `_base_for(project: Project, host: str)` | 60 | The project's own origin when it matches this host, else http://host. |
| `_request(url: str, headers: dict[str, str], method: str='GET')` | 74 | (status, lower-case headers, body, failure). failure is '' on a reply. |
| `_finding(host: str, path: str, kind: str, value: str, extra: dict)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `_methods(header_value: str)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 107 | Per-route method/framing evidence plus host policy files. Never raises. |
| `_policy_files(project: Project, host: str, base: str, headers: dict[str, str], started: float)` | 190 | Robots and cross-domain policy disclosure, one GET per file. |

## app/collectors/crawler.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_page_budget(seed_count: int)` | 36 | Page cap that never silently drops explicitly named operator seeds. |
| `_pair(url, project)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `_external(engine, host, project, workdir, proxy=None)` | 60 | Require installed-tool scope/redirect flags; never silently use unsafe defaults. |
| `_fetch_text(url, auth=True, _hop: int=0, _info: dict | None=None)` | 171 | Fetch one page. ``auth=False`` NEVER attaches cookies, even when the |
| `_fetch_page(url, auth=True)` | 252 | Return (body, page) where page carries status and the final URL. |
| `_python(host, project, auth=True)` | 263 | Breadth-first crawl including sitemap locs; depth 2, pages 40, 5 req/s. |
| `merge_results(results)` | 356 | Map (host,URL) to all discovery sources; retain legacy path-only input, before persistence or UI events. |
| `run(project: Project, workdir: Path, on_item=None)` | 365 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/dns_enum.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_via_dnsx(hosts: list[str], workdir: Path)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_via_python(hosts: list[str])` | 47 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 66 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/dns_recon.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_prior_a_records(db_path: Path)` | 32 | Hostname -> A IPs from dns_enum's persisted findings (kind=dns_record). |
| `_is_ip(value: str)` | 59 | True for a bare IPv4/IPv6 literal (no DNS name to resolve). |
| `_nameservers(root: str)` | 68 | NS hostnames for root: dnsx -ns first, dnspython fallback. |
| `_try_axfr(ns_host: str, zone: str)` | 95 | Zone names from one nameserver, or None (refused/unreachable/error). |
| `check_axfr(project: Project, root: str)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `asn_info(ip: str)` | 132 | ASN/org/prefix for one IP: asnmap first, else free BGPView JSON API. |
| `ptr_sweep(ip: str, cap: int=PTR_CAP_PER_RANGE)` | 163 | /24 PTR sweep around one seen IP (bounded). Returns [(ip, ptr)]. |
| `ptr_sweep.one(addr: str)` | 175 | راجع التنفيذ والـcallers في الملف. |
| `_rrsets(host: str, rdtype: str)` | 189 | dnsx flag per type if present, else dnspython. [] on any failure. |
| `_is_related(ptr: str, root: str, host: str)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 216 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/favicon_cms.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `favicon_hash(content: bytes)` | 65 | Shodan-style hash. Raises ImportError without mmh3, ValueError if empty. |
| `_get(url: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `detect_cms(body: str, code: int, probe_200s: list[str])` | 88 | Pure signature match (unit-testable). Returns [(product, version?)]. |
| `run(project: Project, workdir: Path)` | 104 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/form_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_get(url, auth=None)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `_auth_for(project, host, scheme)` | 42 | Session headers for THIS scheme — never a fixed "https" guess. |
| `_get_any(url, project=None, auth=None)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `_attrs(text)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `_forms(html, base)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `_probe(url, param, project)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 118 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/gateway.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `MeteredGateway.__init__(self, project_dir: Path, scope_lines, workdir: Path, budget=None, max_exchanges: int=DEFAULT_MAX_EXCHANGES, max_bytes: int=DEFAULT_MAX_BYTES, max_seconds: float=DEFAULT_MAX_SECONDS, context: dict | None=None)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `MeteredGateway.start(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `MeteredGateway.proxy_url(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `MeteredGateway.close(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `MeteredGateway.stats(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `MeteredGateway.in_scope(self, url: str)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `MeteredGateway.admit(self, kind: str)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `MeteredGateway.acquire(self, host: str, source: str)` | 145 | One budget permit, with bounded retry on SQLite write contention. |
| `MeteredGateway.release(self, token: str, **kwargs)` | 166 | راجع التنفيذ والـcallers في الملف. |
| `MeteredGateway.charge(self, count: int)` | 174 | راجع التنفيذ والـcallers في الملف. |
| `MeteredGateway.audit(self, **fields)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `_read_head(sock: socket.socket)` | 197 | Request head plus whatever body bytes arrived in the same recv. |
| `_authority(target: str)` | 222 | (host, port, url) for a CONNECT authority or absolute-form URL. |
| `_Handler.gw(self)` | 245 | راجع التنفيذ والـcallers في الملف. |
| `_Handler.handle(self)` | 248 | راجع التنفيذ والـcallers في الملف. |
| `_Handler._tunnel(self, target: str)` | 268 | راجع التنفيذ والـcallers في الملف. |
| `_Handler._forward(self, method: str, target: str, version: str, headers: list[tuple[str, str]], initial: bytes=b'')` | 314 | راجع التنفيذ والـcallers في الملف. |
| `_Handler._pump(self, client: socket.socket, upstream: socket.socket)` | 393 | راجع التنفيذ والـcallers في الملف. |
| `_Handler._deny(self, code: int, message: str)` | 421 | راجع التنفيذ والـcallers في الملف. |
| `_request_body(sock: socket.socket, headers: list[tuple[str, str]], initial: bytes=b'')` | 434 | The request body, length-delimited or chunked. |
| `_read_head_from(sock: socket.socket)` | 454 | Head plus whatever body bytes arrived in the same recv. |
| `_Buffered.__init__(self, sock: socket.socket, initial: bytes=b'')` | 482 | راجع التنفيذ والـcallers في الملف. |
| `_Buffered.read(self, size: int)` | 486 | راجع التنفيذ والـcallers في الملف. |
| `_Buffered.readline(self, limit: int=MAX_HEAD)` | 495 | راجع التنفيذ والـcallers في الملف. |
| `_read_body(sock: socket.socket, headers: list[tuple[str, str]], initial: bytes=b'')` | 506 | راجع التنفيذ والـcallers في الملف. |
| `start(project_dir: Path, workdir: Path, context: dict | None=None, **kwargs)` | 538 | Start a gateway for one crawl. Raises OSError when loopback is unavailable. |
| `metered(project_dir: Path, workdir: Path | None=None, context: dict | None=None, **kwargs)` | 548 | Start a gateway, declare it to the shell gate, close it after. |

## app/collectors/github_actions_audit.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_token()` | 72 | The SAME token as Phase 11's GitHub tiers — no second credential. |
| `_gato_cmd(repo: str)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `parse_gato_output(text: str)` | 81 | Tolerant parser (unit-testable): gato stdout -> risk dicts. |
| `_audit_repo(repo: str, token: str)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 147 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/github_recon.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_api_get(path: str, token: str)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `_repo_search(root: str, token: str)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `_code_search(root: str, token: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `parse_gitleaks_report(data: object)` | 89 | Pure parser (unit-testable): gitleaks JSON array -> hit dicts with |
| `_gitleaks_scan(root: str, repos: list[str], workdir: Path)` | 111 | Shallow-clone up to MAX_GITLEAKS_REPOS + gitleaks detect + noseyparker |
| `parse_noseyparker_report(data: object)` | 170 | Pure parser (unit-testable): noseyparker JSON report -> hit dicts. |
| `_noseyparker_scan(dest: Path, repo: str)` | 214 | Second leak-engine pass over an ALREADY-CLONED repo (never clones). |
| `parse_repo_item(item: dict, root: str)` | 265 | Pure constructor (unit-testable): repo hit -> Finding or None. |
| `run(project: Project, workdir: Path)` | 282 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/graphql_detect.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_post_json(url: str, payload: dict)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `_base_for(host: str)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `_alive_targets(project: Project)` | 62 | Probe alive hosts first; when liveness is still unknown (e.g. this |
| `run(project: Project, workdir: Path)` | 76 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/interactive_discovery.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_ctx()` | 184 | راجع التنفيذ والـcallers في الملف. |
| `_scan_id()` | 188 | راجع التنفيذ والـcallers في الملف. |
| `_safe_url(url: str)` | 196 | A URL with query values removed, never with their contents. |
| `_form_text(form: dict)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `_visible_fields(form: dict)` | 217 | راجع التنفيذ والـcallers في الملف. |
| `_progress_context(form: dict)` | 221 | Sanitised nearby markers; any non-empty signal fails closed. |
| `_form_decision(form: dict, page_url: str, origin: str)` | 239 | Fail-closed eligibility for one visible form. |
| `_eligible(form: dict, page_url: str, origin: str)` | 287 | راجع التنفيذ والـcallers في الملف. |
| `_select_one(forms: list[dict], page_url: str, origin: str)` | 291 | Return the first eligible form and a value-free skip ledger. |
| `_config(origin: str)` | 324 | راجع التنفيذ والـcallers في الملف. |
| `SubmissionTrace.__init__(self, origin: str)` | 356 | راجع التنفيذ والـcallers في الملف. |
| `SubmissionTrace.attach(self, page)` | 362 | راجع التنفيذ والـcallers في الملف. |
| `SubmissionTrace.arm(self)` | 366 | راجع التنفيذ والـcallers في الملف. |
| `SubmissionTrace.on_request(self, request)` | 370 | راجع التنفيذ والـcallers في الملف. |
| `SubmissionTrace.on_response(self, response)` | 386 | راجع التنفيذ والـcallers في الملف. |
| `SubmissionTrace.after_submit(self)` | 399 | راجع التنفيذ والـcallers في الملف. |
| `SubmissionTrace.summary(self)` | 406 | راجع التنفيذ والـcallers في الملف. |
| `OneShotSubmitGuard.__init__(self, config: Config)` | 417 | راجع التنفيذ والـcallers في الملف. |
| `OneShotSubmitGuard.arm(self, action: str)` | 422 | راجع التنفيذ والـcallers في الملف. |
| `OneShotSubmitGuard.route(self, route, request)` | 425 | راجع التنفيذ والـcallers في الملف. |
| `_fillable_fields(form: dict)` | 444 | Visible text controls only; a submit button is clicked, never filled. |
| `_value_for(field_row: dict)` | 460 | A generic value shaped for the control, never a target-specific one. |
| `_fill_and_submit(page, form: dict)` | 472 | راجع التنفيذ والـcallers في الملف. |
| `_persist(project: Project, scan_id: int | None, host: str, action: str, form: dict, observations: list[EndpointObservation])` | 482 | راجع التنفيذ والـcallers في الملف. |
| `_write_summary(workdir: Path | None, summary: dict)` | 556 | راجع التنفيذ والـcallers في الملف. |
| `_start_url(project: Project)` | 568 | راجع التنفيذ والـcallers في الملف. |
| `_session_name(project: Project, start_url: str)` | 580 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path | None=None)` | 600 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/js_analysis.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `sink_hits(body: str)` | 69 | sink name -> number of textual hits in one page or script. |
| `_is_noise(hostname: str)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `_same_root(candidate: str, root: str)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `_fetch(url: str, headers: dict[str, str] | None=None)` | 132 | Returns (final_url, lowercased headers, body head ≤ MAX_BYTES). |
| `_base_for(host: str, cache: dict[str, str | None], base_url: str='')` | 152 | Concrete origin for this host, or None when nothing answers. |
| `_katana_supported()` | 178 | Flags the installed katana actually supports, or None if absent. |
| `_via_katana(project: Project, root: str, bases: list[tuple[str, str]], proxy: str | None=None)` | 192 | katana -jc -kf -fx discovery per host; None when the tier is unavailable. |
| `_sourcemap_url(js_body: str, js_url: str)` | 249 | Matching .map URL from the trailer comment, else the sibling guess. |
| `_sourcemap_paths(map_body: str, map_url: str)` | 268 | Original (host, path) pairs from a source-map's `sources` array. |
| `_safe_relative(source: str)` | 300 | Traversal-safe relative store path for a reconstructed source, or None. |
| `reconstruct_sources(workdir: Path, host: str, map_url: str, map_body: str)` | 324 | Write a map's sourcesContent into the project store as evidence. |
| `run(project: Project, workdir: Path)` | 396 | راجع التنفيذ والـcallers في الملف. |
| `run.fetch(url: str)` | 403 | One JS/page fetch with the run's host-bound session attached. |
| `run.host_id(hostname: str)` | 417 | راجع التنفيذ والـcallers في الملف. |
| `run.emit_endpoint(target_host: str, url: str, via: str, ref: _jsparse.Ref | None=None)` | 430 | Phase 14.1: same-root JS references are ALSO endpoint discovery. |
| `run.record(source_host: str, ref: _jsparse.Ref)` | 470 | راجع التنفيذ والـcallers في الملف. |
| `run.handle_response(source_host: str, url: str, headers: dict, body: str)` | 498 | راجع التنفيذ والـcallers في الملف. |
| `run.record_sinks(serving_host: str, url: str, body: str, inline: bool)` | 623 | One finding per (url, sink); inventory only, never a suggestion. |

## app/collectors/live_hosts.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_cache_headers(headers)` | 32 | Case-insensitive subset of CACHE_SIGNAL_HEADERS with non-empty values. |
| `_shared_cache_evidence(found: dict[str, str])` | 54 | True only for evidence a SHARED cache could store this response. |
| `has_cache_signal(raw_json)` | 76 | True when this live_host row recorded evidence of a shared cache. |
| `_via_httpx(hosts: list[str], workdir: Path, proxy: str | None=None, base_url: str='')` | 92 | Live-host probe through the metered gateway. |
| `_fetch(url: str)` | 180 | Returns (status, server_header, title, cache_headers). |
| `_via_python(hosts: list[str], base_url: str='')` | 197 | Fallback probe that honours a non-default project port. |
| `run(project: Project, workdir: Path)` | 261 | راجع التنفيذ والـcallers في الملف. |
| `run._scoped_target(host: str)` | 277 | Use the concrete origin when this host is the project's origin. |
| `run._in_scope(host: str)` | 293 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/mail_hygiene.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_txt_all(name: str)` | 43 | All TXT strings for name (dnspython). [] on absent records; transient errors fail the collector. |
| `grade_spf(records: list[str])` | 67 | (verdict, detail). verdict in {missing, weak, strong}. |
| `grade_dmarc(records: list[str])` | 81 | (verdict, detail). verdict in {missing, gap, healthy}. |
| `run(project: Project, workdir: Path)` | 95 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/menu_routes.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_MenuParser.__init__(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `_MenuParser.handle_starttag(self, tag, attrs)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `_MenuParser.handle_endtag(self, tag)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `parse_menus(body: str)` | 117 | (selects, hidden inputs). Never raises on malformed markup. |
| `body_routes(body: str, base_url: str)` | 130 | Same-origin routes a rendered page names for itself. |
| `_headers(project, host: str, scheme: str)` | 164 | The first stored session usable for this exact host (never cross-host). |
| `_request(url: str, headers: dict[str, str], data: bytes | None=None)` | 176 | (status, body, final_url, failure). failure is '' when a reply arrived. |
| `_record(host: str, route: str, *, action: str, select: str, value: str, code: int, source: str)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `_discover_menus(project: Project, inventory: list[dict], lines: list[str], started: float)` | 209 | Fetch eligible form pages and collect their menus before sending a POST. |
| `run(project: Project, workdir: Path)` | 273 | Enumerate menu routes; returns endpoint findings, never raises. |

## app/collectors/nuclei_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_opt(project: Project, key: str)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `_rate_limit(project: Project)` | 55 | Per-project nuclei -rl (meta nuclei_rate), else the conservative default. |
| `_dast_flags()` | 66 | Pick the DAST flag the INSTALLED nuclei actually supports. |
| `_dast_flags_from_help(help_text: str)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `_chrome_available()` | 89 | راجع التنفيذ والـcallers في الملف. |
| `_parse_lines(text: str)` | 102 | Tolerate JSON-lines (-jsonl) and a single JSON array (-json). |
| `_wave_cmd(targets_file: Path, out_file: Path, severities: str, extra: list[str], rate: int, legacy_json: bool=False)` | 127 | One builder for both output modes so -rl can never be dropped by a retry. |
| `_run_wave(targets_file: Path, out_file: Path, severities: str, extra: list[str], rate: int=NUCLEI_DEFAULT_RL)` | 137 | One severity wave. Returns parsed hits (possibly partial on timeout). |
| `_to_findings(hits: list[dict])` | 162 | راجع التنفيذ والـcallers في الملف. |
| `_persist_wave1(project: Project, scan_id: int, hits: list[dict])` | 193 | Persist critical/high hits IMMEDIATELY so a wave-2 crash or timeout |
| `run(project: Project, workdir: Path)` | 212 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/osint_dorks.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `google_link(query: str)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 59 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/osint_emails.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_clean(candidates: list[str])` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_rdap_emails(root: str)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `_rdap_emails.walk(node)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `_fetch_text(url: str)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `_theharvester(root: str, workdir: Path)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 124 | راجع التنفيذ والـcallers في الملف. |
| `run.add(email: str, source: str)` | 134 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/osint_metadata.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_download(url: str, dest: Path)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_exiftool(path: Path)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `_pypdf_meta(path: Path)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `_gps(meta: dict)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `_interesting(meta: dict)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 97 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/param_discovery.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_probe_priority(path: str)` | 85 | Lower sorts first. Dynamic, parameter-bearing routes outrank assets. |
| `_param_names()` | 100 | راجع التنفيذ والـcallers في الملف. |
| `_get(url: str)` | 110 | (status, body, failure) — the third element is why there was no body. |
| `_arjun(url: str, workdir: Path, tag: str, timeout: float=600)` | 139 | Returns confirmed param names, None if arjun unusable here. |
| `_arjun.walk(node)` | 174 | راجع التنفيذ والـcallers في الملف. |
| `declared_form(base: str, path: str, limit: int=12)` | 201 | (field names, control pairs) the page declares for its own form. |
| `declared_names(base: str, path: str, limit: int=12)` | 246 | The page's declared field names (see declared_form for the controls). |
| `_miner(base: str, path: str, names: list[str], budget: list[int], lock: threading.Lock, stop_at: float | None=None, extra: tuple[tuple[str, str], ...]=())` | 251 | Bounded parallel reflection miner. budget[0] caps probes for THIS host. |
| `_miner.one(name: str)` | 267 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 303 | راجع التنفيذ والـcallers في الملف. |
| `run.base_for(host: str)` | 366 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/passive_http_checks.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_fetch(url: str)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_first_ok(host: str)` | 47 | (url, response) for https then http; the response stays open for reading. |
| `_set_cookies(response)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `_fetch_any(host: str, path: str='/')` | 67 | Try https then http. Returns (url, response, errors-by-scheme). |
| `_cookie_flaws(response)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 95 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/port_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_full_range()` | 43 | راجع التنفيذ والـcallers في الملف. |
| `_vuln_scripts()` | 48 | راجع التنفيذ والـcallers في الملف. |
| `_targets(project: Project)` | 53 | Alive hosts first (a dead host's filtered ports just burn timeouts). |
| `_declared_ports(project: Project, host: str)` | 67 | Explicit ports the project authorizes for this host. |
| `_naabu(hosts: list[str], workdir: Path)` | 110 | Returns {host: [ports]} or None if naabu is missing. |
| `_nmap_versions(host: str, ports: list[int])` | 146 | nmap -sV over known-open ports. Returns [(port, service, version, script_evidence)]. |
| `_connect_scan(host: str, ports)` | 183 | راجع التنفيذ والـcallers في الملف. |
| `_connect_scan.probe(port: int)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `_stdlib_scan(host: str, extra_ports=())` | 205 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 209 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/post_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `allowlist(project)` | 41 | settings.json is canonical; env stays a one-off override. |
| `_attrs(text: str)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `_auth(project, host: str, scheme: str)` | 60 | Session headers for this candidate scheme (never a fixed https). |
| `_open(url: str, data: bytes | None, project)` | 72 | Try the URL's scheme, then the other one: an expired certificate must |
| `_open_once(url: str, data: bytes | None, auth: dict[str, str] | None)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 102 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/saas_tool_detect.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_get(url: str)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `detect_tool(body: str, headers: dict[str, str], code: int, tool: str)` | 109 | Pure matcher (unit-testable): (matched, version?). |
| `run(project: Project, workdir: Path)` | 132 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/screenshot.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_shot_flags(url: str, dest: Path)` | 33 | Pick gowitness single-shot flags by probing --help (v1 vs v2 CLI). |
| `run(project: Project, workdir: Path)` | 44 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/subdomain_enum.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_deep_enabled()` | 36 | راجع التنفيذ والـcallers في الملف. |
| `_resolve_ips(name: str)` | 40 | A records for one name. None = transient failure (unknown, keep the |
| `_wildcard_ips(root: str)` | 67 | IPs of a certainly-nonexistent label. Non-empty = wildcard DNS; |
| `_via_subfinder(root: str, workdir: Path, on_item=None)` | 81 | None = binary missing (caller falls back). [] = ran, found nothing. |
| `_via_subfinder._line(line: str)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `_via_crtsh(root: str)` | 108 | Free passive fallback — Certificate Transparency, no key, no cost. |
| `_via_alterx(names: list[str], workdir: Path)` | 132 | Permutation candidates via alterx. None = absent/unusable (skip tier). |
| `_via_gotator(names: list[str], workdir: Path)` | 150 | Permutation candidates via gotator + built-in seed list. |
| `_resolve_candidates(candidates: list[str], root: str, via: str)` | 171 | Keep only candidates that actually resolve (resolution IS the check). |
| `run(project: Project, workdir: Path, on_item=None)` | 204 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/takeover_check.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `match_fingerprint(cname: str)` | 45 | Pure lookup (unit-testable): CNAME -> (provider, markers) or None. |
| `resolve_cname(host: str)` | 54 | CNAME target or None (no CNAME / NXDOMAIN / timeout). Never raises. |
| `service_gone(cname: str, markers: list[str])` | 71 | Verify the claim is dangling: NXDOMAIN on the target, or the |
| `run(project: Project, workdir: Path)` | 101 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/tech_fingerprint.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_via_httpx_td(targets: list[str], workdir: Path, proxy: str | None=None)` | 61 | httpx -td technology detection. None = binary missing (caller keeps |
| `_probe(host: str, base_url: str='')` | 120 | Returns (headers dict, body head). Raises OSError/ValueError on fail. |
| `_version_header_findings(host: str, headers: dict[str, str])` | 153 | G-18: ASP.NET states its version in its OWN headers. |
| `run(project: Project, workdir: Path)` | 177 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/unauth_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_opener(req, timeout=unauth_access.TIMEOUT)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 27 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/waf_detect.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_via_wafw00f(host: str)` | 37 | WAF name, 'no-waf', or None if binary missing. |
| `_via_python(host: str)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 75 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/wayback_urls.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_same_root(host: str, root: str)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_same_origin(url: str, project: Project)` | 37 | True when an archived URL belongs to the project's declared origin. |
| `_same_origin.port(parts)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `split_url(url: str)` | 62 | Absolute URL -> (host, path) or None when unusable. |
| `_via_waymore(host: str, workdir: Path)` | 76 | Wayback+OTX+CommonCrawl. None = missing/failed (fall through). |
| `_via_waybackurls(host: str)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `_via_cdx(host: str)` | 106 | Direct CDX API (stdlib). [] on any failure — the always-works tier. |
| `run(project: Project, workdir: Path)` | 127 | راجع التنفيذ والـcallers في الملف. |

## app/config.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/crawl_modes.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `is_destructive(url: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `_header_items(headers)` | 118 | Every (name, value) pair INCLUDING repeats, as sent. |
| `_set_cookie_values(headers)` | 137 | Every Set-Cookie value from a response header object. |
| `cookie_facts(set_cookie_headers)` | 155 | Name + security attributes of each Set-Cookie. VALUES ARE NEVER READ. |
| `_FieldlessPostForms.__init__(self, url: str)` | 211 | راجع التنفيذ والـcallers في الملف. |
| `_FieldlessPostForms.handle_starttag(self, tag, attrs)` | 217 | راجع التنفيذ والـcallers في الملف. |
| `_FieldlessPostForms.handle_endtag(self, tag)` | 239 | راجع التنفيذ والـcallers في الملف. |
| `_FieldlessPostForms._close(self)` | 243 | راجع التنفيذ والـcallers في الملف. |
| `post_actions(body: bytes, url: str)` | 256 | POST forms that submit no data — the generate/rotate/revoke shape. |
| `script_refs(body: bytes, url: str, limit: int=10)` | 278 | Absolute same-origin paths a script calls, resolved against its own URL. |
| `_targets(url: str)` | 313 | (host, path) for one absolute URL, never including the query string. |
| `_login_like(url: str)` | 323 | راجع التنفيذ والـcallers في الملف. |
| `_title(body: bytes)` | 327 | راجع التنفيذ والـcallers في الملف. |
| `robots_directives(body: bytes, url: str, limit: int=20)` | 347 | Disallow/Allow paths declared by a robots.txt, capped. |
| `body_stats(body: bytes, limit: int=200000)` | 376 | Counts only: line structure, not text. Safe to store with a capture. |
| `_https_twin(url: str, project)` | 390 | The https twin of an http URL, only when the scope allows the twin. |
| `_https_fallback(url: str, project)` | 417 | The http twin of an https URL, only when the scope allows that twin. |
| `_luhn(value: str)` | 448 | راجع التنفيذ والـcallers في الملف. |
| `detect_pii(body, limit: int=5)` | 462 | Labeled PII in a response body, masked — never a bare digit run. |
| `_directory_listing(body: bytes, content_type: str='')` | 503 | True when the response is a served HTML index, not a page about one. |
| `capture(url: str, *, auth: bool, project, session: dict | None=None, max_body: int=MAX_BODY)` | 523 | One bounded first-hop GET; returns the observed evidence, never raises |
| `_json_keys(body: bytes, content_type: str, limit: int=20)` | 694 | Top-level field names of a small JSON response; values are never read. |
| `classify(anon: dict | None, auth: dict | None)` | 715 | Deterministic label for one route's two observations. |
| `compare_urls(project, urls: list[str], *, session: dict | None=None, cap: int=MAX_PATHS_PER_HOST, max_body: int=MAX_BODY)` | 759 | Observe each URL anonymously and (when a session is bound) authenticated. |
| `summary(rows: list[dict])` | 791 | Counts by classification, plus WHY the failed rows failed. |
| `record(project, scan_id: int | None, rows: list[dict], workdir: Path | None=None)` | 820 | Persist the comparison rows, and mirror them into the run directory. |
| `endpoint_evidence(row: dict)` | 853 | The block attached to an endpoint finding's raw_json. |
| `endpoint_evidence.side(entry)` | 859 | راجع التنفيذ والـcallers في الملف. |
| `_attach(project, scan_id: int, rows: list[dict])` | 882 | Merge the observation into each route's endpoint finding. |
| `_attach.bare(host: str)` | 892 | راجع التنفيذ والـcallers في الملف. |
| `_advertised_urls(project, host: str, rows: list[dict], lines: list[str], seen_urls: set[str], cap: int=10)` | 946 | Same-origin routes the target itself ADVERTISED in the responses above. |
| `_record_advertised(project, scan_id: int | None, rows: list[dict])` | 997 | Make the advertised routes first-class: endpoint row + endpoint finding. |
| `run(project, workdir: Path, on_item=None)` | 1040 | Collector entry point: observe every known route in both modes. |
| `_is_page(path: str)` | 1103 | True for an application route rather than a downloadable file. |
| `urls_for_host(project, host: str, extra: list[str] | None=None, cap: int=MAX_PATHS_PER_HOST)` | 1107 | The host's already-persisted endpoints plus this run's discovered ones. |

## app/credentials.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `path(project)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `save(project, username: str, password: str, login_url: str | None=None)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `load(project)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `delete(project)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `redact(text: str, *secrets: str)` | 64 | راجع التنفيذ والـcallers في الملف. |

## app/db.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `on_shared_mount(path)` | 27 | True when ``path`` lives on a network/VM share (SQLite read-only). |
| `_local_root()` | 47 | راجع التنفيذ والـcallers في الملف. |
| `local_state_root()` | 54 | Local directory for runtime state that must not live on a share. |
| `db_path_for(project_dir, name: str | None=None)` | 66 | The DB a project should actually write to. |
| `project_db_exists(project_dir)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `ensure_scan_checkpoints_started(db_path: Path)` | 384 | Guarded ALTER for pre-Phase-10 project DBs (same pattern as the |
| `now_iso()` | 408 | راجع التنفيذ والـcallers في الملف. |
| `_enable_wal(conn: sqlite3.Connection)` | 419 | Readers must not block writers (G-40). |
| `_repair_permissions(db_path: Path)` | 445 | Give the SQLite files owner-write once. True when something changed. |
| `probe_write(db_path: Path)` | 459 | Fail early when the project DB cannot be written. |
| `get_conn(db_path: Path)` | 496 | راجع التنفيذ والـcallers في الملف. |
| `init_project_db(db_path: Path)` | 505 | راجع التنفيذ والـcallers في الملف. |
| `ensure_active_web_schema(db_path: Path)` | 522 | Create the per-check history table in project DBs made before it. |
| `add_active_web_run(db_path: Path, *, check_id: str, status: str, safe_default: bool=False, findings: int=0, requests: int=0, detail: str='', scan_id: int | None=None, source: str='scan', checked_at: str | None=None)` | 551 | Append one check outcome.  Never stores a body, token or credential. |
| `list_active_web_runs(db_path: Path, limit: int=100, check_id: str | None=None, scan_id: int | None=None)` | 573 | Newest per-check history, bounded and read-only. |
| `ensure_object_ids_schema(db_path: Path)` | 607 | Create the identifier table and migrate the pre-scan-scoped form. |
| `add_object_id(db_path: Path, *, session: str, route: str, url: str, field: str, value: str, host: str='', object_type: str='', source: str='body', scan_id: int | None=None, endpoint_id: int | None=None)` | 677 | Insert one extracted identifier; duplicates in one scan are ignored. |
| `list_object_ids(db_path: Path, *, session: str | None=None, scan_id: int | None=None, route: str | None=None, limit: int=200)` | 706 | Newest stored identifiers, filtered and bounded (read-only). |
| `ensure_onboarding_schema(db_path: Path)` | 738 | Create the once-per-action/session gate table in older project DBs. |
| `claim_onboarding_action(db_path: Path, *, name: str, session: str)` | 765 | Reserve the single attempt before it is sent; False if already claimed. |
| `get_onboarding_action(db_path: Path, *, name: str, session: str)` | 781 | راجع التنفيذ والـcallers في الملف. |
| `finish_onboarding_action(db_path: Path, *, name: str, session: str, status: str, post_status: int | None=None, verify_status: int | None=None, detail: str='')` | 796 | راجع التنفيذ والـcallers في الملف. |
| `list_get_endpoints(db_path: Path, limit: int=1000)` | 813 | GET-capable endpoints with their host, for read-only replay stages. |
| `set_meta(db_path: Path, key: str, value: str)` | 830 | راجع التنفيذ والـcallers في الملف. |
| `ensure_scan_owner_columns(db_path: Path)` | 843 | Guarded ALTER for project DBs created before scan ownership existed. |
| `create_scan(db_path: Path)` | 867 | راجع التنفيذ والـcallers في الملف. |
| `set_scan_owner(db_path: Path, scan_id: int, pid: int)` | 892 | Claim a scan row for this process (also used when resuming one). |
| `touch_scan_heartbeat(db_path: Path, scan_id: int)` | 910 | Prove the owning process is still working on this scan. |
| `scan_liveness(db_path: Path, scan_id: int)` | 921 | (status, owner_pid, heartbeat_at, started_at) for the reconcile check. |
| `finish_scan(db_path: Path, scan_id: int, status: str)` | 934 | راجع التنفيذ والـcallers في الملف. |
| `upsert_host(db_path: Path, hostname: str, parent_domain: str, scan_id: int, is_root: bool=False, status: str | None=None)` | 946 | راجع التنفيذ والـcallers في الملف. |
| `set_host_status(db_path: Path, hostname: str, status: str, scan_id: int)` | 988 | راجع التنفيذ والـcallers في الملف. |
| `list_hostnames(db_path: Path)` | 1000 | راجع التنفيذ والـcallers في الملف. |
| `add_endpoint(db_path: Path, host_id: int, path: str, scan_id: int, source: str | None=None, method: str | None=None, url: str | None=None, service_id: int | None=None)` | 1014 | راجع التنفيذ والـcallers في الملف. |
| `add_tech(db_path: Path, host_id: int, software_name: str, version: str | None, source: str | None, service_id: int | None=None)` | 1021 | راجع التنفيذ والـcallers في الملف. |
| `add_finding(db_path: Path, scan_id: int, host_id: int, endpoint_id: int | None, category: str, kind: str, value: str, raw_json: str | None, service_id: int | None=None)` | 1042 | راجع التنفيذ والـcallers في الملف. |
| `failure_marker_path(db_path: Path, scan_id: int)` | 1101 | Sidecar next to the DB: `<project>/scan-<id>.failed.json`. |
| `write_failure_marker(db_path: Path, scan_id: int, reason: str)` | 1106 | Record a failure outside SQLite, so a locked/read-only DB still shows it. |
| `read_failure_marker(db_path: Path, scan_id: int)` | 1121 | راجع التنفيذ والـcallers في الملف. |
| `clear_failure_marker(db_path: Path, scan_id: int)` | 1131 | Drop the marker for `scan_id`; True when one was removed. |
| `project_index_row(db_path: Path)` | 1147 | Everything the projects index shows, from one connection. |
| `count_table(db_path: Path, table: str)` | 1184 | راجع التنفيذ والـcallers في الملف. |
| `tech_rows_for_test(db_path: Path)` | 1198 | Small helper used by manual verification, not by scans. |
| `get_scan_findings(db_path: Path, scan_id: int)` | 1211 | All findings of one scan, with hostname + endpoint path joined in. |
| `add_match(db_path: Path, finding_id: int, playbook_id: str, status: str, result: str | None=None, approved_by: str | None=None)` | 1250 | راجع التنفيذ والـcallers في الملف. |
| `match_for_endpoint_input(db_path: Path, endpoint_id: int, playbook_id: str, param: str='')` | 1275 | The existing match for one (endpoint, playbook, parameter) triple. |
| `get_suggestions_for_scan(db_path: Path, scan_id: int)` | 1307 | Suggested matches of one scan, for CLI/terminal display (Phase 2). |
| `get_meta(db_path: Path, key: str)` | 1327 | راجع التنفيذ والـcallers في الملف. |
| `endpoint_findings(db_path: Path, scan_id: int)` | 1338 | Endpoint findings of one scan with their resolved path (for enrichment). |
| `set_finding_raw(db_path: Path, finding_id: int, raw_json: str)` | 1354 | Replace one finding's raw_json (response evidence enrichment). |
| `replace_crawl_modes(db_path: Path, scan_id: int, host: str, rows: list[dict])` | 1365 | Persist one scan+host's dual-mode comparison (idempotent per host). |
| `list_crawl_modes(db_path: Path, scan_id: int | None=None)` | 1390 | Dual-mode comparison rows, newest scan first; parsed anon/auth blobs. |
| `list_scans(db_path: Path, limit: int=50)` | 1414 | راجع التنفيذ والـcallers في الملف. |
| `get_scan(db_path: Path, scan_id: int)` | 1426 | راجع التنفيذ والـcallers في الملف. |
| `get_finding(db_path: Path, finding_id: int)` | 1438 | راجع التنفيذ والـcallers في الملف. |
| `finding_subject(db_path: Path, finding_id: int)` | 1454 | Scope ids for a finding: where a confirmed result must be recorded. |
| `query_findings(db_path: Path, category: str | None=None, kind: str | None=None, scan_id: int | None=None, q: str | None=None, limit: int=500)` | 1471 | راجع التنفيذ والـcallers في الملف. |
| `get_endpoint(db_path: Path, endpoint_id: int)` | 1507 | One endpoint with the host and resolved service origin. |
| `queue_endpoint_capture(db_path: Path, endpoint_id: int, scan_id: int | None, host: str, path: str, url: str, ttl_seconds: float | None=None, force_unauth: bool=False)` | 1522 | Reserve a capture for this endpoint; False when one is already current. |
| `finish_endpoint_capture(db_path: Path, endpoint_id: int, status: str, classification: str | None=None, anon: dict | None=None, auth: dict | None=None, error: str | None=None)` | 1596 | راجع التنفيذ والـcallers في الملف. |
| `endpoint_captures(db_path: Path, endpoint_ids: list[int])` | 1615 | endpoint_id -> stored capture row (JSON columns kept as text). |
| `list_endpoints_by_path(db_path: Path, match: str='', limit: int=25)` | 1635 | Endpoints whose path contains ``match``, oldest ids first. |
| `capture_rows(db_path: Path, path_like: str='', limit: int=50)` | 1654 | Read-only view of endpoint captures, newest ids first. |
| `_ensure_input_tables(conn)` | 1683 | راجع التنفيذ والـcallers في الملف. |
| `replace_endpoint_inputs(db_path: Path, endpoint_id: int, observations: dict[str, dict | None])` | 1707 | Persist the union of forms/params seen in anon and auth modes. |
| `finding_for_endpoint(db_path: Path, endpoint_id: int, scan_id: int | None=None)` | 1769 | The endpoint finding of one scan (latest when scan_id is None). |
| `list_endpoint_inventory(db_path: Path, scan_id: int | None=None)` | 1788 | EVERY discovered endpoint with modes, forms, params and matches. |
| `list_endpoint_capture_candidates(db_path: Path, scan_id: int | None=None, limit: int | None=None, unauth_only: bool=False)` | 1941 | Backfill worklist, oldest first. |
| `list_endpoints_for_host(db_path: Path, hostname: str)` | 1980 | راجع التنفيذ والـcallers في الملف. |
| `list_endpoints_for_scan(db_path: Path, scan_id: int)` | 1994 | Endpoints first seen in one scan (for the live-scan tabs). |
| `list_matches(db_path: Path, status: str | None=None, limit: int | None=500)` | 2009 | راجع التنفيذ والـcallers في الملف. |
| `get_match(db_path: Path, match_id: int)` | 2035 | راجع التنفيذ والـcallers في الملف. |
| `set_match_approved(db_path: Path, match_id: int, approved_by: str)` | 2055 | راجع التنفيذ والـcallers في الملف. |
| `set_match_rejected(db_path: Path, match_id: int, approved_by: str)` | 2068 | راجع التنفيذ والـcallers في الملف. |
| `purge_suggested_matches(db_path: Path, playbook_ids, note: str='stale force-list noise')` | 2081 | Reject pending suggestions for the named playbooks, preserving history. |
| `reject_suggested_matches(db_path: Path, reasons: dict, approved_by: str='dedupe')` | 2107 | Reject named pending suggestions, one note each (history kept). |
| `set_match_executed(db_path: Path, match_id: int, result: str)` | 2132 | راجع التنفيذ والـcallers في الملف. |
| `approved_playbook_kinds(db_path: Path)` | 2144 | A-23 force-list: (playbook_id, finding kind) pairs this project has |
| `append_match_note(db_path: Path, match_id: int, note: str)` | 2160 | Append to result WITHOUT changing status — for blocked (never-ran) checks. |
| `_ensure_skill_tables(db_path: Path)` | 2178 | New tables (IF NOT EXISTS via SCHEMA on init) + guarded ALTER for the |
| `bump_playbook_stat(db_path: Path, playbook_id: str, tech_key: str, field: str)` | 2215 | Increment one counter (only on real transitions — never on render). |
| `get_playbook_stats(db_path: Path, playbook_id: str)` | 2235 | tech_key -> {suggested, executed, confirmed, rejected} for one playbook. |
| `get_all_playbook_stats(db_path: Path)` | 2248 | One query for the matcher: (playbook_id, tech_key) -> counts. |
| `add_playbook_experience(db_path: Path, playbook_id: str, tech: str, marker: str)` | 2264 | Fingerprint from a CONFIRMED check (marker already redacted + capped). |
| `set_match_tech_snapshot(db_path: Path, match_id: int, snapshot: str, service_id=None)` | 2287 | راجع التنفيذ والـcallers في الملف. |
| `prior_executions(db_path: Path, hostname: str, playbook_id: str, service_id=None)` | 2298 | Executed rows for one host×playbook (verdict lives in the audit text). |
| `match_exists(db_path: Path, finding_id: int, playbook_id: str)` | 2314 | True when a match row already exists (keeps suggested++ idempotent). |
| `_ensure_fuzz_columns(db_path: Path)` | 2344 | Guarded ALTERs for pre-Phase-12 fuzz tables (same pattern as |
| `_ensure_presets(db_path: Path)` | 2380 | راجع التنفيذ والـcallers في الملف. |
| `create_preset(db_path: Path, name: str, target_template: str, mode: str, lists1: list[str], lists2: list[str] | None, rate: int, recursion_depth: int=2, content_check: str | None=None, options: dict | None=None)` | 2389 | راجع التنفيذ والـcallers في الملف. |
| `list_presets(db_path: Path)` | 2432 | راجع التنفيذ والـcallers في الملف. |
| `get_preset(db_path: Path, preset_id: int)` | 2442 | راجع التنفيذ والـcallers في الملف. |
| `delete_preset(db_path: Path, preset_id: int)` | 2453 | راجع التنفيذ والـcallers في الملف. |
| `tech_for_host(db_path: Path, hostname: str)` | 2464 | Tech rows of one host — checks cross-reference these (e.g. OpenSSL). |
| `current_scan_id(db_path: Path)` | 2481 | راجع التنفيذ والـcallers في الملف. |
| `list_endpoints(db_path: Path, limit: int=300)` | 2494 | راجع التنفيذ والـcallers في الملف. |
| `upsert_unconfirmed_host(db_path: Path, hostname: str, scan_id: int | None)` | 2508 | Hard Rule 6: off-domain references become 'unknown' hosts, never silent. |
| `add_relationship(db_path: Path, source_host_id: int, target_host_id: int | None, kind: str, evidence: str | None, scan_id: int | None, source_service_id: int | None=None, target_service_id: int | None=None)` | 2531 | Persist a service-attributed edge without guessing legacy identities. |
| `list_relationships(db_path: Path)` | 2563 | راجع التنفيذ والـcallers في الملف. |
| `host_finding_summary(db_path: Path)` | 2580 | One row per host: status + finding count per WSTG category (for graph). |
| `create_fuzz_job(db_path: Path, target: str, mode: str, keyword1: str, keyword2: str | None, lists_1: list[str], lists_2: list[str] | None, rate: int, approved_by: str, recursion_depth: int=2, content_check: str | None=None, options: dict | None=None)` | 2605 | راجع التنفيذ والـcallers في الملف. |
| `get_fuzz_job(db_path: Path, job_id: int)` | 2634 | راجع التنفيذ والـcallers في الملف. |
| `list_fuzz_jobs(db_path: Path, limit: int=50)` | 2644 | راجع التنفيذ والـcallers في الملف. |
| `finish_fuzz_job(db_path: Path, job_id: int, status: str, engine: str, hits: int, suggestions: int)` | 2653 | راجع التنفيذ والـcallers في الملف. |
| `mark_checkpoint_done(db_path: Path, scan_id: int, collector_name: str)` | 2669 | راجع التنفيذ والـcallers في الملف. |
| `checkpoint_done(db_path: Path, scan_id: int)` | 2684 | راجع التنفيذ والـcallers في الملف. |
| `mark_checkpoint_started(db_path: Path, scan_id: int, collector_name: str)` | 2695 | Record started_at when a tier is submitted. Refreshes the timestamp on |
| `collector_duration_estimate(db_path: Path, collector_name: str)` | 2725 | Average seconds for one collector over the SAME project's last 5 |
| `mark_checkpoint_result(db_path: Path, scan_id: int, collector_name: str, status: str)` | 2750 | Record done/partial/failed without claiming incomplete collectors succeeded. |
| `ensure_lifecycle_schema(db_path: Path)` | 2762 | Idempotent CREATE for project DBs made before 17.10 (once per path). |
| `finding_detail_row(db_path: Path, finding_id: int)` | 2776 | One finding with its host/endpoint context (finding detail page). |
| `matches_for_finding(db_path: Path, finding_id: int)` | 2795 | راجع التنفيذ والـcallers في الملف. |
| `add_lifecycle_row(db_path: Path, finding_id: int, state: str, actor: str, note: str, evidence_ref: str | None)` | 2808 | Append one lifecycle event. Never updates or deletes prior rows. |
| `list_lifecycle(db_path: Path, finding_id: int)` | 2826 | راجع التنفيذ والـcallers في الملف. |
| `latest_lifecycle_states(db_path: Path)` | 2840 | {finding_id: newest state} — findings without history stay 'open'. |
| `add_retest(db_path: Path, finding_id: int, playbook_id: str, service_id: int | None, service_url: str | None, inputs_json: str, operator: str)` | 2855 | راجع التنفيذ والـcallers في الملف. |
| `get_retest(db_path: Path, retest_id: int)` | 2874 | راجع التنفيذ والـcallers في الملف. |
| `list_retests(db_path: Path, finding_id: int | None=None, limit: int=500)` | 2885 | راجع التنفيذ والـcallers في الملف. |
| `claim_retest_running(db_path: Path, retest_id: int)` | 2902 | planned -> running under one immediate transaction. False when the row |
| `finish_retest(db_path: Path, retest_id: int, status: str, result_json: str, service_url: str | None)` | 2918 | راجع التنفيذ والـcallers في الملف. |
| `save_assessment(db_path: Path, finding_id: int, fields: dict, updated_by: str)` | 2932 | Operator-authored report fields. Score is text (validated by caller). |
| `get_assessment(db_path: Path, finding_id: int)` | 2959 | راجع التنفيذ والـcallers في الملف. |
| `service_source(db_path: Path, service_id: int)` | 2971 | Resolved source of one service (scheme://host:port), None when the |
| `list_assessments(db_path: Path)` | 2988 | راجع التنفيذ والـcallers في الملف. |

## app/desync.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `plan(project, inputs)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `execute(project, inputs)` | 39 | راجع التنفيذ والـcallers في الملف. |

## app/detection_probes.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_c()` | 21 | راجع التنفيذ والـcallers في الملف. |
| `FormPage.__init__(self, body)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `FormPage.handle_starttag(self, tag, attrs)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `FormPage.handle_endtag(self, tag)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `cookie_headers(inputs)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `unavailable(code, headers, body, *, login_is_gate=True)` | 62 | A login/error/redirect response cannot prove a protected module negative. |
| `result(finding, verdict, summary, exchanges, evidence='')` | 82 | راجع التنفيذ والـcallers في الملف. |
| `get_page(finding, inputs, project, exchanges)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `_rate_limit_snapshot(headers)` | 106 | Names and numeric `remaining` from a login response, if advertised. |
| `command_marker(finding, inputs, project, cookie, reason)` | 126 | Three requests: control + two split echo markers, no shell/session/file. |
| `command_marker.send(value)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `check_lfi_canary(finding, inputs, project)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `check_stored_markup(finding, inputs, project)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `check_weak_session(finding, inputs, project)` | 244 | راجع التنفيذ والـcallers في الملف. |
| `identifier_verdict(values, now=None, scan_limit=_HASH_SCAN_LIMIT)` | 288 | (confirmed, reason, held_out) for six consecutive identifier samples. |
| `check_login_throttle(finding, inputs, project)` | 333 | راجع التنفيذ والـcallers في الملف. |
| `check_role_page(finding, inputs, project)` | 387 | راجع التنفيذ والـcallers في الملف. |
| `check_encoding_oracle(finding, inputs, project)` | 411 | راجع التنفيذ والـcallers في الملف. |

## app/diff.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_key(f: dict)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `diff_findings(previous: list[dict], latest: list[dict])` | 51 | Pure comparison. Returns {"new": [...], "changed": [...], "gone": [...]}, |
| `diff_scans(db_path: Path, scan_a: int, scan_b: int, record: bool=True)` | 67 | Diff two scans of one project; optionally log rows to scan_diffs. |
| `last_two_scans(db_path: Path)` | 99 | راجع التنفيذ والـcallers في الملف. |

## app/disambiguation/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/disambiguation/embed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Embedder.embed(self, texts: list[str])` | 53 | راجع التنفيذ والـcallers في الملف. |
| `_normalize(vec: list[float])` | 56 | راجع التنفيذ والـcallers في الملف. |
| `cosine(a: list[float], b: list[float])` | 61 | راجع التنفيذ والـcallers في الملف. |
| `LexicalEmbedder.__init__(self, dim: int=2048)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `LexicalEmbedder._features(self, text: str)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `LexicalEmbedder.embed(self, texts: list[str])` | 96 | راجع التنفيذ والـcallers في الملف. |
| `APIEmbedder.__init__(self, base: str, model: str, api_key: str='', timeout: int=30, cache_path: Path | None=None)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `APIEmbedder._key(self, text: str)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `APIEmbedder._load_cache(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `APIEmbedder._save_cache(self)` | 136 | راجع التنفيذ والـcallers في الملف. |
| `APIEmbedder._post(self, batch: list[str])` | 144 | راجع التنفيذ والـcallers في الملف. |
| `APIEmbedder.embed(self, texts: list[str])` | 175 | راجع التنفيذ والـcallers في الملف. |
| `from_env(allow_fallback: bool=True)` | 185 | Configured provider, or the lexical fallback, or None. |
| `lexical_from_env()` | 216 | The deterministic fallback, selected by `UDJAT_LEXICAL_EMBEDDER`. |
| `describe(embedder: Embedder | None)` | 234 | راجع التنفيذ والـcallers في الملف. |

## app/disambiguation/lexical_v3.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TfidfLexicalEmbedder.__init__(self, dim: int=2048, *, use_char: bool=True, bigram_weight: float=0.6, char_weight: float=0.3)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `TfidfLexicalEmbedder.fit(self, texts: list[str])` | 70 | Build document frequency from the corpus. Idempotent by design. |
| `TfidfLexicalEmbedder.idf(self, feature: str)` | 80 | Smoothed inverse document frequency of one feature. |
| `TfidfLexicalEmbedder.term_weight(self, term: str)` | 92 | IDF of a whole token, for tests and for explaining a decision. |
| `TfidfLexicalEmbedder._features(self, text: str)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `TfidfLexicalEmbedder.explain(self, text: str, limit: int=12)` | 109 | (feature, tf, tf*idf) for the heaviest features — the audit trail. |
| `TfidfLexicalEmbedder.embed(self, texts: list[str])` | 120 | راجع التنفيذ والـcallers في الملف. |

## app/disambiguation/parse.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Sections.as_dict(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `html_to_text(raw: str)` | 207 | راجع التنفيذ والـcallers في الملف. |
| `pdf_to_text(data: bytes)` | 224 | راجع التنفيذ والـcallers في الملف. |
| `_canonical_heading(line: str)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `_looks_like_heading(line: str)` | 254 | A heading the alias table does not know. It still ends a section. |
| `_is_noise(line: str)` | 262 | راجع التنفيذ والـcallers في الملف. |
| `_blocks(text: str)` | 266 | راجع التنفيذ والـcallers في الملف. |
| `_fence_kind(body: list[str], source: str | None)` | 294 | What a fenced/indented block is: payload, evidence, or an example. |
| `_looks_like_data(line: str)` | 320 | Inside a `Payload`/`Request` section, only data is payload. |
| `split(text: str)` | 340 | راجع التنفيذ والـcallers في الملف. |
| `split.close_fence()` | 346 | راجع التنفيذ والـcallers في الملف. |
| `parse_document(raw: str | bytes, fmt: str)` | 421 | راجع التنفيذ والـcallers في الملف. |
| `evidence_text(sections: Sections, limit: int=1200)` | 433 | Join evidence sentences, preserving source order, up to `limit` chars. |

## app/disambiguation/rerank.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Decision.as_dict(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `finding_text(finding: dict)` | 103 | A compact description of what was observed, for comparison with corpus |
| `finding_json_keys(finding: dict)` | 165 | The observation's JSON field names, as a set rather than as prose. |
| `Disambiguator.__init__(self, embedder, entries: list[CorpusEntry], *, delta: float=DEFAULT_DELTA, temperature: float=DEFAULT_TEMPERATURE, alpha: float=DEFAULT_ALPHA, beta: float=DEFAULT_BETA, min_entries: int=DEFAULT_MIN_ENTRIES, gamma: float=DEFAULT_GAMMA, neg_lambda: float=DEFAULT_NEG_LAMBDA, neg_threshold: float | None=DEFAULT_NEG_THRESHOLD, key_weight: float=DEFAULT_KEY_WEIGHT, key_vocab: set[str] | None=None)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `Disambiguator.negative_enabled(self)` | 222 | راجع التنفيذ والـcallers في الملف. |
| `Disambiguator.prepare(self)` | 225 | راجع التنفيذ والـcallers في الملف. |
| `Disambiguator._similarity(self, text_vec: list[float], playbook_id: str, low_text: str, keys: set[str])` | 274 | Every component of one candidate's score, kept separable. |
| `Disambiguator._matches(self, term: str, low_text: str)` | 314 | راجع التنفيذ والـcallers في الملف. |
| `Disambiguator.rerank(self, finding: dict, group: list)` | 321 | Reorder one finding's suggestions. |
| `rerank_all(findings: list[dict], suggestions: list, *, embedder=None, entries: list[CorpusEntry] | None=None, **kwargs)` | 421 | Apply the layer to a whole `match_all` result. |

## app/disambiguation/schema.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CorpusEntry._id_is_slug(cls, value: str)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `CorpusEntry._cwe_shape(cls, value: str | None)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `CorpusEntry._url_absolute(cls, value: str)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `CorpusEntry._date_shape(cls, value: str)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `CorpusEntry._evidence_is_an_observation(cls, value: str)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `CorpusEntry._discriminators_are_matchable(cls, value: list[str])` | 120 | راجع التنفيذ والـcallers في الملف. |
| `CorpusEntry.label(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `parse_line(line: str, *, line_no: int=0)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `load_corpus(path: Path | str | None=None, known_classes: set[str] | None=None)` | 156 | Read and validate the corpus. Returns (entries, errors). |

## app/encoder.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_check_size(text: str)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `_parse_key(key: str | None)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `url_encode(text: str)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `url_decode(text: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `form_encode(text: str)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `form_decode(text: str)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `double_url_encode(text: str)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `double_url_decode(text: str)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `html_encode(text: str)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `html_decode(text: str)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `base64_encode(text: str)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `base64_decode(text: str)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `base64url_encode(text: str)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `base64url_decode(text: str)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `hex_encode(text: str)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `hex_decode(text: str)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `rot13_encode(text: str)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `unicode_encode(text: str)` | 153 | راجع التنفيذ والـcallers في الملف. |
| `unicode_decode(text: str)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `unicode_decode._one(match: re.Match)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `utf16le_b64_encode(text: str)` | 180 | PowerShell ``-EncodedCommand`` style: UTF-16LE bytes, then base64. |
| `utf16le_b64_decode(text: str)` | 185 | راجع التنفيذ والـcallers في الملف. |
| `gzip_b64_encode(text: str)` | 193 | راجع التنفيذ والـcallers في الملف. |
| `gzip_b64_decode(text: str)` | 197 | راجع التنفيذ والـcallers في الملف. |
| `xor_encode(text: str, key: str | None=None)` | 221 | راجع التنفيذ والـcallers في الملف. |
| `xor_decode(text: str, key: str | None=None)` | 226 | راجع التنفيذ والـcallers في الملف. |
| `jwt_decode(token: str)` | 236 | Inspect a JWT header/payload without verifying anything. |
| `b64url_json(segment: str)` | 257 | Lenient base64url-JSON reader for check helpers; None when undecodable. |
| `b64url_object(obj: dict)` | 266 | راجع التنفيذ والـcallers في الملف. |
| `_is_textual(decoded: str)` | 275 | Keep decodes that look like text; binary garbage cannot hold a secret match. |
| `embedded_decodes(text: str, limit: int=20)` | 284 | Decode base64/hex-looking substrings embedded in a larger body. |
| `decoded_variants(text: str)` | 337 | Decode layers an operator (or attacker) may have stacked, bounded. |
| `list_codecs()` | 373 | راجع التنفيذ والـcallers في الملف. |
| `convert(codec: str, text: str, direction: str='encode', key: str | None=None)` | 405 | One dispatch for UI/CLI/API; raises ValueError on bad codec or input. |
| `main(argv: list[str] | None=None)` | 426 | راجع التنفيذ والـcallers في الملف. |

## app/endpoint_capture.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_key(db_path)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `draft_tokens()` | 89 | Path tokens named by the registered drafts (shipped + drafts). |
| `priority_paths(paths: list[str], tokens: set[str] | None=None)` | 114 | Indexes into `paths` whose route carries a draft token. |
| `_origin(project, row: dict)` | 125 | scheme://host:port for an endpoint row (service row first). |
| `url_for(project, row: dict)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `_record_pii(project, scan_id, endpoint_id: int, row: dict, anon: dict, auth: dict | None)` | 162 | Store one finding when a captured body carried labeled PII. |
| `_record_directory_listing(project, scan_id, endpoint_id: int, row: dict, anon: dict, auth: dict | None)` | 197 | Store a finding when the captured body is a served directory index. |
| `_register_form_actions(project, scan_id, row: dict, anon: dict, auth: dict | None)` | 238 | Put POST form actions in the inventory under their own method. |
| `_capture_row(project, session: dict | None, lines: list[str], row: dict, scan_id: int | None=None)` | 290 | Observe one endpoint in both modes and persist the redacted result. |
| `CaptureRun.__init__(self, project, scan_id: int | None, session_name: str | None, lines: list[str], session: dict | None=None)` | 351 | راجع التنفيذ والـcallers في الملف. |
| `CaptureRun.attach_session(self, session: dict | None, name: str | None)` | 379 | Bind a session to a worker that was started anonymously. |
| `CaptureRun.start(self)` | 401 | راجع التنفيذ والـcallers في الملف. |
| `CaptureRun.schedule(self, endpoint_id: int)` | 405 | راجع التنفيذ والـcallers في الملف. |
| `CaptureRun.schedule_registered(self, endpoint_id: int)` | 413 | Reserve + enqueue one newly registered endpoint. |
| `CaptureRun.schedule_backfill(self, priority_only: bool=False, cap: int | None=None, unauth_only: bool=False)` | 428 | راجع التنفيذ والـcallers في الملف. |
| `CaptureRun._loop(self)` | 452 | راجع التنفيذ والـcallers في الملف. |
| `CaptureRun.close(self, timeout: float=MAX_CLOSE_WAIT)` | 499 | Drain, then stop. A pending capture is a finding with no evidence. |
| `refresh(project, session_name: str, match: str='', limit: int=25, scan_id: int | None=None)` | 551 | Re-observe matching endpoints now, in both modes, with this session. |
| `session_for_host(project, host: str, cookie_header: str='')` | 590 | An ad-hoc capture session: job cookie first, saved session second. |
| `start(project, scan_id: int | None, session_name: str | None=None, *, lines: list[str] | None=None, session: dict | None=None, backfill_priority: bool=True)` | 618 | راجع التنفيذ والـcallers في الملف. |
| `note_registration(db_path, endpoint_id: int, scan_id: int | None)` | 662 | Called by services.add_endpoint for every NEW endpoint row. |
| `evidence_map(db_path, endpoint_ids: list[int])` | 678 | endpoint_id -> the ``response`` block findings/matcher read. |
| `backfill(project, scan_id: int | None=None, session_name: str | None=None, *, priority_only: bool=False, limit: int | None=None)` | 701 | Capture existing endpoints with no row, draft-token routes first. |

## app/evidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_json(value)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `capture_environment(rundir: Path, settings: dict)` | 20 | Capture source fingerprints at execution time, without reading credentials. |
| `export_bundle(project, scan_id: int, output: Path)` | 31 | Export one consistent DB snapshot; never copy unrelated project data or secrets. |
| `export_bundle.rows(sql)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `verify_bundle(path: Path)` | 79 | Verify every member in-place without extraction; reject extras and duplicates. |
| `main()` | 98 | راجع التنفيذ والـcallers في الملف. |

## app/evidence_store.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `directory(project)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `enable_fts(con)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `connect(project)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `settings(project)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `configure(project, enabled, max_text=MAX_TEXT, quota=DEFAULT_QUOTA, retention_days=30)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `redact(body, content_type, secrets=(), limit=MAX_TEXT)` | 92 | Return only sanitized bytes; rejected bodies are replaced, never truncated raw. |
| `redact.clean(value)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `redact.walk(value)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `blob_path(project, digest)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `save(project, body, content_type, *, service_id=None, run_id=None, secrets=(), protected=False)` | 138 | Write redacted bytes only. Metadata identifiers must belong to this project. |
| `list_evidence(project)` | 183 | راجع التنفيذ والـcallers في الملف. |
| `read(project, identifier)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `search(project, query)` | 202 | راجع التنفيذ والـcallers في الملف. |
| `retain(project, now=None)` | 215 | Explicit retention; protect everything while any retest is pending/running. |
| `capture(ctx, url, request_headers, response_headers, body)` | 239 | Opt-in transport integration; save failures mark coverage without leaking data. |

## app/fuzzer/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/fuzzer/runner.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_valid_proxy(proxy: str)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `parse_headers(text: str)` | 86 | Parse "Name: value" lines. Raises ValueError on malformed lines. |
| `_filter_ints(text: str)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `_form_options(method: str, post_data: str, headers_text: str, proxy: str, filter_sizes: str, filter_words: str, calibrate_flag)` | 118 | Validate dashboard form fields into start_job()/preset options. |
| `_job_options(job: dict)` | 139 | Validated options for one job row; legacy rows get defaults. |
| `ffuf_available()` | 166 | True when the binary exists; admission is judged per command. |
| `_now()` | 178 | راجع التنفيذ والـcallers في الملف. |
| `target_host(target_url: str)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `RateLimiter.__init__(self, rate: float)` | 195 | راجع التنفيذ والـcallers في الملف. |
| `RateLimiter.wait(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `_probe_one(url: str, timeout: int=15, method: str='GET', data: bytes | None=None, headers: dict | None=None, proxy: str='')` | 209 | One request. Returns (status, body_len, word_count); (-1, 0, 0) on failure. |
| `_python_fuzz(target: str, keyword: str, words: list[str], rate: float, job_dir: Path, on_event: ProgressFn | None, options: dict | None=None)` | 230 | Single-position fallback prober (ffuf missing). Returns hit dicts. |
| `_python_fuzz.probe(word: str)` | 250 | راجع التنفيذ والـcallers في الملف. |
| `_python_fuzz.one(word: str)` | 270 | راجع التنفيذ والـcallers في الملف. |
| `_audit_cmd(job_dir: Path, cmd: list[str])` | 301 | Audit the ffuf command with secret-bearing values masked. |
| `_flag_rejected(text: str)` | 332 | True when a tool rejected an unknown flag — Go binaries say either |
| `_ffuf_cmd(target: str, pairs: list[tuple[Path, str]], rate: float, job_dir: Path, recursion_depth: int, options: dict, full: bool=True, legacy: bool=False)` | 340 | Build the ffuf command. full=False drops the version-sensitive |
| `_ffuf_fuzz(target: str, pairs: list[tuple[Path, str]], rate: float, job_dir: Path, on_event: ProgressFn | None, recursion_depth: int=DEFAULT_RECURSION_DEPTH, options: dict | None=None)` | 374 | ffuf run. pairs = [(merged_wordlist, KEYWORD)]. Returns hit dicts. |
| `_lfi_filter(hits: list[dict], job_dir: Path, rate: int=DEFAULT_RATE, headers: dict | None=None)` | 459 | Keep only hits whose response body carries a traversal signature. |
| `_job_dir(project, job_id: int)` | 511 | راجع التنفيذ والـcallers في الملف. |
| `_audit(job_dir: Path, line: str)` | 517 | راجع التنفيذ والـcallers في الملف. |
| `start_job(project, target_url: str, mode: str, lists_1: list[str], lists_2: list[str] | None, rate: int, approved_by: str, recursion_depth: int=DEFAULT_RECURSION_DEPTH, content_check: str | None=None, method: str='GET', post_data: str='', headers: dict | None=None, proxy: str='', calibrate: bool=True, filter_sizes: list[int] | None=None, filter_words: list[int] | None=None)` | 522 | Reserve + prepare a job (fast). Raises on scope refusal / bad input. |
| `_run_job(project, job_id: int, on_event: ProgressFn | None=None)` | 628 | Execute a prepared job to completion. Never raises (records failed). |
| `_hit_payload_class(payload: str, classes: set[str])` | 728 | A-18: which vuln class a fuzz payload belongs to (bounded shapes; |
| `_record_hits(project, job: dict, hits: list[dict], engine: str)` | 747 | Persist hits as findings + run the playbook engine over them. |
| `_candidate_origins(project, host: str)` | 858 | Concrete origins for one host, preserving an explicit port. |
| `_candidate_origins.add(value: str)` | 870 | راجع التنفيذ والـcallers في الملف. |
| `_auto_bases(project)` | 890 | Reachable base URLs for AUTO jobs: alive hosts first, real ports kept. |
| `run_auto_fuzz(project, approved_by: str, mode: str='full', preset_ids: list[int] | None=None, rate: int=DEFAULT_RATE, on_event: ProgressFn | None=None)` | 920 | Fuzz phase that runs itself after recon. Never raises. |
| `run_lfi_sweep(project, approved_by: str, rate: int=DEFAULT_RATE, on_event: ProgressFn | None=None)` | 1010 | Built-in "LFI sweep" Saved Mode: one single-position job per |
| `run_lfi_sweep.base_for(host: str)` | 1032 | راجع التنفيذ والـcallers في الملف. |
| `run_job(project, job_id: int, on_event=None)` | 1081 | Use parent scan identity or a dedicated scan for standalone fuzzing. |

## app/fuzzer/words.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `list_wordlists()` | 34 | {class: [{name, path, lines}]} — unreadable files are skipped, not fatal. |
| `resolve(names: list[str])` | 70 | Validate operator-chosen names (local library or installed SecLists). |
| `merge(paths: list[Path], dest: Path, cap: int=200000)` | 93 | Merge + dedupe (sort -u equivalent) into dest. Returns word count. |

## app/har_import.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `valid_label(label: str)` | 42 | Labels become file-name components — validate BEFORE any path is built. |
| `_redact_url(url: str)` | 47 | Mask secret-looking query values (and drop userinfo); returns count. |
| `import_har(project, har_path, label: str='har', on_item=None)` | 69 | Parse a HAR file locally into scope-checked seeds + a passive summary. |
| `record(project, summary: dict, scan_id: int | None=None)` | 162 | Persist in-scope seeds with provenance + session label under one scan. |

## app/http_signals.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `retry_after_seconds(value: str | None, now: float | None=None)` | 10 | Parse Retry-After delta-seconds or an HTTP date, rejecting invalid values. |
| `otp_throttle_signal(status: int, headers: dict, body: str)` | 31 | Return the evidence *kind*, never raw headers/body or their secrets. |

## app/ingestion/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/ingestion/batch.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_files(folder: Path)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `_effective_limit(use_llm: bool, limit: int | None, exceed: bool)` | 39 | None = no cap. LLM default 50; >50 needs --exceed-limit. |
| `save_drafts(items: list[Playbook], out: Path, existing: list[Playbook] | None=None)` | 52 | Write-new-only drafts; returns id arrays for the manifest. |
| `_stamp_draft(pb: Playbook, path: Path, extraction: str)` | 97 | Draft stamps shared by both batch lanes. |
| `_extract_offline(text: str, path: Path)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `_extract_llm(text: str, path: Path)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `main(argv: list[str] | None=None)` | 134 | راجع التنفيذ والـcallers في الملف. |

## app/ingestion/extractor.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `read_text_source(text: str)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `read_upload(filename: str, data: bytes)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `_docx_to_text(data: bytes)` | 85 | Minimal .docx -> text via stdlib (word/document.xml paragraphs). |
| `read_url(url: str)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `_html_to_text(body: str)` | 124 | راجع التنفيذ والـcallers في الملف. |
| `_strip_fences(text: str)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `extract_raw(writeup_text: str)` | 137 | LLM call only. Returns the stripped model output. |
| `parse_model_output(raw: str)` | 152 | YAML -> validated Playbook. Raises ValueError / ValidationError — |
| `extract(writeup_text: str)` | 164 | LLM extraction -> (validated Playbook, raw model output). |
| `playbook_to_yaml(pb: Playbook)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `save_playbook(data: dict, overwrite: bool=False)` | 175 | Validate + write playbooks/<id>.yaml. Returns the path. |
| `extract_many(writeup_text: str)` | 196 | Extract up to eight validated methodologies; source content has no tool authority. |
| `_technique_key(pb: Playbook)` | 235 | راجع التنفيذ والـcallers في الملف. |
| `_tokens(text: str)` | 248 | راجع التنفيذ والـcallers في الملف. |
| `related_id(pb: Playbook, existing: list[Playbook], threshold: float=0.6)` | 253 | Nearest existing id by indicator-token overlap — a note, never a merge. |
| `import_writeup(writeup_text: str, source: str)` | 273 | Save validated new methods into playbooks_drafts/ with provenance. |

## app/ingestion/miners.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_kebab(text: str, prefix: str, limit: int=80)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `_clean_lines(lines: list[str], cap: int=20)` | 57 | Keep non-weapon lines (capped); return (kept, dropped_count). |
| `_matcher_signal(template: dict)` | 75 | Human-readable summary of a nuclei template's own matchers (capped). |
| `mine_nuclei_template(path: Path)` | 100 | One nuclei template file -> draft Playbook, or None (skip quietly). |
| `_category_from_tags(tags)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `_markdown_sections(text: str)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `_section_body(sections: list[tuple[str, str]], *wants: str, max_lines: int=40)` | 183 | راجع التنفيذ والـcallers في الملف. |
| `mine_wstg_chapter(path: Path, base_url: str='')` | 194 | One WSTG markdown chapter -> draft Playbook, or None. |
| `mine_markdown_dir(root: Path, prefix: str, base_url: str='')` | 238 | Generic markdown miner (HackTricks/PayloadsAllTheThings-style repos). |
| `default_templates_dir()` | 290 | راجع التنفيذ والـcallers في الملف. |
| `write_drafts(playbooks: list[Playbook], drafts_dir: Path)` | 295 | Idempotent draft write: filename-keyed; identical bytes skipped. |
| `write_draft_new(pb: Playbook, drafts_dir: Path, existing: list[Playbook] | None=None)` | 349 | Write one draft without ever replacing an existing file. |
| `main(argv: list[str] | None=None)` | 390 | راجع التنفيذ والـcallers في الملف. |

## app/ingestion/offline.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_sections(text: str)` | 71 | Split into (heading, body) by markdown/underline headings. |
| `_body_lines(body: str)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `_extract_steps(text: str)` | 96 | Steps from test-section lines (bullets preferred, then any line). |
| `_extract_steps.take(lines: list[str])` | 105 | راجع التنفيذ والـcallers في الملف. |
| `_extract_hint(text: str)` | 134 | First fenced/indented code block that is NOT weapon content. |
| `_classify(text: str)` | 153 | WSTG category by keyword hits (deterministic fixed order). |
| `_indicator(text: str)` | 162 | First URL, header token, or quoted error string — else head excerpt. |
| `_indicator.line_of(pos: int)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `_slug(text: str)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `extract_offline(writeup_text: str)` | 195 | Deterministic parse -> (unstamped Playbook draft, report). |

## app/ingestion/prompts.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/ingestion/propose.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `agent_source(model: str, request_id: str)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `propose_playbook(args: dict, *, model: str, request_id: str)` | 20 | Validate and save one agent proposal. Never overwrites; zero model calls. |

## app/ingestion/provenance.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `now_iso()` | 17 | راجع التنفيذ والـcallers في الملف. |
| `mtime_iso(path: Path | str)` | 21 | Deterministic timestamp for re-minable corpora (source file mtime). |
| `notes_block(*, input_kind: str, input_ref: str, extraction: str, extracted_at: str | None=None)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `stamp_notes(pb, *, input_kind: str, input_ref: str, extraction: str, extracted_at: str | None=None)` | 35 | Prepend the canonical block; machine paths cannot raise confidence. |
| `source_prefix(source: str | None)` | 45 | Literal greppable prefix for the reject log ('unknown:' if none). |
| `source_namespace(source: str | None)` | 54 | 'writeup' \| 'mined' \| 'agent' \| 'manual' \| None (unknown prefix). |

## app/ingestion/safety.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_is_weapon(text: str)` | 36 | Name of the first denylist family matching, else None. |
| `_values(pb)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `scan_playbook(pb)` | 55 | First (family, "field: preview") hit across human-facing fields. |
| `assert_clean(pb)` | 64 | Auto-saving gate: raise naming the family and the offending field. |
| `sanitize_playbook(pb)` | 75 | Web-form lane: strip weapon lines/fields in place, return a report. |

## app/inputs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_FormParser.__init__(self, base_url: str)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `_FormParser.handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]])` | 75 | راجع التنفيذ والـcallers في الملف. |
| `_FormParser.handle_endtag(self, tag: str)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `_FormParser._close(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `_FormParser.close(self)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `parse_forms(body: bytes | str, base_url: str)` | 136 | Every <form> in `body`, with absolute action and name/type-only fields. |
| `inline_query_params(body: bytes | str)` | 152 | Parameter names from URL literals inside inline <script> blocks. |
| `query_params(url: str)` | 200 | Unique query parameter names in `url` (order preserved, values dropped). |
| `post_fields(form: dict)` | 233 | Names a POST body must carry for this form: fields then buttons. |
| `form_evidence(forms: list[dict], params: list[str])` | 251 | token -> structural class for one observation (used by the matcher). |
| `_clean(value)` | 279 | راجع التنفيذ والـcallers في الملف. |

## app/llm.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `is_configured()` | 41 | راجع التنفيذ والـcallers في الملف. |
| `describe()` | 45 | Safe-to-display config summary (key never exposed). |
| `chat(messages: list[dict], temperature: float=0.2, max_tokens: int=2000, timeout: int=120)` | 53 | One OpenAI-compatible chat call. Returns the assistant text. |
| `chat_with_tools(messages: list[dict], tools: list[dict] | None, temperature: float=0.2, max_tokens: int=2000, timeout: int=120)` | 64 | Chat call with optional OpenAI-style function tools. |

## app/llm_verdict.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_cache_path()` | 80 | راجع التنفيذ والـcallers في الملف. |
| `_log_path()` | 85 | راجع التنفيذ والـcallers في الملف. |
| `enabled()` | 90 | The operator turned the layer on (credentials are checked separately). |
| `provider()` | 96 | راجع التنفيذ والـcallers في الملف. |
| `_redact(text: str)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `signature(meta: dict)` | 119 | Stable hash of the facts the decision is allowed to depend on. |
| `Reviewer.__init__(self, *, api_key: str, model: str=DEFAULT_MODEL, base_url: str='https://api.anthropic.com', cache_path: Path | None=None, log_path: Path | None=None, include_excerpt: bool=False, transport=None)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `Reviewer._load_cache(self)` | 146 | راجع التنفيذ والـcallers في الملف. |
| `Reviewer._store_cache(self, cache: dict)` | 153 | راجع التنفيذ والـcallers في الملف. |
| `Reviewer._http(self, body: dict)` | 164 | راجع التنفيذ والـcallers في الملف. |
| `Reviewer._facts(self, meta: dict)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `Reviewer.review(self, meta: dict)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `Reviewer.log(self, meta: dict, verdict: Verdict | None, effect: str, finding_id=None)` | 245 | One audit line per decision: input facts, output, final effect. |
| `_json_object(text: str)` | 273 | The first complete JSON object in `text`, or None. |
| `_parse(raw: str)` | 307 | Parse the model answer. Returns (verdict, error). |
| `_openai_transport(url: str, model: str, api_key: str)` | 332 | OpenAI-compatible transport: same question, same JSON contract. |
| `_openai_transport.transport(body: dict)` | 341 | راجع التنفيذ والـcallers في الملف. |
| `from_env()` | 386 | The reviewer the environment asks for, or None (deterministic path). |

## app/localdb.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `local_dir()` | 25 | راجع التنفيذ والـcallers في الملف. |
| `local_path(project_db: Path)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_backup(src: Path, dst: Path)` | 36 | Copy a SQLite DB with its writer lock respected, never by file copy. |
| `export(local: Path, target: Path)` | 51 | Replace the project DB atomically; fall back to an in-place backup. |
| `_journal(project_dir: Path)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `_write_journal(project_dir: Path, phase: str, **extra)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `_clear_journal(project_dir: Path)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `recover(project)` | 83 | Finish an interrupted run before starting a new one. |
| `local_scan(project, enabled: bool=True)` | 109 | Yield the DB path the scan should write to. |

## app/localrun.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `local_run_dir()` | 55 | راجع التنفيذ والـcallers في الملف. |
| `_on_shared_mount(path: Path)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `should_run_local(source: Path)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `sync_tree(source: Path, dest: Path)` | 74 | Copy only new/changed runtime files. Returns (copied, skipped). |
| `_configured_source()` | 122 | Where the editable sources live, from the environment or the marker. |
| `_resolve_source(source: Path | None)` | 140 | Prefer a shared-mount source, even when the caller passes the copy. |
| `ensure_local_copy(source: Path | None=None)` | 152 | Sync the runtime tree to local disk and return the path to run from. |
| `main(argv: list[str] | None=None)` | 178 | راجع التنفيذ والـcallers في الملف. |

## app/logs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `redact(text: str)` | 50 | Best-effort secret removal; never raises and never returns raw input. |
| `terminal_path()` | 71 | Path written by run.sh; never accepts a caller-supplied path. |
| `_strip_ansi(value: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `_level_matches(line: str, wanted: str)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `_tail_lines(path: Path)` | 91 | Read a bounded tail, dropping a partial first line when truncated. |
| `_recent_terminal(limit: int, wanted: str, needle: str)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `_RedactingFormatter.format(self, record: logging.LogRecord)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `_formatter()` | 159 | راجع التنفيذ والـcallers في الملف. |
| `_CaptureHandler.__init__(self)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `_CaptureHandler.set_file(self, path: Path)` | 174 | راجع التنفيذ والـcallers في الملف. |
| `_CaptureHandler.emit(self, record: logging.LogRecord)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `_CaptureHandler.handleError(self, record: logging.LogRecord)` | 197 | راجع التنفيذ والـcallers في الملف. |
| `configure(path: str | Path | None=None)` | 202 | Install the capture handler once and return the active log file path. |
| `install()` | 236 | Idempotent startup hook used by app.web.create_app(). |
| `recent(limit: int=DEFAULT_LIMIT, level: str='', query: str='', source: str='app')` | 241 | Return redacted lines, newest last, with bounded query parameters. |
| `clear()` | 277 | Testing/operator helper; does not delete the on-disk log. |
| `file_size()` | 283 | راجع التنفيذ والـcallers في الملف. |

## app/mcp_server.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_call(fn, *args, **kwargs)` | 25 | Run a read-only tool, returning errors as data (not tracebacks). |
| `list_projects()` | 40 | List all projects with target, scan count, finding count, last scan. |
| `get_project_summary(project: str)` | 46 | One-project overview: counts, hosts by status, tech stack, recent scans. |
| `query_findings(project: str, category: Optional[str]=None, kind: Optional[str]=None, scan_id: Optional[int]=None, q: Optional[str]=None, limit: int=50)` | 52 | Search a project's findings by WSTG category, kind, scan id, or text. |
| `query_playbooks(query: Optional[str]=None, category: Optional[str]=None)` | 61 | Search the operator's playbook library by text and/or WSTG category. |
| `get_graph(project: str)` | 68 | Attack-surface graph: hosts (status + worst category) and relationships. |
| `search_exploits(software: str, version: Optional[str]=None)` | 74 | Known exploits/CVEs for software. Offline-first, read-only. |
| `get_watchlist_summary()` | 80 | Global watchlist: tracked fingerprints + unacknowledged alerts (KEV first). |
| `get_diff(project: str, scan_a: Optional[int]=None, scan_b: Optional[int]=None)` | 86 | NEW / CHANGED / GONE findings between two scans (defaults: last two). |

## app/models.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Finding.model_post_init(self, __context=None)` | 43 | راجع التنفيذ والـcallers في الملف. |

## app/mutation.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_managed_path()` | 72 | راجع التنفيذ والـcallers في الملف. |
| `_config_path()` | 78 | راجع التنفيذ والـcallers في الملف. |
| `_file_settings()` | 93 | راجع التنفيذ والـcallers في الملف. |
| `set_policy(policy_value: str, scope_value: str)` | 102 | Persist an operator decision; the next request reads it immediately. |
| `_configured_policy()` | 126 | The explicit policy, environment first, or None when unconfigured. |
| `policy()` | 135 | راجع التنفيذ والـcallers في الملف. |
| `scope()` | 143 | راجع التنفيذ والـcallers في الملف. |
| `audit_path()` | 150 | راجع التنفيذ والـcallers في الملف. |
| `_host_of(url: str)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `describe(method: str, url: str, body: bytes | None, reason: str)` | 164 | راجع التنفيذ والـcallers في الملف. |
| `_audit(record: dict)` | 175 | راجع التنفيذ والـcallers في الملف. |
| `confirm(method: str, url: str, body: bytes | None=None, reason: str='', *, prompt=None)` | 185 | Decide one non-safe request, and record the decision either way. |
| `_read_tty(prompt_text: str)` | 243 | راجع التنفيذ والـcallers في الملف. |
| `permit(method: str, url: str, body: bytes | None=None, reason: str='')` | 252 | True for a safe method, otherwise the gate's decision. |
| `readonly(method: str, url: str, body: bytes | None, reason: str='fixed read-only query')` | 260 | Record a fixed, read-only query that does not need the allow policy. |

## app/normalize.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `endpoint_path(value: str)` | 6 | راجع التنفيذ والـcallers في الملف. |
| `endpoint_path.decode(match)` | 9 | راجع التنفيذ والـcallers في الملف. |
| `software_version(value: str)` | 15 | راجع التنفيذ والـcallers في الملف. |

## app/notify.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_url()` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_events()` | 25 | راجع التنفيذ والـcallers في الملف. |
| `is_configured()` | 30 | راجع التنفيذ والـcallers في الملف. |
| `wants(event: str)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `send(event: str, text: str, extra: dict | None=None)` | 38 | POST {"event", "text", ...extra}. Returns True if delivered. |
| `alert_summary(project: str, kev: int, unack: int)` | 59 | راجع التنفيذ والـcallers في الملف. |

## app/oast.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `connection(project)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `settings(project)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `configure(project, server, domain, consent)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `revoke(project)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `NoRedirect.redirect_request(self, *args)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `Client.__init__(self, server, token='')` | 79 | راجع التنفيذ والـcallers في الملف. |
| `Client.request(self, path, payload=None)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `Client.register(self)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `Client.poll(self)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `Client.deregister(self)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `register(project, token='')` | 155 | راجع التنفيذ والـcallers في الملف. |
| `close(project, session_id)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `active_client(project, session_id)` | 184 | راجع التنفيذ والـcallers في الملف. |
| `new_probe(project, session_id, scan_id, service_id, check_id, payload_id, target, ttl=300)` | 201 | راجع التنفيذ والـcallers في الملف. |
| `consume(project, session_id, event, now=None)` | 225 | راجع التنفيذ والـcallers في الملف. |
| `poll(project, session_id)` | 268 | راجع التنفيذ والـcallers في الملف. |
| `_serialized(function)` | 283 | Make revocation atomic against in-process issue/poll/registration. |
| `_serialized.guarded(*args, **kwargs)` | 287 | راجع التنفيذ والـcallers في الملف. |

## app/object_ids.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `singular(word: str)` | 40 | Best-effort singular for a route or collection key (never raises). |
| `is_id_field(name: str)` | 57 | True for generic identifier field names, false for credential fields. |
| `id_value(value)` | 78 | Normalised identifier text, or None when the value is not an id shape. |
| `type_from_field(name: str)` | 99 | Object type implied by an identifier field name (carId -> car). |
| `placeholders(route: str)` | 112 | Placeholder spellings in a route template, in order. |
| `substitute_one(route: str, value: str)` | 117 | One concrete route per placeholder; empty for zero or several. |
| `static_prefix(route: str)` | 133 | Everything before the first placeholder, without a trailing slash. |
| `affinity(source_route: str, template_route: str, object_type: str='')` | 140 | Whether an object seen on ``source_route`` can belong to ``template_route``. |
| `path_ids(route: str)` | 163 | Numeric/UUID literals in a route path, typed by the preceding segment. |
| `extract(payload, route: str='')` | 182 | Identifier records found anywhere in a decoded JSON payload. |
| `extract.add(value, field: str, type_hint: str)` | 193 | راجع التنفيذ والـcallers في الملف. |
| `extract.walk(node, parent_type: str, depth: int)` | 207 | راجع التنفيذ والـcallers في الملف. |

## app/onboarding.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_default_opener(req, timeout=TIMEOUT)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `_json(raw: bytes)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `_dig(payload, key)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `_request(opener: Callable, url: str, *, headers: dict | None=None, method: str='GET', payload=None, body: bytes | None=None, content_type: str | None=None, timeout: int=TIMEOUT, max_body: int=MAX_BODY)` | 67 | One bounded request; every failure shape is data, never an exception. |
| `_fill_url(text: str, values: dict)` | 107 | Substitute known placeholders in a URL, leaving unknown ones intact. |
| `_endpoint(spec: dict, key: str)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `_objects(payload, key)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `_fill(node, values: dict)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `_headers(project, session: str, url: str)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `_multipart(fields: dict | None, files: dict, values: dict)` | 160 | Build one multipart body from template-filled fields and local files. |
| `_has_id(text: str, value: str)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `run(project, spec: dict, *, session: str, values: dict | None=None, opener: Callable | None=None, scan_id: int | None=None, timeout: int=TIMEOUT, dry_run: bool=False)` | 199 | Check, claim, POST once, verify; never retry. |
| `run_spec(project, spec: dict, *, session: str, values: dict | None=None, **kwargs)` | 376 | Run a single action spec, or every action until one fails. |
| `_load_project(name: str)` | 399 | راجع التنفيذ والـcallers في الملف. |
| `main(argv=None)` | 409 | راجع التنفيذ والـcallers في الملف. |

## app/origins.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_authority(parts)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `base_url(project)` | 25 | The declared origin, normalized, or None when the project has none. |
| `host_of(origin: str)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `origin_for(project, host: str)` | 48 | The declared origin when it belongs to ``host``, else None. |
| `target_url(project, host: str, path: str='/')` | 56 | A URL on the project's declared origin for ``host``, or None. |
| `seed_urls(project, host: str, path: str='/')` | 70 | Crawl seeds for ``host``: declared origin first, else scheme probing. |

## app/param_map.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_with_param(url: str, name: str, value: str)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `_context(body: str, canary: str, window: int=60)` | 73 | Where did the canary land? Coarse label plus the surrounding text. |
| `discover(url: str, fetch, names=None, *, base64_pass: bool=False, pause: float=0.0, max_names: int=0, sleep=time.sleep, token: str='')` | 89 | Map a URL's query parameters. ``fetch(url) -> (status, body)``. |
| `render(result: dict)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `build_parser()` | 168 | راجع التنفيذ والـcallers في الملف. |
| `main(argv=None)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `main.fetch(url: str)` | 202 | راجع التنفيذ والـcallers في الملف. |

## app/playbook_engine.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Playbook._kebab(cls, v: str)` | 430 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._wstg(cls, v: str)` | 437 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._steps_capped(cls, v: Optional[list[str]])` | 444 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._refs_http(cls, v: list[str])` | 457 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._body_formats_consistency(self)` | 470 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._declared_body_formats(cls, v: list[str])` | 477 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._declared_absent_headers(cls, v: list[str])` | 493 | Header names a draft claims are MISSING, or says are SERVED. |
| `Playbook._declared_keywords(cls, v: list[str])` | 511 | Operator-declared tokens: lowercase, 1-40 chars, token charset. |
| `Playbook._exclude_capped(cls, v: list[str])` | 532 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._body_present(self)` | 539 | راجع التنفيذ والـcallers في الملف. |
| `keywords_of(text: str | None)` | 558 | راجع التنفيذ والـcallers في الملف. |
| `_prose_tokens(text: str | None)` | 572 | Prose tokens only — URLs, paths and query strings are structural. |
| `_finding_tokens(text: str | None)` | 588 | Finding-side prose tokens with NO 3-char floor. |
| `_path_segments(span: str)` | 612 | راجع التنفيذ والـcallers في الملف. |
| `_add_path_evidence(out: dict[str, str], span: str)` | 623 | راجع التنفيذ والـcallers في الملف. |
| `structural_tokens(text: str | None)` | 677 | token -> class for each structured unit in `text`. |
| `_looks_like_encoded_text(body: str)` | 757 | The body carries a base64 blob that stands for TEXT, not for bytes. |
| `_looks_like_json_document(body: str)` | 794 | The response body itself is a JSON document, not an HTML page. |
| `_s3_listing_response(headers)` | 1296 | راجع التنفيذ والـcallers في الملف. |
| `_doc_copy_route(path)` | 1335 | True when the ROUTE itself says "documentation", not "service". |
| `_body_stat(body_stats, key: str)` | 1397 | One captured count, or None when the capture has no such observation. |
| `_names_spec_artifact(path)` | 1407 | True when the route itself names the document (openapi.yaml, api-docs). |
| `_openapi_document(media: str, path, json_keys)` | 1418 | False when the "spec" is a paste, not a document a service serves. |
| `_format_evidence_allowed(name: str, content_type, headers, path=None, body_stats=None, json_keys=None, allow=(), quoted=())` | 1438 | False when a served format is only a documentation copy. |
| `detect_body_formats(body: bytes | str, limit: int=200000)` | 1504 | Ids of the served FORMATS present in `body` (see BODY_FORMATS). |
| `detect_quoted_formats(body: bytes | str, path: str | None=None, limit: int=200000)` | 1558 | Format ids whose markers occur only in commentary or a quoted wrapper. |
| `detect_quoted_formats.masked(spans)` | 1602 | راجع التنفيذ والـcallers في الملف. |
| `_formats_named_in(text: str)` | 1643 | Format ids whose slug or phrases occur in `text` (ONE matcher). |
| `_format_identity_text(playbook: 'Playbook')` | 1657 | The draft's identity: id + trigger (indicator/context). |
| `_playbook_body_formats(playbook: 'Playbook')` | 1664 | Format ids whose wording this playbook uses, over ALL its text. |
| `_playbook_trigger_formats(playbook: 'Playbook')` | 1701 | Format ids named by the playbook's IDENTITY, not its steps. |
| `_playbook_evidence(playbook: 'Playbook')` | 1723 | token -> (field_weight, class) for one playbook, built ONCE per load. |
| `_playbook_evidence.add(tok: str, weight: float, cls: str)` | 1727 | راجع التنفيذ والـcallers في الملف. |
| `build_corpus_model(playbooks: list['Playbook'])` | 1813 | Corpus model: per-playbook evidence + document frequency of each token. |
| `_specificity(df: dict[str, int], n: int, token: str)` | 1831 | Bounded (1+ln(N/df))/(1+ln N): rare-in-library tokens approach 1. |
| `_population_evidence(findings: list[dict], evidence_list: list[dict | None])` | 1841 | Evidence used for corpus statistics, with LLM-restored formats removed. |
| `_population_specificity(df: dict[str, int], n: int, token: str)` | 1858 | 1/(1+0.5*ln df) over THIS scan: common in findings = not evidence. |
| `_live_host_value(value: str)` | 1868 | Drop a live_host page title; keep the host and the bracketed status. |
| `_generic_structural(token: str, cls: str)` | 1897 | True when a structural token is too common to be a mechanism. |
| `_cookie_attribute_tokens(facts, scheme: str='')` | 1966 | Attribute flags from captured cookie facts. Values are never present. |
| `_has_user_action(forms)` | 1999 | True when a captured page offers an input a victim could be tricked into. |
| `_response_tokens(finding: dict)` | 2016 | token -> (weight, class) from a captured anon/auth response block. |
| `_raw_for_generic_tokens(finding: dict)` | 2227 | raw_json text WITHOUT the captured response block. |
| `_finding_evidence(finding: dict)` | 2249 | token -> finding-side multiplier (1.0 direct, 0.25 raw_json). |
| `_finding_evidence_fields(finding: dict)` | 2340 | token -> finding-field groups where it appeared. |
| `_finding_evidence_fields.tag(tokens, group: str)` | 2352 | راجع التنفيذ والـcallers في الملف. |
| `_value_parts(value: str)` | 2391 | Split the "host/path" value convention into (prose head, path tail). |
| `_finding_population_df(findings: list[dict])` | 2406 | Document frequency of each evidence token across one scan's findings. |
| `_evidence_label(token: str, cls: str)` | 2424 | راجع التنفيذ والـcallers في الملف. |
| `_leading_kind(finding: dict)` | 2435 | راجع التنفيذ والـcallers في الملف. |
| `_main_tokens(finding: dict)` | 2440 | Token set of the finding's MAIN fields (never raw_json). |
| `_draft_identity(pb: 'Playbook')` | 2481 | Tokens that can identify what an untested draft is about. |
| `_draft_identity_hay(finding: dict, evidence=None)` | 2494 | Structural text a draft's identity may legitimately match. |
| `_draft_without_identity(pb: 'Playbook', finding: dict, hay: str | None=None, formats: set[str] | None=None)` | 2530 | True = this draft matched on words that say nothing about the finding. |
| `_tech_products(text: str | None)` | 2563 | Products a banner (or a draft's identity) actually names. |
| `_tech_product_conflict(playbook: Playbook, kind: str, finding: dict)` | 2586 | True = this draft names an Apache product the banner does not. |
| `_host_tech_names(tech: list | str | None)` | 2616 | Tokenize host tech_stack software names with the matcher tokenizer. |
| `_applies(playbook: Playbook, kind: str, tech)` | 2629 | 16.1 hard filter. True = may fire; False = score 0, no suggestion. |
| `_excluded(playbook: Playbook, main_tokens: set[str])` | 2656 | 16.1 negative triggers. Returns the killing entry or None. |
| `_suppressed(playbook: Playbook, finding: dict)` | 2670 | راجع التنفيذ والـcallers في الملف. |
| `_suppressed_tok(playbook: Playbook, kind: str, tech, main_tokens: set[str])` | 2676 | Suppression with precomputed tokens (16.4 token cache path). |
| `_force_allowed(playbook: Playbook, finding: dict)` | 2684 | Whether the A-23 force-list may bypass evidence for this finding. |
| `tech_key(kind: str, tech_names)` | 2718 | Stats bucket for one finding: <kind>::<first-software-or-unknown>. |
| `tech_signature(tech_names)` | 2732 | Lowercase sorted 'name version' tokens for dedup snapshots (≤500). |
| `host_tech_names(db_path: Path, hostname: str)` | 2747 | Software names for one host (for stats keys + snapshots). |
| `tech_snapshot_for(db_path: Path, hostname: str)` | 2757 | Dedup snapshot: full name+version rows (never names-only — the |
| `success_prior(confirmed: int, executed: int)` | 2767 | Beta-mean prior. Small-sample sensitivity is EXPECTED (documented in |
| `effective_tier(yaml_tier: str, overall: dict | None)` | 2773 | max(YAML floor, stats-derived tier) — pure computation, zero writes. |
| `record_suggested(db_path: Path, playbook_id: str, kind: str, tech_names)` | 2786 | suggested++ on overall + tech-specific rows (called per suggestion). |
| `record_executed(db_path: Path, playbook_id: str, kind: str, tech_names, verdict: str, redacted_evidence: str, service_id=None, event_id=None)` | 2797 | A unique event changes overall exactly once; service stats are a dimension. |
| `record_rejected(db_path: Path, playbook_id: str, kind: str, tech_names)` | 2810 | rejected++ on overall + tech-specific rows (called per rejection). |
| `_deduped(project: Project, hostname: str, playbook_id: str, service_id=None)` | 2821 | True when a prior CONFIRMED/NOT_FOUND execution covers current tech. |
| `exclude_prompt_for(project: Project, match: dict)` | 2846 | Pattern proposal when (playbook × tech/kind) was rejected 3x, else None. |
| `match_score(playbook: Playbook, finding: dict)` | 2864 | One pair, scored with a one-playbook corpus (no scan population). |
| `_tech_identity_tokens(finding: dict)` | 2893 | Tokens of the SOFTWARE half of a tech finding's value. |
| `_tier_gate(matched: list[tuple[str, str, set[str]]])` | 2910 | True = this pair may be suggested. THE threshold (2026-10-24): |
| `observed_http_facts(finding: dict)` | 2979 | What the capture actually saw, limited to closed vocabularies. |
| `_contradicted_by_capture(playbook: Playbook, observed: dict)` | 3036 | True when the response contradicts the draft's own confirmation rule. |
| `_describes_missing_token(playbook: Playbook)` | 3148 | The draft claims a state change commits with NO anti-CSRF token. |
| `_csrf_token_fields(evidence: dict)` | 3162 | Names of anti-CSRF token fields visible in the captured form. |
| `_has_input_evidence(evidence: dict)` | 3186 | The capture shows the endpoint actually accepts input. |
| `_csrf_contradicted(playbook: Playbook, evidence: dict | None)` | 3203 | True when the draft says "no token" and the evidence denies it. |
| `_score_with(playbook: Playbook, kind: str, tech, ind_kws: list[str], ctx_kws: list[str], main_tokens: set[str], json_tokens: set[str], model: dict | None=None, evidence: dict[str, float] | None=None, evidence_fields: dict[str, set[str]] | None=None, identity_tokens: set[str] | None=None, observed: dict | None=None)` | 3222 | Evidence score for one playbook x finding pair. |
| `_score_with.weight(kws, field_weight)` | 3279 | راجع التنفيذ والـcallers في الملف. |
| `_load_one(path: Path)` | 3379 | Returns (playbook, None) on success or (None, error message). |
| `load_playbooks(playbooks_dir: Path | None=None)` | 3404 | Hot-reload: read every *.yaml fresh. Invalid files are skipped + warned. |
| `_library_dirs(base: Path | None=None)` | 3412 | Library dirs in load order. Explicit base = that dir only (tests); |
| `load_playbooks_with_errors(playbooks_dir: Path | None=None)` | 3420 | Like load_playbooks, but also returns [(filename, error)] for bad files |
| `host_tech_map(db_path: Path, hostnames)` | 3448 | hostname(lower) -> [software names] for applies_to filtering. |
| `service_tech_map(db_path, findings)` | 3467 | راجع التنفيذ والـcallers في الملف. |
| `_raw_obj(finding: dict)` | 3475 | راجع التنفيذ والـcallers في الملف. |
| `_password_reset_path(finding: dict, raw: dict)` | 3483 | Structural password-reset endpoint shape (forgot/reset + password). |
| `_served_reset_form(finding: dict)` | 3501 | True when the captured response IS a reset form, not prose about one. |
| `_fuzz_anomaly(raw: dict)` | 3518 | One measurable response anomaly, or None. No timing data exists in the |
| `signal_override(playbook_id: str, finding: dict)` | 3541 | Return the matching override-rule name, or None. |
| `_gray_zone_metas(finding: dict)` | 3596 | Value-free facts for every format the copy guards refused on this route. |
| `_apply_llm_reviews(findings: list[dict], reviewer)` | 3646 | Annotate findings with formats the reviewer cleared; never drop evidence. |
| `match_all(playbooks: list[Playbook], findings: list[dict], tech_map: dict[str, list[str]] | None=None, stats: dict[tuple[str, str], dict] | None=None, boosts: dict[str, tuple[float, str]] | None=None, forced: set[tuple[str, str]] | None=None, llm_reviewer=None)` | 3687 | Match with optional per-host tech (applies_to) and priors (16.2). |
| `_stat_row(stats: dict[tuple[str, str], dict] | None, playbook_id: str, kind: str, tech: list[str] | None, service_id=None)` | 3841 | Most specific stat row with any signal (executions or dismissals). |
| `_prior_for(stats: dict[tuple[str, str], dict] | None, playbook_id: str, kind: str, tech: list[str] | None, service_id=None)` | 3861 | (prior, note). Tech-specific row wins, else overall, else neutral. |
| `_dismiss_factor(stats: dict[tuple[str, str], dict] | None, playbook_id: str, kind: str, tech: list[str] | None, service_id=None)` | 3880 | A-29: operator dismissals downweight ORDERING only (never the score, |
| `exploit_ordering_boost(project_name: str, software_names, watchlist_path: Path | None=None)` | 3897 | A-28: KEV / EPSS ordering-only boost, bounded by EXPLOIT_BOOST_MAX. |
| `_suggestion_endpoint_key(finding: dict)` | 3929 | GLM 5.4 canonical key: (scheme, host, lower(path-without-query), param). |
| `suggestion_slot(match: dict)` | 3959 | The queue's dedupe slot: (host, path, param, playbook). |
| `fold_suggestions(rows)` | 3983 | Group pending suggestions by slot, anchored on any decided row. |
| `match_and_record(project: Project, scan_id: int, playbooks_dir: Path | None=None)` | 4025 | Load (hot), match this scan's findings, record status='suggested' rows. |
| `find_playbook_file(playbook_id: str)` | 4105 | Locate the YAML file behind an id across both library dirs. |
| `append_exclude_pattern(playbook_id: str, pattern: str)` | 4123 | 16.2 negative memory: THE ONLY runtime YAML-write path in Udjat. |

## app/policy_suite.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `http_request(method, url, headers, body)` | 18 | Preserve all enforced CSP policies and use the normal budget transport. |
| `http_request.NoRedirect.redirect_request(self, *args)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `plan(project, inputs)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `b64(value)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `public_jwk(key)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `public_jwk.integer(value)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `token(header, claims, key)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `csp_observation(headers)` | 76 | Intersect enforced policies; report-only never counts as enforcement. |
| `execute(project, inputs)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `execute.request(method, path, headers=None, body=None)` | 121 | راجع التنفيذ والـcallers في الملف. |

## app/prioritization.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `decision(inputs)` | 27 | CISA v2.0.3 plus explicit local applicability/context gate; unknown stays unknown. |
| `connect(project)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `save_review(project, alert_id, inputs, actor, watch_db=None)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `context_key(alert)` | 84 | A changed fingerprint/advisory requires fresh operator context. |
| `freshness(observation, now=None, max_age=172800)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `annotate(alert, review, observations, now=None)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `priorities(project, watch_db=None, now=None)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `priorities.key(row)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `graph_hypotheses(project, max_depth=4, max_paths=50)` | 147 | Enumerate bounded, cycle-free service paths with per-edge evidence review. |
| `graph_hypotheses.visit(node, nodes, edges)` | 188 | راجع التنفيذ والـcallers في الملف. |

## app/probe_http.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `parse_headers(raw)` | 55 | Parse a header object from JSON text (or a dict) into a plain dict. |
| `decode_body(body: str, body_base64: str='')` | 91 | Return the request body, preferring base64 when it is supplied. |
| `normalise_timeout(raw)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `normalise_count(raw)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `_NoRedirect.redirect_request(self, req, fp, code, msg, hdrs, newurl)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `_opener()` | 132 | راجع التنفيذ والـcallers في الملف. |
| `request_once(url: str, method: str='GET', body: bytes | None=None, headers: dict[str, str] | None=None, timeout: float=DEFAULT_TIMEOUT)` | 136 | Send exactly one request and describe the response without raising. |
| `request_burst(url: str, method: str='GET', body: bytes | None=None, headers: dict[str, str] | None=None, timeout: float=DEFAULT_TIMEOUT, count: int=1, permit=None)` | 178 | Send ``count`` identical requests concurrently. |
| `request_burst.one(index: int)` | 189 | راجع التنفيذ والـcallers في الملف. |
| `same_origin(url: str, base_url: str)` | 214 | True when ``url`` is the exact scheme/host/port of the project base. |

## app/project_settings.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `path(project)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `load(project)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `save(project, data: dict)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `get(project, key: str, default=None)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `set(project, key: str, value)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `allow_list(project, key: str='post_allow')` | 47 | راجع التنفيذ والـcallers في الملف. |

## app/race.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `plan(project, inputs)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `execute(project, inputs)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `execute.request(method, url, namespace)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `execute.worker(token, barrier, url, namespace)` | 87 | راجع التنفيذ والـcallers في الملف. |

## app/raw_http.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `exchange(url, headers, body, *, timeout=5, http2=False)` | 12 | Send one inert POST; charge admission before opening the socket. |
| `receive_h2(connection, protocol, started, timeout)` | 108 | Read one bounded stream; never admit pushes or another application stream. |

## app/recon_leak_formats.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/report.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_redact_cell(value)` | 26 | One report cell, redacted for secrets (best-effort, never raises). |
| `build_report(project)` | 37 | Assemble everything worth reporting. Read-only, never raises. |
| `to_markdown(rep: dict)` | 125 | Render the report dict as Markdown. |
| `_finding_scan(rep: dict, finding_id: int)` | 192 | راجع التنفيذ والـcallers في الملف. |
| `_flat_rows(rep: dict)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `_latest_retest_by_finding(rep: dict)` | 207 | راجع التنفيذ والـcallers في الملف. |
| `_csv_safe(value)` | 221 | CSV formula-injection guard: leading =,+,-,@,tab,CR are prefixed. |
| `export_csv(rep: dict)` | 229 | Local CSV export of the report, formula-safe and secret-redacted. |
| `_priority_band(score: str)` | 247 | راجع التنفيذ والـcallers في الملف. |
| `export_jira_csv(rep: dict)` | 261 | Jira-compatible CSV import file, generated LOCALLY. |

## app/request_model.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_parse_headers(raw)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_json_get(doc: dict, path: str)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `_json_set(doc: dict, path: str, value: str)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `_pair_value(pairs, param: str)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `_looks_json(body: str)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpec.from_inputs(cls, inputs: dict)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpec.body_format(self)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpec.with_value(self, payload: str)` | 175 | Return (url, body, headers) with only the tested parameter changed. |
| `RequestSpec.raw_request(self, cookie_header: str='', user_agent: str='Udjat check')` | 199 | Render a raw HTTP/1.1 request for tools such as `sqlmap -r`. |
| `RequestSpec._replace_query(self, payload: str)` | 235 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpec._effective_headers(self)` | 245 | راجع التنفيذ والـcallers في الملف. |

## app/restart.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `relaunch_command(argv: list[str] | None=None)` | 39 | Best-effort reconstruction of the command that started this server. |
| `build_respawn_cmd(config_path: str | Path)` | 58 | The one-shot worker command: `python -m app._restart_worker <json>`. |
| `active_jobs()` | 63 | Running scans/fuzz jobs a restart would interrupt, across projects. |
| `request_restart(grace: float=DEFAULT_GRACE, delay: float=DEFAULT_RESPAWN_DELAY, marker: str='', argv: list[str] | None=None)` | 86 | Mark a restart pending and perform it in a daemon thread. |
| `_perform_restart(grace: float, delay: float, marker: str, argv: list[str] | None)` | 102 | Stage the worker config, spawn the worker, then exit hard. |

## app/retest.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `state_of(project, finding_id: int)` | 66 | Current lifecycle state; findings without history are 'open'. |
| `history(project, finding_id: int)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `looks_like_login(text: str)` | 76 | Page-level login/authentication marker (not a bare endpoint name). |
| `_redact_evidence(text: str, inputs: dict)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `claim_fixed(project, finding_id: int, note: str, actor: str)` | 96 | Operator claims the fix. Idempotent by history, never erases anything. |
| `plan_retest(project, finding_id: int, playbook_id: str, inputs: dict | None, operator: str, service_id: int | None=None)` | 109 | Independent retest plan: same service/operation, same evidence type. |
| `run_retest(project, retest_id: int, approved_by: str)` | 144 | Execute one planned retest through the normal check runner. |
| `close(project, finding_id: int, retest_id: int, baseline_ok: bool, control_note: str, closed_by: str)` | 219 | verified-closed gate: passing retest + baseline + negative control. |
| `reopen(project, finding_id: int, note: str, actor: str)` | 256 | Manual reopen (a failed retest reopens automatically). |

## app/role_diff.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_key(row: dict)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `diff(rows_a: list[dict], rows_b: list[dict])` | 25 | Pure comparison of two crawl page sets (no persistence, no verdict). |
| `_candidates(result: dict, label_a: str, label_b: str)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `record(project, scan_id: int, result: dict, label_a: str, label_b: str)` | 81 | Persist diff candidates as AUTHZ candidates for matrix review. |
| `list_candidates(project, limit: int=200)` | 100 | Read-only listing for UI/report; newest first. |

## app/round3_formats.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/runtime.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ProjectLock.__init__(self, directory, wait_seconds=None)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `ProjectLock.__enter__(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `ProjectLock.__exit__(self, *args)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `project_lock(path)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `run_context(project, scan_id=None, scope_lines=None, session=None)` | 96 | Bind the run; ``session`` names an operator session for authenticated |
| `mark_outcome(status, reason)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `mark_recovered(reason: str)` | 114 | Withdraw a transport refusal that a working fallback already covered. |

## app/scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_all_deps()` | 281 | راجع التنفيذ والـcallers في الملف. |
| `plan_tiers(collector_names: list[str], include_subdomains: bool=True)` | 287 | Topological batches (Kahn's algorithm) over the dependency graph. |
| `estimate_scan(db_path=None, collector_names: list[str] | None=None)` | 323 | Per-collector seconds (history else seed), tier ETAs (slowest per tier), |
| `dry_run(target_input: str='', project=None, collector_names: list[str] | None=None, profile: str='balanced')` | 364 | Osmedeus-style preview: resolve scope, tier plan, binaries, ETA. |
| `parse_target_input(raw: str)` | 448 | Understand one operator input: domain, URL, IP, or CIDR. |
| `_explicit_port_url(value: str)` | 569 | The concrete base URL when `value` names a port, else None. |
| `_check_domain(host: str)` | 584 | راجع التنفيذ والـcallers في الملف. |
| `_emit(on_progress: ProgressFn | None, name: str, state: str, info: dict | None=None)` | 598 | راجع التنفيذ والـcallers في الملف. |
| `sanitize_name(target: str)` | 608 | راجع التنفيذ والـcallers في الملف. |
| `parent_domain_of(hostname: str, root: str)` | 619 | راجع التنفيذ والـcallers في الملف. |
| `project_base_url(project: Project)` | 627 | The concrete origin a port-qualified target was created with, or ''. |
| `project_seed_paths(project: Project)` | 639 | Operator-named start paths for this project (context paths, deep links). |
| `project_start_url(project: Project)` | 649 | The declared origin plus the first operator seed path, when known. |
| `ensure_project(target: str, name: str | None=None)` | 658 | راجع التنفيذ والـcallers في الملف. |
| `_persist(project: Project, scan_id: int, findings: list[Finding])` | 721 | راجع التنفيذ والـcallers في الملف. |
| `_url_shaped(value: str)` | 760 | True when a parameter's own value is a full URL (not a bare path). |
| `_bridge_injection_params(project, scan_id: int, playbook_engine)` | 776 | A-24: a discovered value-shaped parameter reaches sqlmap-injection-probe. |
| `_bridge_redirect_params(project, scan_id: int, playbook_engine)` | 823 | A-20: discovered redirect-shaped parameters reach open-redirect-probe. |
| `_bridge_cors_and_hygiene(project, scan_id: int, playbook_engine)` | 896 | A-21: CORS findings reach cors-live-probe; every live_host gets one |
| `_bridge_header_override(project, scan_id: int, playbook_engine)` | 942 | Evidence-gated route-override suggestion (one host, 4 GETs max). |
| `_bridge_upload_paths(project, scan_id: int, playbook_engine)` | 985 | A-22: endpoint findings whose path looks like an upload surface get |
| `_redirect_param_name(name: str)` | 1084 | True for a redirect-shaped name in any common spelling. |
| `_route_pair(hostname, endpoint_path)` | 1118 | (host, path) key; the query string is not part of a route identity. |
| `_row_route(row: dict)` | 1125 | The route a finding belongs to, preferring the raw_json's own path. |
| `_evidence_routes(project, scan_id: int, kind_re)` | 1145 | Host+path pairs where a finding's KIND already proves the class. |
| `_location_routes(project, scan_id: int)` | 1162 | Host+path pairs whose stored observation answered with a Location. |
| `_injection_param_reason(param: str, path: str, host: str, raw: dict, error_routes: set[tuple[str, str]])` | 1200 | Why this parameter is a SQL-injection candidate, or '' when it is not. |
| `_redirect_param_reason(param: str, path: str, host: str, location_routes: set[tuple[str, str]])` | 1217 | Why this parameter is a redirect candidate, or '' when it is not. |
| `_record_selector_name(name: str)` | 1263 | True when the name itself identifies a record selector. |
| `_input_candidates(row: dict)` | 1277 | Value-free inputs of one endpoint: query names + non-token form fields. |
| `_input_candidates.add(name: str, field_type: str, action: str, method: str, action_path: str, post_body: tuple[str, ...]=())` | 1292 | راجع التنفيذ والـcallers في الملف. |
| `_input_playbooks(name: str, field_type: str, path: str='')` | 1381 | Every probe class this input is evidence for; suggestion only. |
| `_input_playbook(name: str, field_type: str)` | 1422 | One probe class for one input; no execution, suggestion only. |
| `_reflection_slots(scan_findings: list[dict])` | 1459 | (endpoint_id, parameter) pairs with observed raw GET reflection. |
| `_login_forms(row: dict)` | 1495 | Forms that are LOGIN surfaces: an identity field plus a password field. |
| `_json_api_param(path: str, fields: list[str])` | 1563 | Pick the JSON body field a SQLi suggestion should target. |
| `_quote_field_candidates(row: dict)` | 1620 | (name, action_url, action_path) for every GET form field worth a quote. |
| `_quote_probe(project, row: dict, param: str, seed: str='udjat', action: str | None=None)` | 1655 | One read-only GET with a quote appended; returns (status, body). |
| `_quote_measure(project, candidate: dict, row: dict, cache: dict | None=None)` | 1733 | One read-only GET with a quote appended; returns what the app did. |
| `_quote_rejects_param(project, candidate: dict, row: dict)` | 1807 | The 4xx status when the application rejected the value outright. |
| `_quote_label(measure: dict | None, param: str, path: str, field_type: str, method: str, scan_id: int)` | 1813 | Suggestion text that names what was measured, not just what was assumed. |
| `_bridge_probe_key(hostname: str, candidate: dict, row: dict, playbook_id: str)` | 1834 | Identity of the live request a suggestion would send. |
| `_bridge_form_inputs(project, scan_id: int, playbook_engine)` | 1849 | Queue behavioural probes for observed forms/params (suggestion only). |
| `_bridge_browser_discovery_authz(project, scan_id: int, playbook_engine)` | 2199 | Suggest the two assisted AUTHZ checks for browser-discovered inputs. |
| `_second_order_suggestions(project, rows, scan_id: int, engine)` | 2304 | Queue second-order candidates for a project that has a session. |
| `_weak_id_probe_enabled()` | 2399 | راجع التنفيذ والـcallers في الملف. |
| `_session_cookie_header(project, host: str)` | 2404 | The saved session's Cookie header for this host, or "". |
| `_rotated_cookie_name(project, url: str, cookie_header: str)` | 2426 | Name of the cookie this action reissues, or "". |
| `_rotated_cookie_name.probe()` | 2440 | راجع التنفيذ والـcallers في الملف. |
| `_confirm_weak_session(project, url: str, cookie_name: str, cookie_header: str)` | 2466 | (confirmed, one-line evidence) from the existing bounded probe. |
| `_identity_records(payload)` | 2525 | How many identity-bearing records a JSON collection holds (0 = none). |
| `_role_sessions(project, host: str)` | 2557 | (privileged, ordinary) saved sessions on this host, by declared role. |
| `_role_sessions._is_lower_role(session)` | 2569 | راجع التنفيذ والـcallers في الملف. |
| `_fetch_json(project, url: str, auth: dict[str, str] | None)` | 2588 | (status, parsed JSON or None) for one session. Never raises. |
| `_fetch_json.call()` | 2594 | راجع التنفيذ والـcallers في الملف. |
| `_bridge_authz(project, scan_id: int, playbook_engine)` | 2615 | A lower role receiving the same identity collection as a privileged one. |
| `_urlsplit_safe(url: str)` | 2827 | urlsplit for untrusted capture rows; malformed URLs are not fatal. |
| `_side_field(blob, field: str)` | 2835 | One field of a stored capture side, or None. |
| `_capture_facts(project, rows: list[dict])` | 2848 | endpoint_id -> {cookies: [facts], post_actions: [...], url: str}. |
| `_bridge_session_and_csrf(project, scan_id: int, playbook_engine)` | 2885 | Two classes whose evidence lives in the cookie, not in the form. |
| `_csp_directives(policy: str)` | 3100 | directive name -> source list, lowercased name, original sources. |
| `csp_relaxations(policy: str)` | 3111 | Which script restrictions this policy gives up. Empty means tight. |
| `_bridge_security_headers(project, scan_id: int, playbook_engine)` | 3161 | A permissive CSP is visible only in a response header. |
| `heartbeat_error(scan_id: int)` | 3272 | راجع التنفيذ والـcallers في الملف. |
| `register_scan_stop(scan_id: int)` | 3282 | Create the stop event for a scan owned by this process. |
| `request_scan_stop(scan_id: int)` | 3290 | Ask a running scan to stop; False when this process does not own it. |
| `clear_scan_stop(scan_id: int)` | 3300 | راجع التنفيذ والـcallers في الملف. |
| `_start_heartbeat(db_path: Path, scan_id: int)` | 3305 | Daemon beat proving this process is still working on `scan_id`. |
| `_start_heartbeat.beat()` | 3314 | راجع التنفيذ والـcallers في الملف. |
| `_run_scan(project: Project, collector_names: list[str] | None=None, workdir: Path | None=None, on_progress: ProgressFn | None=None, scan_id: int | None=None, max_workers: int=4, include_subdomains: bool=True)` | 3348 | راجع التنفيذ والـcallers في الملف. |
| `_run_scan._beat()` | 3409 | راجع التنفيذ والـcallers في الملف. |
| `_run_scan.on_progress(name, state, info=None)` | 3424 | راجع التنفيذ والـcallers في الملف. |
| `_run_scan._one(cname: str)` | 3491 | راجع التنفيذ والـcallers في الملف. |
| `_error_site(exc: BaseException)` | 3669 | file:line of the innermost frame, for a one-line error report. |
| `_readable_error(exc: BaseException)` | 3687 | An exception message an operator can read. |
| `run_scan(project, *args, **kwargs)` | 3707 | Scan a local DB mirror and export atomically. |
| `_run_scan_with_tls(project, *args, **kwargs)` | 3732 | Run one scan with the operator's TLS opt-in scoped to that scan. |
| `_run_scan_impl(project, collector_names=None, workdir=None, on_progress=None, scan_id=None, max_workers=4, include_subdomains=True, scope_lines=None, session=None)` | 3747 | Serialize each project across callers; independent collectors run concurrently. |

## app/scheduler.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `get_schedule(db_path: Path)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `set_schedule(db_path: Path, value: str)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_last_finished_iso(db_path: Path)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `is_due(db_path: Path, now: float | None=None)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `check_once()` | 69 | Run one due-check pass. Returns [(project_name, scan_id)] started. |
| `loop(stop: threading.Event, interval: int=CHECK_INTERVAL)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `ensure_started()` | 128 | Start the daemon scheduler once per process. Returns True if started. |
| `resolve_project(name: str)` | 143 | Re-open an existing project by name (for scheduler/CLI reuse). |

## app/scope.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `target_host(target: str)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `normalized_path(path)` | 41 | Reject ambiguous decoding rather than widening a permission. |
| `Rule.matches(self, target)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `parse_rule(raw)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `validate_lines(lines: list[str])` | 159 | راجع التنفيذ والـcallers في الملف. |
| `load_scope_lines(project_dir: Path)` | 176 | راجع التنفيذ والـcallers في الملف. |
| `write_scope(project_dir: Path, lines: list[str], metadata=None)` | 185 | راجع التنفيذ والـcallers في الملف. |
| `_declared_origin(project, host: str)` | 203 | The project's concrete origin when it belongs to this host. |
| `normalize_target(target: str, project, scope_lines: list[str])` | 214 | Rewrite a default-port target to the project's declared origin. |
| `is_in_scope(target: str, scope_lines: list[str])` | 252 | راجع التنفيذ والـcallers في الملف. |
| `check_or_raise(target: str, project_dir: Path)` | 261 | راجع التنفيذ والـcallers في الملف. |
| `host_is_candidate(host, lines)` | 279 | Discovery filter only: never use this helper to authorize a request. |
| `seed_urls(host, project_dir)` | 293 | Return concrete allowed crawl starts, preserving path/port restrictions. |
| `urlopen(url, *args, **kwargs)` | 387 | Validate the destination before the first request and each redirect. |
| `urlopen.ScopedRedirect.redirect_request(self, req, fp, code, msg, headers, newurl)` | 439 | راجع التنفيذ والـcallers في الملف. |
| `urlopen.ObservedRedirect.redirect_request(self, req, fp, code, msg, headers, newurl)` | 455 | راجع التنفيذ والـcallers في الملف. |

## app/scope_import.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_bool(value)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `_asset(identifier, kind)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `preview(source, format_name='rules', mapping=None, resolutions=None, base_lines=None)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `_row(row_id, identifier, kind, eligibility, bounty, instruction, resolutions)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `apply(project_dir, plan, confirm=False)` | 133 | راجع التنفيذ والـcallers في الملف. |

## app/security.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_ws_cookie_value(token: str)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_header(headers: dict, name: str)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `AccessGuard.__init__(self, app)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `AccessGuard._peer_blocked(self, peer, now)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `AccessGuard._record_failure(self, peer, now)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `AccessGuard.__call__(self, scope, receive, send)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `AccessGuard.__call__.local(value)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `AccessGuard.__call__.guarded_send(message)` | 137 | راجع التنفيذ والـcallers في الملف. |

## app/services.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `identity(url)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `connect(path)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_service(con, host_id, url)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `ensure_service(path, host_id, url)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `_urls(value, raw)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `migrate(path)` | 69 | Backup before mutation; schema/data changes roll back together on failure. |
| `_migrate(con)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `_transient_write_error(exc: sqlite3.OperationalError)` | 197 | True for the write errors that a retry actually fixes. |
| `add_endpoint(path, host_id, endpoint, scan_id, source=None, method=None, url=None, service_id=None)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `_declared_url(path, url)` | 222 | Rewrite a root-host URL to the origin the project declared. |
| `_add_endpoint_once(path, host_id, endpoint, scan_id, source=None, method=None, url=None, service_id=None)` | 263 | راجع التنفيذ والـcallers في الملف. |
| `tech_for_service(path, service_id)` | 321 | راجع التنفيذ والـcallers في الملف. |
| `snapshot(path, service_id)` | 326 | راجع التنفيذ والـcallers في الملف. |
| `record_execution(path, event_id, playbook_id, service_id, tech_key, verdict)` | 332 | One unique event updates overall once, never by summing dimension rows. |
| `provenance_url(value, raw, hostname)` | 356 | راجع التنفيذ والـcallers في الملف. |

## app/sessions.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_store_path(project)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `_load(project)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `_save(project, data: dict)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `normalize_host(host: str)` | 60 | Accept a bare host, host:port, or an IPv6 literal; reject anything else. |
| `_ipv6_host(address: str, port: str)` | 95 | Bracketed, compressed IPv6 identity, with the port when one was given. |
| `canonical_host(host: str)` | 111 | Comparison form: lowercase with default ports 443/80 stripped. |
| `parse_cookies(text: str)` | 124 | Parse ``a=1; b=2`` into validated ``["a=1", "b=2"]`` pairs. |
| `cookie_header(pairs: list[str])` | 149 | راجع التنفيذ والـcallers في الملف. |
| `save_session(project, name: str, role: str, host: str, cookies_text: str, notes: str='', https_only: bool=False, bearer: str='')` | 153 | Create or update a session; returns the redacted representation. |
| `get_session(project, name: str)` | 192 | Internal accessor — includes cookie values for the transport only. |
| `delete_session(project, name: str)` | 201 | راجع التنفيذ والـcallers في الملف. |
| `_redact(session: dict)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `list_sessions(project)` | 222 | Redacted listing for UI/evidence — never includes cookie values. |
| `jar_for(project, name: str, host: str, scheme: str='')` | 228 | Cookie header for this session *only when* host matches its binding. |
| `headers_for(project, name: str, host: str, scheme: str='')` | 248 | Transport headers for this session, host-bound exactly like ``jar_for``. |
| `redact_text(text: str)` | 285 | Mask credential-looking material before it is stored or shown. |

## app/signals.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_hash(value: str)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `_norm_path(value: str)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `_query_paths(url: str | None)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `_walk_json(value, out: set[str], depth: int=0)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `_cookie_flags(headers: dict)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `extract_signals(body: bytes, *, headers: dict | None=None, json_keys: list[str] | None=None, params: list[str] | None=None, url: str | None=None, content_type: str='')` | 144 | Return bounded, value-free signals for one response. |

## app/target_budget.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_coerce(rate, burst, inflight)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `get(project)` | 41 | The project's saved limits, or the safe defaults when unset/invalid. |
| `save(project, rate, burst, inflight)` | 57 | Validate and persist this project's target limits. |
| `hosts(project)` | 64 | Every host this project may request: root target, scope, known hosts. |
| `apply(project, reset: bool=False)` | 103 | Apply the project's limits to each in-scope host. |
| `cap_rate(project, requested)` | 131 | Clamp a tool's requested rate to this target's configured ceiling. |

## app/target_map.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_origin(project)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_path(value: str)` | 45 | Normalise a discovered path without ever turning it into a URL. |
| `_clean_path(value: str)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `_node_type(path: str, endpoint: bool=False)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `_label(path: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `_rank(categories: list[str])` | 82 | راجع التنفيذ والـcallers في الملف. |
| `_finding_path(row: dict)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `_add_node(nodes: dict, node_id: str, **values)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `_get_ancestors(path: str)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `build(project, scan_id: int | None=None)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `build.edge(source: str, target: str, kind: str, evidence: str='', **extra)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `build.path_node(path: str, endpoint: bool=False, **values)` | 175 | راجع التنفيذ والـcallers في الملف. |
| `build.host_node(host: str)` | 279 | راجع التنفيذ والـcallers في الملف. |

## app/tech_confidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_normalize(name: str)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `_family_of(name: str, category: str)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `observations(db_path: Path, service_id: int)` | 98 | Enriched, read-only observations for one service. |
| `family_confidence(observations: list[dict], category: str)` | 118 | Per-family confidence from engine independence (no unexplained sums). |
| `service_profile(db_path: Path, service_id: int)` | 138 | Per-category state: pinned / weak / unknown / conflict, with claims. |
| `service_for(db_path: Path, hostname: str, url: str)` | 163 | Read-only service id for hostname+URL. Never creates hosts/services rows. |
| `probe_family(playbook_id: str, db_path: Path, finding: dict, url: str)` | 184 | What an already-authorized check may append for probe restriction. |

## app/tls_policy.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `truthy(value)` | 27 | Strict boolean: only a real True or an explicit yes-word counts. |
| `insecure_requested(project)` | 42 | The operator's per-project flag, or the one-off environment override. |
| `insecure_default_https(enabled: bool)` | 54 | Disable verification for this block only; restore on every exit path. |

## app/tools.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_project_db(project: str)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `list_projects()` | 39 | List all projects with target, scan count, finding count, last scan. |
| `get_project_summary(project: str)` | 65 | One-project overview: counts, hosts by status, tech stack, recent scans. |
| `query_findings(project: str, category: Optional[str]=None, kind: Optional[str]=None, scan_id: Optional[int]=None, q: Optional[str]=None, limit: int=50)` | 91 | Search a project's findings. Filter by WSTG category, kind, scan, text. |
| `query_playbooks(query: Optional[str]=None, category: Optional[str]=None)` | 104 | Search the operator's playbook library by text and/or WSTG category. |
| `get_graph(project: str)` | 132 | Attack-surface graph: hosts (status + worst category) and relationships. |
| `search_exploits(software: str, version: Optional[str]=None)` | 154 | Known exploits/CVEs for a software name. Offline-first, read-only. |
| `get_watchlist_summary()` | 201 | Global watchlist: tracked fingerprint count + unacknowledged alerts. |
| `get_diff(project: str, scan_a: Optional[int]=None, scan_b: Optional[int]=None)` | 216 | NEW / CHANGED / GONE findings between two scans (defaults: last two). |

## app/unauth_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_default_opener(req, timeout=TIMEOUT)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `_text(raw: bytes)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `_request(opener, url: str, timeout: int=TIMEOUT)` | 77 | One anonymous GET; failures are data, never an exception. |
| `_ok(resp: dict | None)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `_id_echo(text: str, value: str)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `_looks_json(resp: dict, text: str)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `_target_type(path: str)` | 133 | Object type named by the route itself (last static segment). |
| `_empty_json(text: str)` | 145 | A 2xx with no object in it is not evidence of an object read. |
| `_query_ids(url: str, route: str)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `_vin_path_ids(path: str)` | 183 | 17-character VIN literals in a path, typed by the previous segment. |
| `_route_values(route: dict, values: list[dict])` | 197 | Identifier records this route can be replayed with. |
| `_concrete_url(route: dict, row: dict)` | 239 | The existing URL, or the template URL with exactly one value filled. |
| `_load_routes(project, limit: int)` | 254 | راجع التنفيذ والـcallers في الملف. |
| `_load_object_values(project)` | 276 | راجع التنفيذ والـcallers في الملف. |
| `run(project, *, opener=None, routes: list[dict] | None=None, object_values: list[dict] | None=None, timeout: int=TIMEOUT, max_routes: int=MAX_ROUTES, max_requests: int=MAX_REQUESTS, max_findings: int=MAX_FINDINGS, rate: float=RATE)` | 284 | Replay every object-bearing GET route with no Authorization header. |

## app/watchlist/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/watchlist/store.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `set_epss(identifier: str, epss: float, percentile: float | None, db_path: Path | None=None)` | 56 | Stamp EPSS enrichment on every alert carrying this CVE id. |
| `now_iso()` | 88 | راجع التنفيذ والـcallers في الملف. |
| `get_conn(db_path: Path | None=None)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `init_db(db_path: Path | None=None)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `upsert_tech(project_name: str, host: str, software_name: str, version: str | None, cpe: str | None=None, db_path: Path | None=None)` | 129 | Insert or refresh one fingerprint. Returns the tech_watchlist id. |
| `list_tech(db_path: Path | None=None)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `mark_checked(tech_id: int, db_path: Path | None=None)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `add_alert(tech_id: int, source: str, identifier: str, title: str | None, severity: str | None, db_path: Path | None=None)` | 173 | Insert an alert. None = already known (idempotent re-syncs). |
| `mark_kev(tech_id: int, identifier: str, db_path: Path | None=None)` | 191 | Flag matching alerts as actively exploited. Returns rows updated. |
| `list_alerts(acknowledged: bool | None=None, db_path: Path | None=None)` | 205 | راجع التنفيذ والـcallers في الملف. |
| `software_exploit_signal(project_name: str, software_names, db_path: Path | None=None)` | 226 | A-28: max KEV flag + max EPSS for one project's software names. |
| `acknowledge(alert_id: int, db_path: Path | None=None)` | 255 | راجع التنفيذ والـcallers في الملف. |
| `counts(db_path: Path | None=None)` | 265 | راجع التنفيذ والـcallers في الملف. |
| `upsert_project_tech(project_name: str, project_db: Path, since_iso: str | None=None, db_path: Path | None=None)` | 280 | Copy a project's tech_stack rows into the global watchlist. |
| `feed_connection(db_path=None)` | 326 | راجع التنفيذ والـcallers في الملف. |
| `record_feed(source, identifier, status, *, dataset_date=None, version=None, db_path=None)` | 335 | Keep last successful source version/date, plus the latest failure/missing flag. |
| `feed_observations(identifier, db_path=None)` | 365 | راجع التنفيذ والـcallers في الملف. |
| `mark_feed_error_for_tech(tech_id, source, db_path=None)` | 374 | A failed refresh keeps older successful observations and exposes the failure. |
| `refresh_kev_membership(identifiers, db_path=None)` | 385 | Refresh stored CVE flags only after a valid complete catalog was fetched. |

## app/watchlist/sync.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_nvd_get(params: dict)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `_nvd_window(since_iso: str | None)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `_nvd_window.fmt(dt: datetime)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `_cve_severity(cve: dict)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `_cpe_products(cve: dict)` | 123 | Vendor/product tokens from the CVE's CPE configuration (NVD 2.0). |
| `_cve_matches(cve: dict, software: str, version: str | None)` | 145 | Match vulnerable product CPEs and structured inclusive/exclusive bounds. |
| `_cve_matches.walk(node)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `_sync_nvd_row(row: dict, since_iso: str | None)` | 187 | Exhaust all pages/windows; raise on source failure to retain watermark. |
| `_sync_searchsploit_row(row: dict)` | 230 | راجع التنفيذ والـcallers في الملف. |
| `fetch_kev()` | 256 | CISA KEV catalog -> set of CVE ids. Empty set on any failure. |
| `_osv_post(payload: dict)` | 279 | One OSV.dev query. None = transport failure (caller retains watermark). |
| `_osv_matches(affected: list, version: str | None)` | 297 | Client-side range check mirroring the NVD bound discipline. |
| `_osv_severity(vuln: dict)` | 353 | راجع التنفيذ والـcallers في الملف. |
| `_sync_osv_row(row: dict)` | 360 | Query npm/PyPI/Go for one fingerprint. Raises on source failure so |
| `fetch_epss(cve_ids: set[str])` | 404 | FIRST EPSS scores for CVE ids (batched, 100/request). Empty on failure. |
| `sync_all(progress=None)` | 451 | One full pass over every fingerprint. Never raises. |

## app/web.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_import_page(request: Request, templates: Jinja2Templates, llm_info: dict, error: str, raw: str, source_note: str, standby: str='')` | 54 | راجع التنفيذ والـcallers في الملف. |
| `_vals_from_playbook(pb)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `_vals_from_playbook.g(key: str)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `_vals_from_playbook.sub(key: str)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `_vals_from_playbook.lines(key: str)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `_auto_try_requested(form)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `_playbook_dict_from_form(form, force_id: str | None=None)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `_playbook_dict_from_form.s(key: str)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `_playbook_dict_from_form.splitlines(key: str)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `_playbook_dict_from_form.splitcsv(key: str)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `_project_lock(name: str)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `_known_project_name(name: str)` | 183 | راجع التنفيذ والـcallers في الملف. |
| `get_project_or_404(name: str)` | 189 | راجع التنفيذ والـcallers في الملف. |
| `_project_dirs()` | 212 | راجع التنفيذ والـcallers في الملف. |
| `project_page_count(per_page: int=PROJECTS_PER_PAGE)` | 219 | راجع التنفيذ والـcallers في الملف. |
| `project_summaries(page: int | None=None, per_page: int=PROJECTS_PER_PAGE)` | 224 | Every project when `page` is None (callers/tests), else just that page. |
| `_prune_live_states(states: dict)` | 266 | Retain at most 100 completed jobs; never evict running jobs. Caller holds lock. |
| `_record_event(name: str, scan_id: int, collector: str, state: str, info: dict | None=None)` | 273 | راجع التنفيذ والـcallers في الملف. |
| `_run_scan_bg(name: str, scan_id: int, collectors: list[str], fuzz: dict | None=None, workers: int=4, options: dict | None=None)` | 298 | Thread body: serialize per project, run, mark state. Never raises out. |
| `_run_scan_fuzz(name: str, scan_id: int, project: Project, fuzz: dict)` | 368 | Automatic fuzz phase after recon (operator chose it on the scan form). |
| `_run_scan_fuzz._on_event(ev: dict)` | 372 | راجع التنفيذ والـcallers في الملف. |
| `_scan_liveness(db_path: Path, scan_id: int, scan: dict | None)` | 399 | Is the owning process still ticking? The status API used to say nothing. |
| `_marker_applies(marker: dict, scan: dict)` | 424 | True when the failure marker describes THIS run of `scan_id`. |
| `_unknown_scan_detail(project: Project, scan_id: int)` | 447 | A 404 that says WHICH database answered and what it does contain. |
| `_scan_snapshot(project: Project, scan_id: int)` | 463 | راجع التنفيذ والـcallers في الملف. |
| `_scan_eta(project: Project, scan_id: int, st: dict)` | 493 | Recomputed every tick: total + remaining from checkpoints + history. |
| `_playbook_map()` | 529 | راجع التنفيذ والـcallers في الملف. |
| `_query_param_names(row: dict)` | 538 | Param names on the endpoint's own query string, in order. |
| `_without_fragment(url: str)` | 548 | A form action of `#` means "this page"; a fragment is never sent. |
| `_endpoint_input(row: dict, param: str)` | 557 | Resolve `param` to the exact input an operator asked to test. |
| `_endpoint_fuzz_link(name: str, row: dict)` | 587 | Prefill link to the existing fuzzer form for the first input found. |
| `_redact_render_value(value)` | 617 | A-10: the ONE output boundary — raw URLs stay in the DB as the audit |
| `_redacted_rows(rows, fields=('value', 'raw_json', 'url'))` | 625 | Redact listed string columns of dict rows for JSON output surfaces. |
| `_stash_matrix_cookies(project_name: str, match_id: int, inputs: dict)` | 646 | راجع التنفيذ والـcallers في الملف. |
| `_restore_matrix_cookies(project_name: str, match_id: int, inputs: dict)` | 659 | راجع التنفيذ والـcallers في الملف. |
| `_session_cookie_options(project, host: str)` | 670 | A-27: sessions whose host binding matches, redacted (no cookie values). |
| `_finding_scheme(match)` | 691 | راجع التنفيذ والـcallers في الملف. |
| `_pid_alive(pid)` | 707 | Is `pid` a live process on THIS machine right now? |
| `_seconds_since(stamp)` | 747 | Age of an ISO timestamp; None when it is missing or unparseable. |
| `reconcile_interrupted_scans(stale_after: float=RECONCILE_STALE_SECONDS)` | 762 | Close scan rows whose owning process can no longer be running. |
| `_reconcile_loop(stop: threading.Event, interval: float=RECONCILE_INTERVAL)` | 828 | Close interrupted scans repeatedly while the server keeps running. |
| `ensure_reconcile_loop(interval: float=RECONCILE_INTERVAL)` | 850 | Start the reconcile daemon once per process. True when started. |
| `create_app()` | 864 | راجع التنفيذ والـcallers في الملف. |
| `create_app.index()` | 899 | راجع التنفيذ والـcallers في الملف. |
| `create_app.projects(request: Request, page: int=1)` | 905 | راجع التنفيذ والـcallers في الملف. |
| `create_app.create_project(name: str=Form(''), target: str=Form(''))` | 914 | راجع التنفيذ والـcallers في الملف. |
| `create_app.project_detail(request: Request, name: str)` | 925 | راجع التنفيذ والـcallers في الملف. |
| `create_app.scope_import_form(request: Request, name: str)` | 943 | راجع التنفيذ والـcallers في الملف. |
| `create_app.scope_import_submit(request: Request, name: str)` | 950 | راجع التنفيذ والـcallers في الملف. |
| `create_app.set_project_schedule(name: str, schedule: str=Form(''))` | 981 | راجع التنفيذ والـcallers في الملف. |
| `create_app.start_form(request: Request)` | 994 | راجع التنفيذ والـcallers في الملف. |
| `create_app.start_parse(request: Request, target: str=Form(''), name: str=Form(''))` | 1001 | راجع التنفيذ والـcallers في الملف. |
| `create_app.new_scan_form(request: Request, name: str, target: str='', input: str='')` | 1024 | راجع التنفيذ والـcallers في الملف. |
| `create_app.start_scan_with_fuzz(request: Request, name: str)` | 1077 | راجع التنفيذ والـcallers في الملف. |
| `create_app.scan_preview(request: Request, name: str)` | 1182 | Dry-run panel: scope, tier plan, binaries, ETA. Writes nothing. |
| `create_app.live_view(request: Request, name: str, scan_id: int)` | 1235 | راجع التنفيذ والـcallers في الملف. |
| `create_app.stop_scan(name: str, scan_id: int)` | 1246 | Stop a live scan owned by this server, without killing a thread. |
| `create_app.scan_status(name: str, scan_id: int)` | 1276 | راجع التنفيذ والـcallers في الملف. |
| `create_app.captures_refresh(request: Request, name: str)` | 1284 | Observe matching endpoints now (anon + bound session). GET only. |
| `create_app.project_settings_api(request: Request, name: str)` | 1314 | Set the operator-owned lists: POST allow-list and extra seeds. |
| `create_app.captures_api(name: str, path: str='', limit: int=50)` | 1344 | Capture status per endpoint: did the session reach this route? |
| `create_app.scan_config_api(name: str, scan_id: int)` | 1350 | The options a scan actually ran with, and its capture binding. |
| `create_app.scan_findings(name: str, scan_id: int)` | 1369 | This scan's findings + endpoints, for the live-view tabs below. |
| `create_app.scan_ws(websocket: WebSocket, name: str, scan_id: int)` | 1381 | راجع التنفيذ والـcallers في الملف. |
| `create_app.screenshots_page(request: Request, name: str)` | 1404 | راجع التنفيذ والـcallers في الملف. |
| `create_app.screenshot_file(name: str, fname: str)` | 1415 | راجع التنفيذ والـcallers في الملف. |
| `create_app.graph_view(request: Request, name: str)` | 1435 | راجع التنفيذ والـcallers في الملف. |
| `create_app.target_map_view(request: Request, name: str)` | 1443 | راجع التنفيذ والـcallers في الملف. |
| `create_app.target_map_data(name: str, scan_id: int | None=None)` | 1451 | راجع التنفيذ والـcallers في الملف. |
| `create_app.graph_data(name: str)` | 1458 | راجع التنفيذ والـcallers في الملف. |
| `create_app.active_web_page(request: Request, name: str, notice: str='')` | 1475 | راجع التنفيذ والـcallers في الملف. |
| `create_app.toggle_active_web_check(request: Request, name: str, check_id: str)` | 1490 | راجع التنفيذ والـcallers في الملف. |
| `create_app.run_active_web_check(name: str, check_id: str)` | 1505 | راجع التنفيذ والـcallers في الملف. |
| `create_app.active_web_checks_api(name: str)` | 1527 | راجع التنفيذ والـcallers في الملف. |
| `create_app.active_web_toggle_api(request: Request, name: str, check_id: str)` | 1536 | راجع التنفيذ والـcallers في الملف. |
| `create_app.active_web_run_api(name: str, check_id: str)` | 1563 | راجع التنفيذ والـcallers في الملف. |
| `create_app.active_web_runs_api(name: str, limit: int=100, check_id: str='', scan_id: int | None=None)` | 1578 | راجع التنفيذ والـcallers في الملف. |
| `create_app.findings(request: Request, name: str, category: str='', kind: str='', scan_id: str='', q: str='')` | 1588 | راجع التنفيذ والـcallers في الملف. |
| `create_app._finding_page_context(project, finding: dict, message: str='')` | 1614 | راجع التنفيذ والـcallers في الملف. |
| `create_app.finding_detail(request: Request, name: str, finding_id: int)` | 1651 | راجع التنفيذ والـcallers في الملف. |
| `create_app.finding_lifecycle(request: Request, name: str, finding_id: int)` | 1661 | راجع التنفيذ والـcallers في الملف. |
| `create_app.suggestions(request: Request, name: str, show: str='suggested')` | 1737 | راجع التنفيذ والـcallers في الملف. |
| `create_app.purge_suggestions(name: str, playbooks: str=Form(''))` | 1766 | Clear stale pending suggestions for named playbooks (history kept). |
| `create_app.collapse_suggestions(name: str)` | 1779 | Reject the redundant pending rows, keeping the newest per slot. |
| `create_app.exclude_save(name: str, match_id: int, pattern: str=Form(''))` | 1795 | 16.2 negative memory: operator-approved exclude pattern → YAML. |
| `create_app.reject_match(name: str, match_id: int, approved_by: str=Form('operator'))` | 1820 | راجع التنفيذ والـcallers في الملف. |
| `create_app.approve_form(request: Request, name: str, match_id: int)` | 1841 | راجع التنفيذ والـcallers في الملف. |
| `create_app.approve_run(request: Request, name: str, match_id: int)` | 1866 | راجع التنفيذ والـcallers في الملف. |
| `create_app.manual_verdict(request: Request, name: str, match_id: int)` | 1953 | راجع التنفيذ والـcallers في الملف. |
| `create_app.oast_page(request: Request, name: str)` | 1980 | راجع التنفيذ والـcallers في الملف. |
| `create_app.oast_action(request: Request, name: str)` | 1995 | راجع التنفيذ والـcallers في الملف. |
| `create_app.sessions_page(request: Request, name: str)` | 2029 | راجع التنفيذ والـcallers في الملف. |
| `create_app.crawl_modes_page(request: Request, name: str, scan_id: int | None=None)` | 2041 | Anon-vs-session comparison: the data behind the dual-mode rule. |
| `create_app.endpoints_page(request: Request, name: str, scan_id: int | None=None, view: str='all')` | 2057 | EVERY discovered endpoint with modes, forms, params and matches. |
| `create_app.chains_page(request: Request, name: str)` | 2087 | Recorded exploit chains for this project. |
| `create_app.chains_recompute(request: Request, name: str)` | 2104 | Refresh the correlation table. POST because it writes. |
| `create_app.request_endpoint_test(name: str, endpoint_id: int, playbook_id: str=Form(...), param: str=Form(''))` | 2119 | Queue ONE operator-requested test; never execute it here. |
| `create_app.sessions_action(request: Request, name: str)` | 2189 | راجع التنفيذ والـcallers في الملف. |
| `create_app.sessions_action._crawl()` | 2245 | راجع التنفيذ والـcallers في الملف. |
| `create_app.api_specs_page(request: Request, name: str)` | 2303 | راجع التنفيذ والـcallers في الملف. |
| `create_app.api_specs_action(request: Request, name: str)` | 2312 | راجع التنفيذ والـcallers في الملف. |
| `create_app.api_specs_action._run(fn)` | 2318 | راجع التنفيذ والـcallers في الملف. |
| `create_app.advanced_page(request: Request, name: str)` | 2364 | راجع التنفيذ والـcallers في الملف. |
| `create_app.advanced_action(request: Request, name: str)` | 2372 | راجع التنفيذ والـcallers في الملف. |
| `create_app.evidence_page(request: Request, name: str, q: str='')` | 2399 | راجع التنفيذ والـcallers في الملف. |
| `create_app.evidence_detail(request: Request, name: str, identifier: int)` | 2413 | راجع التنفيذ والـcallers في الملف. |
| `create_app.evidence_action(request: Request, name: str)` | 2425 | راجع التنفيذ والـcallers في الملف. |
| `create_app.priorities_page(request: Request, name: str)` | 2446 | راجع التنفيذ والـcallers في الملف. |
| `create_app.priorities_action(request: Request, name: str)` | 2454 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_page(request: Request, show: str='unack')` | 2471 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_sync()` | 2490 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_sync._bg()` | 2498 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_sync._bg._progress(cur: int, total: int, label: str)` | 2501 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_status()` | 2530 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_ack(alert_id: int)` | 2535 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_page(request: Request, name: str, target: str='', method: str='GET', data: str='')` | 2545 | راجع التنفيذ والـcallers في الملف. |
| `create_app.preset_create(request: Request, name: str)` | 2562 | راجع التنفيذ والـcallers في الملف. |
| `create_app.preset_delete(name: str, preset_id: int)` | 2617 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_start(request: Request, name: str)` | 2624 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_start._bg()` | 2676 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_start._bg._on_event(ev: dict)` | 2683 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_lfi_sweep(request: Request, name: str)` | 2710 | Built-in "LFI sweep" Saved Mode: one job per parameterized endpoint |
| `create_app.fuzzer_lfi_sweep._bg()` | 2723 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzz_job_page(request: Request, name: str, job_id: int)` | 2733 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzz_job_status(name: str, job_id: int)` | 2744 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzz_job_ws(websocket: WebSocket, name: str, job_id: int)` | 2758 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_library(request: Request, q: str='', category: str='', tier: str='')` | 2788 | راجع التنفيذ والـcallers في الملف. |
| `create_app.import_form(request: Request)` | 2821 | راجع التنفيذ والـcallers في الملف. |
| `create_app.import_run(request: Request)` | 2830 | راجع التنفيذ والـcallers في الملف. |
| `create_app.import_offline_run(request: Request)` | 2896 | 16.3 offline parse: same three inputs, zero model calls. |
| `create_app.save_raw(request: Request)` | 2951 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_draft_save(request: Request)` | 2980 | Save a reviewed draft as a NEW playbook file. |
| `create_app.playbook_draft_save._form_error(message: str)` | 2990 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_view(request: Request, playbook_id: str, notice: str='')` | 3009 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_reject(request: Request, playbook_id: str)` | 3027 | The ONE confirmed reject control (A7 + M-3): drafts dir only. |
| `create_app.playbook_edit_form(request: Request, playbook_id: str)` | 3057 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_edit_save(request: Request, playbook_id: str)` | 3071 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_edit_save._form_error(message: str)` | 3084 | راجع التنفيذ والـcallers في الملف. |
| `create_app.diff_view(request: Request, name: str, a: str='', b: str='')` | 3104 | راجع التنفيذ والـcallers في الملف. |
| `create_app.report_view(request: Request, name: str)` | 3127 | راجع التنفيذ والـcallers في الملف. |
| `create_app.report_markdown(name: str)` | 3137 | راجع التنفيذ والـcallers في الملف. |
| `create_app.report_csv(name: str)` | 3147 | راجع التنفيذ والـcallers في الملف. |
| `create_app.report_jira_csv(name: str)` | 3159 | Jira-compatible import file, generated locally — no Jira API call. |
| `create_app.chat_form(request: Request, project: str='', session_id: str='')` | 3175 | راجع التنفيذ والـcallers في الملف. |
| `create_app.ai_actions(name: str)` | 3192 | راجع التنفيذ والـcallers في الملف. |
| `create_app.chat_run(request: Request)` | 3197 | راجع التنفيذ والـcallers في الملف. |
| `create_app.chat_run.render(answer='', trace=None, error='', standby='')` | 3210 | راجع التنفيذ والـcallers في الملف. |
| `create_app.encoder_form(request: Request)` | 3254 | راجع التنفيذ والـcallers في الملف. |
| `create_app.encoder_run(request: Request)` | 3262 | راجع التنفيذ والـcallers في الملف. |
| `create_app.encode_api(request: Request)` | 3280 | راجع التنفيذ والـcallers في الملف. |
| `create_app.system_mutation()` | 3303 | راجع التنفيذ والـcallers في الملف. |
| `create_app.configure_mutation(request: Request)` | 3309 | راجع التنفيذ والـcallers في الملف. |
| `create_app.system_budgets()` | 3320 | راجع التنفيذ والـcallers في الملف. |
| `create_app.configure_budget(request: Request)` | 3325 | راجع التنفيذ والـcallers في الملف. |
| `create_app.browser_page(request: Request, name: str)` | 3343 | راجع التنفيذ والـcallers في الملف. |
| `create_app.browser_run(request: Request, name: str)` | 3359 | راجع التنفيذ والـcallers في الملف. |
| `create_app.browser_run._run()` | 3409 | راجع التنفيذ والـcallers في الملف. |
| `create_app.http_probe_page(request: Request, name: str)` | 3434 | راجع التنفيذ والـcallers في الملف. |
| `create_app.http_probe_run(request: Request, name: str)` | 3446 | راجع التنفيذ والـcallers في الملف. |
| `create_app.http_probe_run.permit()` | 3490 | راجع التنفيذ والـcallers في الملف. |
| `create_app.ws_probe_run(request: Request, name: str)` | 3532 | راجع التنفيذ والـcallers في الملف. |
| `create_app.ws_probe_run.fail(message: str, status: int=400)` | 3542 | راجع التنفيذ والـcallers في الملف. |
| `create_app.system_page(request: Request)` | 3589 | راجع التنفيذ والـcallers في الملف. |
| `create_app.system_logs(request: Request, level: str='', q: str='', limit: int=200, source: str='app')` | 3601 | Read-only view of the captured app log or the raw terminal tail. |
| `create_app.system_logs_api(level: str='', q: str='', limit: int=200, source: str='app')` | 3617 | Authenticated JSON feed for the captured app log or raw terminal tail. |
| `create_app.system_restart(request: Request)` | 3624 | راجع التنفيذ والـcallers في الملف. |

## app/ws_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `parse_messages(raw)` | 22 | Parse a JSON array of raw strings or {event, data} objects. |
| `_text(frame)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `run(url: str, messages, mode: str='raw', headers: dict[str, str] | None=None, wait: float=1.5, timeout: float=10.0)` | 58 | Connect, send frames, collect replies for ``wait`` seconds. |

## app/zip_builder.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `build_stored_zip(entries)` | 21 | Return an uncompressed ZIP for ``(name, bytes)`` pairs, in order. |
| `write_stored_zip(path, entries)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_entry(spec: str)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `main(argv=None)` | 48 | راجع التنفيذ والـcallers في الملف. |

## scripts/build_curriculum_index.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_git(*args: str)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `revision_pin()` | 60 | راجع التنفيذ والـcallers في الملف. |
| `load_fixtures()` | 80 | راجع التنفيذ والـcallers في الملف. |
| `load_packs()` | 91 | راجع التنفيذ والـcallers في الملف. |
| `check_symbol(pid: str)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `input_rows(pid: str)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `consent_layers(pb, specs: list[dict])` | 127 | راجع التنفيذ والـcallers في الملف. |
| `exam_lane(pid: str, fixtures: list[dict])` | 138 | راجع التنفيذ والـcallers في الملف. |
| `pack_for(pid: str, packs: list[dict])` | 145 | راجع التنفيذ والـcallers في الملف. |
| `card(pb, packs: list[dict], fixtures: list[dict])` | 152 | راجع التنفيذ والـcallers في الملف. |
| `facts(playbooks, fixtures, packs)` | 262 | راجع التنفيذ والـcallers في الملف. |
| `render()` | 303 | راجع التنفيذ والـcallers في الملف. |
| `_without_pin(text: str)` | 378 | راجع التنفيذ والـcallers في الملف. |
| `main()` | 383 | راجع التنفيذ والـcallers في الملف. |

## scripts/check.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `main()` | 7 | راجع التنفيذ والـcallers في الملف. |

## scripts/gate.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `child_env()` | 38 | راجع التنفيذ والـcallers في الملف. |
| `run(label: str, command: list[str], timeout: int=1800)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `print_result(result: dict)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `main(argv: list[str] | None=None)` | 72 | راجع التنفيذ والـcallers في الملف. |

## scripts/update_docs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `generate()` | 9 | راجع التنفيذ والـcallers في الملف. |
| `generate.walk(node, prefix='')` | 26 | راجع التنفيذ والـcallers في الملف. |
| `main()` | 61 | راجع التنفيذ والـcallers في الملف. |

## tests/capability_support.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Response.__init__(self, status: int, payload=None, ctype: str='application/json', body: bytes | None=None, headers: dict | None=None)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `Response.read(self, *_args)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `Response.geturl(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `Response.__enter__(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `Response.__exit__(self, *_args)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `Fixture.__init__(self, routes=None)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `Fixture.__call__(self, req, timeout=10)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `Fixture.methods(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `Fixture.header(self, name: str)` | 70 | راجع التنفيذ والـcallers في الملف. |

## tests/pilot_buffy_fixture.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `load_pilot(name: str)` | 30 | Load one pilot module by file path (no package __init__ dependency). |
| `FakeHTTP.__init__(self, routes: dict, default=(404, {}, ''))` | 45 | راجع التنفيذ والـcallers في الملف. |
| `FakeHTTP._pick(self, url: str)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `FakeHTTP.__call__(self, method, url, headers=None, body=None, timeout=None, follow_redirects=True, capture=None)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `PilotCase.setUp(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `PilotCase.tearDown(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `PilotCase.run_check(self, module, func, routes, inputs=None, default=(404, {}, ''), host='example.test')` | 86 | راجع التنفيذ والـcallers في الملف. |

## tests/pilot_opencode_fixture.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `load_pilot(name: str)` | 18 | Load one opencode pilot module by file path. |
| `PilotCase.setUp(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PilotCase.tearDown(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a16_a35_a36.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_scope(headers, peer='203.0.113.9', kind='http')` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_App.__call__(self, scope, receive, send)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_call(guard, headers, peer='203.0.113.9')` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_call.receive()` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_call.send(message)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_status(sent)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `AccessGuardCounterTests.test_failed_attempts_park_the_peer_and_success_resets(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `AccessGuardCounterTests.test_success_clears_the_counter(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `AccessGuardCounterTests.test_comment_matches_the_loopback_default(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `ProjectNameOrderTests.test_invalid_names_never_probe_the_filesystem(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `ProjectNameOrderTests.test_scan_form_rejects_traversal_without_a_server_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `AutoTryRefusalTests._form(self, auto_try='on')` | 97 | راجع التنفيذ والـcallers في الملف. |
| `AutoTryRefusalTests.test_form_mapping_never_persists_true(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `AutoTryRefusalTests.test_save_form_redirects_with_notice_and_writes_false(self)` | 110 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a19_fallbacks.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_missing(tool='sqlmap')` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_value(url)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_ok(body, code=200)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_SqliHTTP.__init__(self, fail=False)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_SqliHTTP.__call__(self, method, url, **kwargs)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests._finding(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests._run(self, fake, inputs=None)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_quote_error_signature_confirms_and_stops(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_boolean_pair_confirms(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_boolean_pair_confirms.fake_call(method, url, **kwargs)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_clean_target_is_not_found(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_clean_target_is_not_found.fake(method, url, **kwargs)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_transport_failure_is_inconclusive(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_cookie_rides_the_wire_only(self)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_sqlmap_request_file_uses_tty(self)` | 129 | sqlmap 1.10 treats a pipe as targets and drops -r; the check must |
| `SqliInHouseTests.test_tool_negative_path_untouched(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_rotated_page_values_are_masked_before_comparison(self)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_rotated_page_values_are_masked_before_comparison.fake(method, url, **kwargs)` | 162 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_stable_payload_rejection_is_not_found(self)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_stable_payload_rejection_is_not_found.fake(method, url, **kwargs)` | 184 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_churning_baseline_is_inconclusive_with_measured_churn(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_churning_baseline_is_inconclusive_with_measured_churn.fake(method, url, **kwargs)` | 203 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_post_body_carries_the_payload(self)` | 217 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_post_body_carries_the_payload.fake(method, url, **kwargs)` | 220 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapRequestFileTests.test_post_body_rides_the_request_file(self)` | 243 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapRequestFileTests.test_get_without_body_stays_get(self)` | 256 | راجع التنفيذ والـcallers في الملف. |
| `_XssHTTP.__init__(self, encode=False, fail=False, drop_reflection=False)` | 268 | راجع التنفيذ والـcallers في الملف. |
| `_XssHTTP.__call__(self, method, url, **kwargs)` | 274 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests._finding(self)` | 291 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests._run(self, fake, inputs=None)` | 296 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests.test_verbatim_markup_reflection_confirms_and_stops(self)` | 304 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests.test_encoded_reflection_is_not_found(self)` | 315 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests.test_marker_not_reflected_is_not_found_after_one_request(self)` | 322 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests.test_transport_failure_is_inconclusive(self)` | 329 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a20_open_redirect.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_RedirectHTTP.__init__(self, accept=None, fail=False)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_RedirectHTTP.__call__(self, method, url, **kwargs)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectProbeTests._finding(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectProbeTests._run(self, fake, inputs=None)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectProbeTests.test_confirmed_on_canary_location_and_stops_at_first_hit(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectProbeTests.test_second_variant_can_confirm(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectProbeTests.test_all_variants_miss_is_not_found_and_bounded(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectProbeTests.test_full_transport_failure_is_inconclusive(self)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectProbeTests.test_scope_and_required_fields(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectProbeTests.test_registry_whitelist_playbook_and_prefill(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `RedirectParamBridgeTests._persist_param(self, scan_id, host_id, host, path, param)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `RedirectParamBridgeTests._seed(self, param)` | 135 | راجع التنفيذ والـcallers في الملف. |
| `RedirectParamBridgeTests._matches(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `RedirectParamBridgeTests.test_family_params_get_a_suggestion_and_others_do_not(self)` | 147 | راجع التنفيذ والـcallers في الملف. |
| `RedirectParamBridgeTests.test_rerun_does_not_duplicate_matches(self)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `RedirectParamBridgeTests.test_bridge_ignores_other_scans_findings(self)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `InjectionParamBridgeTests._persist_param(self, scan_id, host_id, host, path, param)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `InjectionParamBridgeTests._seed(self, param)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `InjectionParamBridgeTests._matches(self)` | 196 | راجع التنفيذ والـcallers في الملف. |
| `InjectionParamBridgeTests.test_a_value_shaped_param_gets_a_suggestion(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `InjectionParamBridgeTests.test_a_synthetic_param_does_not(self)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `InjectionParamBridgeTests.test_rerun_does_not_duplicate(self)` | 215 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests._param(self, scan_id, host_id, path, param)` | 234 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests._seed(self, path, param)` | 241 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests._ids(self, playbook_id)` | 248 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests.test_unexpected_name_on_a_sqli_route_is_promoted(self)` | 252 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests.test_a_recorded_database_error_promotes_any_name_on_that_route(self)` | 260 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests.test_a_plain_route_without_evidence_is_not_promoted(self)` | 270 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests.test_known_family_names_keep_working(self)` | 276 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests.test_a_param_on_a_redirect_route_is_promoted(self)` | 283 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests.test_a_stored_location_promotes_that_routes_parameters(self)` | 291 | راجع التنفيذ والـcallers في الملف. |
| `GenericPromotionTests.test_a_plain_route_is_not_promoted_for_redirect(self)` | 303 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a21_cors_hygiene.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_CorsHTTP.__init__(self, mode='clean')` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_CorsHTTP.__call__(self, method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `CorsLiveProbeTests._finding(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `CorsLiveProbeTests._run(self, fake, inputs=None)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `CorsLiveProbeTests.test_credentialed_canary_reflection_confirms(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `CorsLiveProbeTests.test_null_origin_with_credentials_confirms(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `CorsLiveProbeTests.test_reflection_without_credentials_is_observation_only(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `CorsLiveProbeTests.test_clean_target_is_not_found(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `CorsLiveProbeTests.test_baseline_failure_is_inconclusive(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `CorsLiveProbeTests.test_scope_and_registry(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `_HygieneHTTP.__init__(self, set_cookie=None, csp=None, hsts=False, redirect_to=None, fail=False, status=200)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `_HygieneHTTP.__call__(self, method, url, **kwargs)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests._finding(self)` | 146 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests._run(self, fake, inputs=None)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_weak_cookie_attributes_confirm_without_values(self)` | 158 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_missing_enforced_csp_confirms(self)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_secure_cookies_and_strict_csp_without_hsts_is_noted(self)` | 176 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_fully_hygienic_https_page_is_not_found(self)` | 184 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_login_redirect_does_not_attribute_login_hygiene_to_target(self)` | 191 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_a_404_error_page_is_not_a_hygiene_verdict(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_http_cookie_without_secure_not_flagged_alone(self)` | 206 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_blank_url_auto_base_and_unreachable_error(self)` | 212 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_transport_failure_is_inconclusive_and_registry(self)` | 227 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests._seed(self)` | 240 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests._seed_no_cache(self)` | 256 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests._matches(self)` | 266 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_cors_hygiene_and_cache_reach_their_playbooks(self)` | 269 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_one_suggestion_per_host_and_rerun_is_stable(self)` | 277 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_no_cache_header_skips_the_cache_suggestion_only(self)` | 287 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_cache_header_in_httpx_header_map_also_counts(self)` | 293 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_has_cache_signal_rejects_missing_or_odd_shapes(self)` | 304 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_private_cache_control_is_not_a_shared_cache_signal(self)` | 314 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostCacheHeaderTests.test_python_probe_captures_only_cache_relevant_headers(self)` | 333 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostCacheHeaderTests.test_python_probe_captures_only_cache_relevant_headers.Response.__enter__(self)` | 341 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostCacheHeaderTests.test_python_probe_captures_only_cache_relevant_headers.Response.__exit__(self, *exc)` | 344 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostCacheHeaderTests.test_python_probe_captures_only_cache_relevant_headers.Response.read(self, amount=-1)` | 347 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a22_upload.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_UploadHTTP.__init__(self, post_code=201, location='/uploads/', body_kind='location', fetch_code=200, content_type='text/html', fetch_fail=False, no_candidate=False, serve_marker=True)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_UploadHTTP.__call__(self, method, url, **kwargs)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests._finding(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests._run(self, fake, inputs=None)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_stored_html_upload_confirms_in_two_requests(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_json_body_candidate_is_used(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_wrong_content_type_is_not_found(self)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_access_denied_upload_is_inconclusive_after_one_request(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_accepted_without_candidate_is_inconclusive(self)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_operator_fetch_url_override(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_fetch_back_failure_is_inconclusive(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_missing_marker_at_the_derived_url_is_inconclusive(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_confirm_is_mandatory(self)` | 135 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_scope_registry_and_whitelist(self)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_prefill_from_endpoint_finding(self)` | 162 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests._seed(self, path)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests._matches(self)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests.test_upload_shaped_endpoint_reaches_the_playbook(self)` | 186 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests.test_non_upload_path_is_ignored(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests.test_query_parameter_names_are_not_upload_paths(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests.test_the_route_named_by_the_word_still_counts(self)` | 208 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests.test_static_asset_file_is_not_an_upload_surface(self)` | 217 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests.test_upload_verb_keeps_a_file_named_path(self)` | 231 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a23_engine.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pb(**over)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_finding(value='widget panel on host', kind='endpoint')` | 30 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredKeywordTests.test_short_declared_keyword_matches(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredKeywordTests.test_short_token_without_declaration_never_matches(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredKeywordTests.test_declared_keyword_shape_is_enforced(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredKeywordTests.test_declared_keywords_are_lowercased_and_deduped(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_force_pair_bypasses_the_keyword_gate(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_force_pair_still_respects_applies_to(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_force_pair_bypasses_the_prior_filter(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_approved_playbook_kinds_reads_approvals(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_match_and_record_applies_the_force_list(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests._seed(self, project_name, software, kev=0, epss=None, acknowledged=0)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_kev_hits_the_cap(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_epss_scales_below_the_cap(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_acknowledged_kev_is_not_a_signal(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_other_project_or_unknown_software_is_neutral(self)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_boost_orders_but_never_admits(self)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_boost_moves_equal_scores_only(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `DismissDownweightTests.test_dismissals_order_but_do_not_change_scores_or_filter(self)` | 186 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a25_wiring.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_lib()` | 21 | راجع التنفيذ والـcallers في الملف. |
| `A25AppliesToTests.test_shipped_declarations(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `A25AppliesToTests.test_iis_fires_on_a_real_tech_finding(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `A25AppliesToTests.test_iis_without_tech_data_fails_closed(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `A25AppliesToTests.test_kind_gates_keep_seeds_green_and_block_others(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `_GraphqlHTTP.__init__(self, mode='vulnerable')` | 83 | راجع التنفيذ والـcallers في الملف. |
| `_GraphqlHTTP.__call__(self, method, url, **kwargs)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests._finding(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests._run(self, fake, inputs=None)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_confirmed_on_one_bounded_post(self)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_200_without_schema_is_not_found_after_both_attempts(self)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_both_transport_failures_are_inconclusive(self)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_url_required_and_scope_enforced(self)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_registry_whitelist_and_playbook(self)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `_IisHTTP.__init__(self, tilde_code=None)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `_IisHTTP.__call__(self, method, url, **kwargs)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests._finding(self)` | 184 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests._run(self, fake, inputs=None)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_differential_is_inconclusive_and_bounded(self)` | 196 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_identical_statuses_are_not_found(self)` | 208 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_blank_url_falls_back_to_base_detection(self)` | 216 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_unreachable_base_is_an_error(self)` | 225 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_registry_whitelist_and_playbook(self)` | 235 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_graphql_playbook_keeps_firing_for_lab_suggestion(self)` | 243 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a27_prefill.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SessionPrefillTests.setUp(self)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `SessionPrefillTests._match(self, playbook='sqlmap-injection-probe')` | 32 | راجع التنفيذ والـcallers في الملف. |
| `SessionPrefillTests._get(self, mid, playbook_mid=None)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `SessionPrefillTests._post(self, mid, data)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `SessionPrefillTests.test_form_offers_names_only_and_never_values(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `SessionPrefillTests.test_selected_session_resolves_server_side(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `SessionPrefillTests.test_selected_session_resolves_server_side.fake_run(project, match_id, playbook_id, finding, inputs, approved_by)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `SessionPrefillTests.test_https_only_session_refuses_cleartext_finding(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `SessionPrefillTests.test_matrix_preview_keeps_cookies_out_of_the_form(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a30_markers.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `MarkerContractTests.test_every_pinned_marker_still_exists_in_checks(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `MarkerContractTests.test_digest_is_stable_and_tool_specific(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `MarkerPinStatusTests.setUp(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `MarkerPinStatusTests._seed(self, approved)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `MarkerPinStatusTests.test_no_snapshot(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `MarkerPinStatusTests.test_legacy_snapshot_without_marker_digest_is_unpinned(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `MarkerPinStatusTests.test_matching_digest_is_pinned(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `MarkerPinStatusTests.test_changed_markers_are_flagged(self)` | 69 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a37_business_logic.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_exchange(method, url)` | 9 | راجع التنفيذ والـcallers في الملف. |
| `PriceReflectTests._run(self, bodies, **inputs)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `PriceReflectTests._run.fake_http(method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `PriceReflectTests.test_reflected_amount_against_unchanged_total_is_inconclusive(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PriceReflectTests.test_total_following_the_tampered_amount_needs_independent_confirmation(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `PriceReflectTests.test_arbitrary_total_field_content_is_not_echoed_as_numeric_evidence(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `PriceReflectTests.test_reflection_without_total_field_is_inconclusive(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `PriceReflectTests.test_no_reflection_is_not_found(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `PriceReflectTests.test_non_numeric_amount_is_refused_before_network(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `PriceReflectTests.test_playbook_is_suggest_only_and_keyword_tagged(self)` | 82 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a38_session_workflow.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_serve(handler_cls)` | 9 | راجع التنفيذ والـcallers في الملف. |
| `_fixation_handler(adopt: bool)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_fixation_handler.Handler._send(self, code, headers=())` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_fixation_handler.Handler.do_GET(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_fixation_handler.Handler.do_POST(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_fixation_handler.Handler.log_message(self, *args)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `URLParamFixationTests.setUp(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `URLParamFixationTests._run(self, adopt)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `URLParamFixationTests.test_url_seeded_id_adoption_is_confirmed(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `URLParamFixationTests.test_ignored_url_id_stays_not_found(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests.setUp(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests._server(self, old_status)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests._server.Handler.do_GET(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests._server.Handler.log_message(self, *args)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests._run(self, old_status, **extra)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests.test_still_valid_old_cookie_is_confirmed(self)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests.test_rejected_old_cookie_is_not_found(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests.test_login_redirect_counts_as_invalidated(self)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests.test_confirmation_and_cookie_validation_are_enforced(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `InvalidationReplayTests.test_playbook_wiring(self)` | 131 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a39_a40_ws_token.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_App.__init__(self)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `_App.__call__(self, scope, receive, send)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_call(guard, headers, kind='http', method='GET', peer='203.0.113.9')` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_call.receive()` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_call.send(message)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_status(sent)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `_basic(token='fixture-secret')` | 45 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests._guard(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests.test_http_basic_sets_the_httponly_ws_cookie(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests.test_ws_handshake_accepts_the_cookie_without_basic(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests.test_ws_handshake_rejects_bad_or_absent_cookie(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests.test_ws_cross_origin_is_refused_even_with_the_cookie(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests.test_fail_closed_env_requires_origin_only_when_explicit(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests.test_http_no_token_mode_loopback_needs_no_cookie_or_origin(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests.test_ws_requires_origin_even_with_valid_auth_and_strict_env_disabled(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests.test_loopback_ws_requires_origin_without_token(self)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `WSTokenCookieTests.test_browser_cookie_roundtrip_and_missing_origin_on_real_ws_route(self)` | 150 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a41_persistence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AdapterPersistenceTests.setUp(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `AdapterPersistenceTests.disable(self, name='sqlmap')` | 23 | راجع التنفيذ والـcallers في الملف. |
| `AdapterPersistenceTests.test_restart_and_actual_fresh_interpreter_stay_blocked(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `AdapterPersistenceTests.test_corrupt_state_blocks_and_does_not_silently_reset(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `AdapterPersistenceTests.test_safe_preflight_clears_only_the_reverified_adapter(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `AdapterPersistenceTests.test_live_acceptance_does_not_clear_disable(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `AdapterPersistenceTests.test_approving_unsafe_snapshot_cannot_bless_missing_required_flags(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `AdapterPersistenceTests.test_writers_do_not_lose_other_process_decisions(self)` | 77 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a6_jwt_controls.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `JWTControlsTests.run_case(self, responses)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `JWTControlsTests.test_both_unsigned_shapes_and_rejecting_controls_confirm_only_matching_private_body(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `JWTControlsTests.test_any_bearer_soft_fail_is_inconclusive(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `JWTControlsTests.test_bad_original_status_or_same_denial_body_stops_before_unsigned_probes(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `JWTControlsTests.test_only_two_explicit_rejections_produce_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `JWTControlsTests.test_query_transport_keeps_the_same_controls(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `JWTControlsTests.test_unknown_transport_is_refused_without_requests(self)` | 56 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a9_a10_a14.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `RedactEncodingTests.test_literal_and_percent_variants(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `RedactEncodingTests.test_html_unicode_and_base64_variants(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `RedactEncodingTests.test_short_values_and_empty_secret_list(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `RenderBoundaryTests._seed_finding(self, value)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `RenderBoundaryTests._client(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `RenderBoundaryTests.test_finding_page_masks_credential_shaped_values(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `RenderBoundaryTests.test_live_findings_api_redacts_values(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `RenderBoundaryTests.test_report_export_stays_redacted(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `ReproductionDraftTests._seed(self)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `ReproductionDraftTests.test_draft_rendered_as_editable_textarea(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `ReproductionDraftTests.test_saved_assessment_wins_over_the_draft(self)` | 118 | راجع التنفيذ والـcallers في الملف. |

## tests/test_absence_evidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `finding(fid: int, *, status=200, content_type='text/html; charset=utf-8', headers=None, path='/login.aspx', forms=None)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceTokenTests.test_both_missing_headers_are_emitted(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceTokenTests.test_a_present_header_is_not_reported_absent(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceTokenTests.test_a_non_html_response_claims_no_absence(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceTokenTests.test_an_error_page_claims_no_absence(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceTokenTests.test_a_page_with_no_action_claims_no_absence(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceTokenTests.test_a_form_of_hidden_fields_only_is_not_an_action(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingReachabilityTests.setUpClass(cls)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingReachabilityTests.suggested(self, fid, **kw)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingReachabilityTests.test_a_frameable_page_is_suggested(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingReachabilityTests.test_a_protected_page_is_not_suggested(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingReachabilityTests.test_csp_frame_ancestors_is_not_claimed_frameable(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingReachabilityTests.test_csp_without_frame_ancestors_is_still_frameable(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingReachabilityTests.test_the_draft_declares_the_claim(self)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `RequiredHeaderTests._draft(self, **kw)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `RequiredHeaderTests.test_the_header_is_a_hard_gate(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `RequiredHeaderTests.test_the_gate_is_the_only_difference(self)` | 149 | راجع التنفيذ والـcallers في الملف. |
| `RequiredHeaderTests.test_the_mvc_draft_stays_quiet_on_a_banner_only_finding(self)` | 167 | راجع التنفيذ والـcallers في الملف. |

## tests/test_account_setup.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_server(*, status=200, body=None, redirect=False)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `_server.Handler._send(self, code, payload, headers=())` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_server.Handler.do_GET(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_server.Handler.do_POST(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_server.Handler.log_message(self, *args)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupTests.setUp(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupTests._register(self, *, fields=None, encoding='json', **server_kw)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupTests.test_json_signup_sends_one_post_with_the_password_only_in_the_body(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupTests.test_form_signup_uses_form_encoding(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupTests.test_a_redirect_is_not_followed(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupTests.test_a_rejection_is_reported_honestly(self)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupTests.test_a_2xx_failure_body_is_not_called_success(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupTests.test_out_of_scope_signup_is_refused_before_a_request(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupTests.test_the_password_cannot_be_supplied_as_a_normal_field(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupCliTests.test_there_is_no_password_flag_in_argv(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupCliTests.test_the_password_comes_from_the_environment(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupCliTests.test_secret_looking_fields_are_refused(self)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `AccountSetupCliTests.test_confirmation_is_required(self)` | 139 | راجع التنفيذ والـcallers في الملف. |

## tests/test_active_web.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Handler.log_message(self, *args)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_Handler._send(self, status: int, body: bytes=b'', headers: dict | None=None)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_Handler._json(self, status: int, payload: dict, headers: dict | None=None)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_Handler.do_GET(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_Handler.do_POST(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.setUpClass(cls)` | 180 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.tearDownClass(cls)` | 187 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.setUp(self)` | 191 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests._run(self, **kwargs)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.test_detects_active_families(self)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.test_clean_target_has_no_findings(self)` | 221 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.test_safe_profile_never_runs_a_gated_family(self)` | 227 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.test_gated_profile_stays_behind_the_mutation_gate(self)` | 239 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.test_gate_refusal_skips_state_changing_checks(self)` | 252 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.test_request_budget_is_hard(self)` | 261 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebTests.test_scope_transport_preserves_post_body_and_headers(self)` | 266 | A Request already in scope must not be downgraded to a bare GET. |

## tests/test_active_web_controls.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ActiveWebControlTests.setUp(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebControlTests.tearDown(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebControlTests.test_safe_default_is_in_normal_scan_and_full_is_opt_in(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebControlTests.test_config_selects_safe_only_for_default(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebControlTests.test_disable_toggle_is_per_check_and_validates_ids(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebControlTests.test_scope_refusal_is_a_block_not_an_error(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebControlTests.test_scope_refusal_is_a_block_not_an_error.opener(req, timeout=0)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebControlTests.test_history_round_trip(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebControlTests.test_api_catalog_toggle_and_manual_wiring(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `ActiveWebControlTests.test_page_rejects_unknown_check(self)` | 114 | راجع التنفيذ والـcallers في الملف. |

## tests/test_active_web_graphql_post.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Handler.log_message(self, *_args)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_Handler._send(self, status: int, payload: dict, headers: dict | None=None)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_Handler.do_GET(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `_Handler.do_POST(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlPostIntrospectionTests.setUpClass(cls)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlPostIntrospectionTests.tearDownClass(cls)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlPostIntrospectionTests.setUp(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlPostIntrospectionTests.test_post_only_introspection_is_detected(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlPostIntrospectionTests.test_ordinary_post_checks_stay_behind_the_mutation_gate(self)` | 92 | راجع التنفيذ والـcallers في الملف. |

## tests/test_active_web_meta_refresh.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Handler.log_message(self, *args)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_Handler.do_GET(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `MetaRefreshRedirectTests.setUpClass(cls)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `MetaRefreshRedirectTests.tearDownClass(cls)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `MetaRefreshRedirectTests.setUp(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `MetaRefreshRedirectTests.test_meta_refresh_to_an_external_host_confirms(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `MetaRefreshRedirectTests.test_same_origin_meta_refresh_is_not_a_finding(self)` | 73 | راجع التنفيذ والـcallers في الملف. |

## tests/test_adapters.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_ffuf_flag_gone()` | 22 | راجع التنفيذ والـcallers في الملف. |
| `AdapterRegistryTests.test_inventory_matches_collector_bins(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `AdapterRegistryTests.test_inventory_matches_collector_bins.tokens(entries)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `AdapterRegistryTests.test_budget_kind_matches_shell_policy(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `AdapterRegistryTests.test_probes_are_local_introspection(self)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `AdapterRegistryTests.test_every_contract_is_satisfiable_by_synthetic_help(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `AdapterRegistryTests.test_parser_contract_coverage_map(self)` | 124 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.setUp(self)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_bounded_sqlmap_is_admitted_by_its_metered_transport(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_without_the_gateway_the_bounded_shape_stays_blocked(self)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_acceptance_alone_never_admits_unbounded_commands(self)` | 160 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_dalfox_needs_both_gateway_and_acceptance(self)` | 171 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_other_bounded_profiles(self)` | 191 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_local_and_introspection_paths_unaffected(self)` | 211 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_live_verified_resolves_binary_stems_to_contracts(self)` | 216 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.setUp(self)` | 224 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests._snap(self)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_missing_binary(self)` | 236 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_nonzero_exit_is_probe_failed(self)` | 242 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_failure_reason_keeps_the_tool_error(self)` | 256 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_failure_without_stderr_keeps_the_plain_reason(self)` | 271 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_failure_tail_is_bounded(self)` | 277 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_timeout_disables(self)` | 281 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_help_exit_ok_accepts_usage_after_a_nonzero_exit(self)` | 299 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_help_exit_ok_still_requires_identity(self)` | 309 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_help_exit_ok_still_requires_every_required_flag(self)` | 317 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_other_contracts_still_reject_a_nonzero_exit(self)` | 325 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_foreign_httpx_cli_is_explicit_failure(self)` | 331 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_version_probe_overrides_a_decimal_from_help_text(self)` | 341 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_version_probe_failure_keeps_the_help_derived_version(self)` | 358 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_first_probe_with_missing_flag_is_refused(self)` | 369 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_first_seen_then_ok_against_pinned_snapshot(self)` | 379 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_drift_warn_keeps_pinned_caps_then_approve_promotes(self)` | 395 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_drift_unsafe_disables_adapter_and_shell_refuses(self)` | 426 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_cache_avoids_repeated_spawns(self)` | 456 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_cache_avoids_repeated_spawns.fake_run(cmd, timeout=None)` | 459 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_real_bounded_process_probe(self)` | 471 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_ensure_collectors_probes_unique_binaries(self)` | 480 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_ensure_collectors_probes_unique_binaries.fake_verify(names, force=False)` | 483 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests.setUp(self)` | 494 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests._finding(self)` | 503 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests._match(self, playbook_id, status='suggested')` | 508 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests.test_run_check_refuses_when_adapter_disabled(self)` | 516 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests.test_ffuf_job_refuses_when_ffuf_disabled(self)` | 534 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceTests.setUp(self)` | 552 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceTests.test_default_claim_admits_no_live_coverage(self)` | 561 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceTests.test_live_acceptance_is_explicit_and_evidenced(self)` | 564 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceTests.test_contract_probe_passing_never_claims_live(self)` | 577 | راجع التنفيذ والـcallers في الملف. |
| `LiveExternalProbeTests.test_nmap_probe_on_real_binary(self)` | 591 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceGuardTests.setUp(self)` | 606 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceGuardTests.test_usage_template_is_refused(self)` | 613 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceGuardTests.test_placeholder_counter_is_refused(self)` | 620 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceGuardTests.test_todo_marker_is_refused(self)` | 625 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceGuardTests.test_real_note_is_recorded_and_admits_the_tool(self)` | 629 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceGuardTests.test_revoke_closes_the_gate_again(self)` | 635 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceGuardTests.test_revoke_unknown_tool_is_an_error(self)` | 641 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceGuardTests.test_revoke_resolves_a_binary_stem(self)` | 645 | راجع التنفيذ والـcallers في الملف. |
| `PerHostSnapshotTests.setUp(self)` | 655 | راجع التنفيذ والـcallers في الملف. |
| `PerHostSnapshotTests._write_legacy(self, tools)` | 667 | راجع التنفيذ والـcallers في الملف. |
| `PerHostSnapshotTests.test_migration_carries_only_this_hosts_entries(self)` | 670 | راجع التنفيذ والـcallers في الملف. |
| `PerHostSnapshotTests.test_migration_drops_a_note_recorded_on_another_host(self)` | 684 | راجع التنفيذ والـcallers في الملف. |
| `PerHostSnapshotTests.test_migration_keeps_a_note_that_names_this_host(self)` | 691 | راجع التنفيذ والـcallers في الملف. |
| `PerHostSnapshotTests.test_migration_writes_the_host_file_and_leaves_the_shared_one(self)` | 700 | راجع التنفيذ والـcallers في الملف. |
| `PerHostSnapshotTests.test_a_legacy_file_from_another_directory_is_ignored(self)` | 708 | راجع التنفيذ والـcallers في الملف. |
| `SnapshotPathTests.test_default_snapshot_is_per_platform(self)` | 719 | راجع التنفيذ والـcallers في الملف. |
| `VersionParsingTests.test_ip_octets_are_not_versions(self)` | 730 | راجع التنفيذ والـcallers في الملف. |
| `VersionParsingTests.test_a_real_version_after_an_ip_is_found(self)` | 733 | راجع التنفيذ والـcallers في الملف. |
| `VersionParsingTests.test_httpx_asks_for_its_version_banner(self)` | 736 | راجع التنفيذ والـcallers في الملف. |
| `ApproveDriftCliTests.setUp(self)` | 742 | راجع التنفيذ والـcallers في الملف. |
| `ApproveDriftCliTests.test_the_review_flag_is_parsed(self)` | 749 | راجع التنفيذ والـcallers في الملف. |
| `ApproveDriftCliTests.test_approving_without_an_observed_snapshot_is_an_error(self)` | 754 | راجع التنفيذ والـcallers في الملف. |
| `ScanHostNoteTests.test_all_missing_is_reported_as_one_line(self)` | 763 | راجع التنفيذ والـcallers في الملف. |
| `ScanHostNoteTests.test_one_installed_scanner_suppresses_the_note(self)` | 767 | راجع التنفيذ والـcallers في الملف. |
| `ScanHostNoteTests.test_the_budget_refusal_names_the_missing_toolchain(self)` | 772 | راجع التنفيذ والـcallers في الملف. |
| `SearchsploitUsageExitTests.test_usage_after_exit_two_is_accepted(self)` | 779 | راجع التنفيذ والـcallers في الملف. |
| `SearchsploitUsageExitTests.test_every_other_tool_still_requires_a_zero_exit(self)` | 782 | راجع التنفيذ والـcallers في الملف. |

## tests/test_api_specs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `FakeResponse.__init__(self, status, body)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `FakeResponse.__enter__(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `FakeResponse.__exit__(self, *exc)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `FakeResponse.read(self, amount=-1)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `FakeTransport.__init__(self, project, pages)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `FakeTransport.__call__(self, url, *args, **kwargs)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `SpecCase.setUp(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `SpecCase._import(self, doc=PETSTORE, label='petstore', **kwargs)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `SpecCase._record(self, result)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `SpecCase._endpoint_rows(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiImportTests.test_get_and_post_on_one_path_are_two_entities(self)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiImportTests.test_values_defaults_never_become_stored_credentials(self)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiImportTests.test_unresolved_internal_ref_marks_partial(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiImportTests.test_local_import_never_touches_network(self)` | 146 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiImportTests.test_dedup_keeps_every_source(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiImportTests.test_document_validation(self)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiImportTests.test_external_ref_out_of_scope_is_never_fetched(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiImportTests.test_external_ref_in_scope_fetched_with_caps(self)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiImportTests.test_fetch_openapi_is_scope_checked(self)` | 203 | راجع التنفيذ والـcallers في الملف. |
| `GraphQLTests._schema_response(self)` | 215 | راجع التنفيذ والـcallers في الملف. |
| `GraphQLTests.test_introspection_operations_recorded(self)` | 226 | راجع التنفيذ والـcallers في الملف. |
| `GraphQLTests.test_introspection_disabled_is_not_absence_of_api(self)` | 242 | راجع التنفيذ والـcallers في الملف. |
| `WellKnownTests._config(self)` | 257 | راجع التنفيذ والـcallers في الملف. |
| `WellKnownTests.test_openid_configuration_endpoints_become_operations(self)` | 264 | راجع التنفيذ والـcallers في الملف. |
| `WellKnownTests.test_missing_files_give_explicit_coverage(self)` | 282 | راجع التنفيذ والـcallers في الملف. |
| `SourcemapReconstructTests._map(self, sources, contents, **extra)` | 294 | راجع التنفيذ والـcallers في الملف. |
| `SourcemapReconstructTests.test_sources_written_inside_store(self)` | 298 | راجع التنفيذ والـcallers في الملف. |
| `SourcemapReconstructTests.test_traversal_writes_nothing_outside_store(self)` | 308 | راجع التنفيذ والـcallers في الملف. |
| `SourcemapReconstructTests.test_source_root_traversal_also_refused(self)` | 323 | راجع التنفيذ والـcallers في الملف. |
| `SourcemapReconstructTests.test_corrupt_sections_and_caps_are_explicit(self)` | 331 | راجع التنفيذ والـcallers في الملف. |
| `SourcemapReconstructTests.test_reconstruction_is_evidence_only_and_never_executed(self)` | 346 | راجع التنفيذ والـcallers في الملف. |
| `ApiSpecsWebTests._client(self)` | 356 | راجع التنفيذ والـcallers في الملف. |
| `ApiSpecsWebTests.test_page_lists_operations(self)` | 361 | راجع التنفيذ والـcallers في الملف. |
| `ApiSpecsWebTests.test_local_import_via_web_is_passive(self)` | 371 | راجع التنفيذ والـcallers في الملف. |
| `ApiSpecsWebTests.test_active_actions_require_consent_and_scope(self)` | 383 | راجع التنفيذ والـcallers في الملف. |

## tests/test_auth_crawl_har.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `FakeResponse.__init__(self, status, final_url, body)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `FakeResponse.__enter__(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `FakeResponse.__exit__(self, *exc)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `FakeResponse.read(self, amount=-1)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `FakeResponse.geturl(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `FakeTransport.__init__(self, project, pages, refused=())` | 50 | راجع التنفيذ والـcallers في الملف. |
| `FakeTransport.__call__(self, url, *args, **kwargs)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `FakeTransport.cookies_for(self, host)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlCase.setUp(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlCase._role_pages(self, cookie)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `SessionStoreTests.test_save_list_and_delete_never_expose_cookie_values(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `SessionStoreTests.test_save_update_and_unknown_session(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `SessionStoreTests.test_cookie_validation(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `SessionStoreTests.test_host_validation(self)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `SessionStoreTests.test_jar_is_host_locked(self)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `SessionStoreTests.test_https_only_session_denies_http_jar(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `SessionStoreTests.test_redact_text_masks_credentials(self)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests._crawl(self, fake, name, **kwargs)` | 177 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_crawl_requires_run_context(self)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_cookies_only_for_bound_host_and_never_mixed(self)` | 185 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_cookies_only_for_bound_host_and_never_mixed.table(cookie)` | 192 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_login_expiry_aborts_without_attempting_login(self)` | 203 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_mid_crawl_expiry_after_repeated_401(self)` | 215 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_out_of_scope_redirect_is_refused_and_counted(self)` | 224 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_page_caps_stop_the_crawl(self)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_depth_cap_limits_discovery(self)` | 249 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_run_pair_role_diff_persists_candidates_not_verdicts(self)` | 259 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_run_pair_rejects_mismatched_or_identical_sessions(self)` | 292 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_run_pair_accepts_default_port_spelling_variants(self)` | 299 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_run_pair_accepts_default_port_spelling_variants.stub_crawl(project, name, **kwargs)` | 305 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_failed_https_is_never_retried_in_cleartext(self)` | 316 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_failed_https_is_never_retried_in_cleartext.DowngradeProbe.__call__(self, url, *args, **kwargs)` | 322 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_https_only_session_never_sends_cookies_over_http(self)` | 338 | راجع التنفيذ والـcallers في الملف. |
| `AuthCrawlTests.test_cleartext_http_seed_is_logged_loudly(self)` | 353 | راجع التنفيذ والـcallers في الملف. |
| `_har_file(tmp, entries)` | 362 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests.setUp(self)` | 370 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests._entry(self, url, method='GET', status=200, headers=(), cookies=(), body=None)` | 374 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests._fixture_entries(self)` | 386 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests.test_import_is_fully_passive_with_zero_network(self)` | 396 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests.test_secrets_never_reach_storage_or_summary(self)` | 411 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests.test_provenance_and_session_label_are_recorded(self)` | 430 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests.test_out_of_scope_file_is_discovery_only(self)` | 448 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests.test_caps_and_validation(self)` | 457 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests.test_traversal_label_rejected_before_any_write(self)` | 481 | راجع التنفيذ والـcallers في الملف. |
| `HarImportTests.test_malformed_entries_skip_individually_without_abort(self)` | 490 | راجع التنفيذ والـcallers في الملف. |
| `SessionsWebTests._client(self)` | 514 | راجع التنفيذ والـcallers في الملف. |
| `SessionsWebTests.test_page_lists_sessions_without_cookie_values(self)` | 519 | راجع التنفيذ والـcallers في الملف. |
| `SessionsWebTests.test_save_and_delete_via_web(self)` | 528 | راجع التنفيذ والـcallers في الملف. |
| `SessionsWebTests.test_crawl_via_web_records_candidates(self)` | 543 | راجع التنفيذ والـcallers في الملف. |
| `SessionsWebTests.test_save_session_with_https_only_checkbox(self)` | 554 | راجع التنفيذ والـcallers في الملف. |
| `SessionsWebTests.test_har_upload_ragged_entries_survive_and_bad_label_gets_400(self)` | 563 | راجع التنفيذ والـcallers في الملف. |
| `SessionsWebTests.test_har_upload_via_web_is_passive_and_never_creates_sessions(self)` | 582 | راجع التنفيذ والـcallers في الملف. |

## tests/test_auth_stage.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_AuthHandler.log_message(self, *args)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_AuthHandler.do_GET(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests.setUpClass(cls)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests.tearDownClass(cls)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests.setUp(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests.tearDown(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests._session(self, host: str | None=None, *, https_only: bool=False)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests.test_bound_bearer_is_attached_to_the_real_request(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests.test_wrong_host_never_receives_the_token(self)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests.test_https_only_session_is_refused_over_cleartext_http(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests.test_explicit_request_headers_win_over_the_run_session(self)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `AuthStageTests.test_no_session_keeps_the_request_anonymous(self)` | 114 | راجع التنفيذ والـcallers في الملف. |

## tests/test_authlogin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_server(*, accept=True, verdict='normal', require_submit=False)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `_server.Handler._send(self, code, body='', headers=())` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_server.Handler.do_GET(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `_server.Handler.do_POST(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `_server.Handler.log_message(self, *args)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.setUp(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests._login(self, **kw)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_a_successful_login_returns_a_session(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_a_submit_gated_login_is_accepted(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_a_button_submit_control_is_parsed(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_hidden_state_is_echoed_back(self)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_a_rejected_login_is_reported_as_rejected(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_an_unclear_response_is_ambiguous_not_a_guess(self)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_the_password_never_appears_in_the_result(self)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_the_password_never_reaches_the_session_store(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_saving_a_rejected_login_is_refused(self)` | 147 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_a_page_without_a_credential_form_is_an_error(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_a_page_without_a_credential_form_is_an_error.Handler.do_GET(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_a_page_without_a_credential_form_is_an_error.Handler.log_message(self, *args)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_auto_uses_json_for_a_non_html_login_endpoint(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_auto_uses_json_for_a_non_html_login_endpoint.Handler._send(self, code, body, content_type)` | 177 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_auto_uses_json_for_a_non_html_login_endpoint.Handler.do_GET(self)` | 185 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_auto_uses_json_for_a_non_html_login_endpoint.Handler.do_POST(self)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_auto_uses_json_for_a_non_html_login_endpoint.Handler.log_message(self, *args)` | 195 | راجع التنفيذ والـcallers في الملف. |
| `LoginTests.test_a_credential_change_form_is_not_a_login_form(self)` | 211 | راجع التنفيذ والـcallers في الملف. |
| `CliLoginTests.setUp(self)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `CliLoginTests._args(self, **kw)` | 237 | راجع التنفيذ والـcallers في الملف. |
| `CliLoginTests.test_a_password_on_the_command_line_is_not_a_supported_input(self)` | 244 | راجع التنفيذ والـcallers في الملف. |
| `CliLoginTests.test_the_password_comes_from_a_file(self)` | 252 | راجع التنفيذ والـcallers في الملف. |
| `CliLoginTests.test_the_password_comes_from_the_environment(self)` | 259 | راجع التنفيذ والـcallers في الملف. |
| `CliLoginTests.test_no_password_source_is_an_error(self)` | 267 | راجع التنفيذ والـcallers في الملف. |
| `CliLoginTests.test_no_login_url_means_no_change(self)` | 272 | راجع التنفيذ والـcallers في الملف. |
| `CliLoginTests.test_a_failed_login_leaves_the_scan_anonymous(self)` | 276 | راجع التنفيذ والـcallers في الملف. |
| `CliLoginTests.test_a_successful_login_hands_the_scan_a_session_name(self)` | 295 | راجع التنفيذ والـcallers في الملف. |

## tests/test_authz.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `matrix_inputs(base, variant='horizontal')` | 9 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.setUp(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.test_horizontal_vertical_tenant_anonymous_and_secure(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.test_missing_confirmation_stale_preview_and_scope_refuse_before_network(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.test_matrix_cap_and_identity_validation(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.test_known_id_mutations_and_exact_cap(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.test_transport_cap_and_redirect_do_not_leak_sessions(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.test_declared_method_is_preview_bound(self)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.test_evidence_carries_the_observed_row_matrix(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.test_dead_cookie_is_named_in_the_inconclusive_summary(self)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `AuthorizationTests.test_web_preview_is_separate_and_execution_is_audited(self)` | 155 | راجع التنفيذ والـcallers في الملف. |

## tests/test_authz_capture_url.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TestAuthzCaptureUrl.test_valid_url(self)` | 9 | راجع التنفيذ والـcallers في الملف. |
| `TestAuthzCaptureUrl.test_malformed_url_is_none(self)` | 15 | راجع التنفيذ والـcallers في الملف. |

## tests/test_authz_matrix.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Response.__init__(self, status: int, payload, headers: dict | None=None)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_Response.read(self, *_args)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_Response.geturl(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__enter__(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__exit__(self, *_args)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `_Fixture.__call__(self, req, timeout=10)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.setUp(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.tearDown(self)` | 135 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests._route(self, path: str)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests._run(self, **kwargs)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_object_id_is_linked_to_the_session_that_received_it(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_bola_candidate_requires_the_peer_to_receive_the_owner_object(self)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_public_object_is_recorded_as_unauthenticated_not_bola(self)` | 186 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_shared_feed_is_not_reported_as_bola(self)` | 193 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_route_selection_is_fair_across_gateway_prefixes(self)` | 205 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_prefixed_concrete_routes_rank_before_templates(self)` | 221 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_same_origin_trailing_slash_redirect_is_followed_once(self)` | 229 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_redirect_to_another_origin_is_never_followed(self)` | 240 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_slash_redirect_requires_the_same_path(self)` | 245 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_each_scan_keeps_its_own_object_id_observations(self)` | 256 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_legacy_object_id_table_is_rebuilt_with_scan_scoped_key(self)` | 271 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_path_literals_do_not_claim_ownership(self)` | 290 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_resource_families_get_their_own_selection_slot(self)` | 298 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_capture_proven_routes_are_selected_first(self)` | 315 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_server_side_action_get_routes_are_not_replayed(self)` | 335 | راجع التنفيذ والـcallers في الملف. |
| `AuthzMatrixTests.test_missing_peer_session_sends_no_request(self)` | 346 | راجع التنفيذ والـcallers في الملف. |

## tests/test_backup_wsdl_checks.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Stub.__init__(self, responder, host='example.test')` | 11 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__.fake_http(method, url, **kw)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__exit__(self, *exc)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest._run(self, responder)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_source_backup_confirms(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_source_backup_confirms.responder(method, url, kw)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_soft_404_equal_body_is_ignored(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_soft_404_equal_body_is_ignored.responder(method, url, kw)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_all_missing_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_all_missing_is_not_found.responder(method, url, kw)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_control_failure_is_inconclusive(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_control_failure_is_inconclusive.responder(method, url, kw)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_never_more_than_ten_candidates(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `BackupFileTest.test_never_more_than_ten_candidates.responder(method, url, kw)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `WsdlTest._run(self, responder, url='https://example.test/ws_soap.php')` | 84 | راجع التنفيذ والـcallers في الملف. |
| `WsdlTest.test_definitions_document_confirms(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `WsdlTest.test_html_answer_is_not_found(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `WsdlTest.test_wsdl_suffix_added_once(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `WsdlTest.test_wsdl_suffix_added_once.responder(method, url, kw)` | 101 | راجع التنفيذ والـcallers في الملف. |

## tests/test_body_format_guard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pb(indicator, context=None, *, steps=None, pid='t-guard', **over)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_finding(value, *, path=None, raw=None)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_response(formats, *, content_type='application/json', headers=None, final_url=None)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationCopyTests.test_html_page_quoting_an_openapi_spec_is_not_evidence(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationCopyTests.test_json_service_answer_is_still_evidence(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationCopyTests.test_html_native_format_is_not_guarded(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingHeaderTests.setUp(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingHeaderTests._score(self, content_type, headers)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingHeaderTests.test_pasted_xml_sample_without_service_headers_is_not_evidence(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingHeaderTests.test_aws_headers_keep_the_real_listing(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingHeaderTests.test_minio_header_keeps_a_compatible_listing(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingHeaderTests.test_guard_helpers(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationRouteTests._score(self, pid, indicator, route, formats, content_type, headers=None)` | 149 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationRouteTests.test_plain_text_sample_file_is_not_evidence(self)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationRouteTests.test_json_doc_page_is_not_evidence(self)` | 164 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationRouteTests.test_the_real_service_route_keeps_firing(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationRouteTests.test_renamed_positive_under_download_is_kept(self)` | 180 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationRouteTests.test_api_docs_file_route_is_not_a_docs_directory(self)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationRouteTests.test_query_string_is_not_read_as_a_route(self)` | 198 | راجع التنفيذ والـcallers في الملف. |
| `DocumentationRouteTests.test_guard_accepts_a_path_argument(self)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `FormatIdentityTests.test_strong_id_only_format_is_in_the_evidence_inventory(self)` | 220 | راجع التنفيذ والـcallers في الملف. |
| `FormatIdentityTests.test_weak_id_only_format_is_not_identity_evidence(self)` | 229 | راجع التنفيذ والـcallers في الملف. |

## tests/test_bridge_queue.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `MultiClassTests.test_an_injection_shaped_reflective_slot_is_two_questions(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `MultiClassTests.test_sink_classes_stay_single(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `MultiClassTests.test_a_plain_reflective_slot_is_still_one_question(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `MultiClassTests.test_a_hidden_or_unknown_slot_is_not_queued(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `MultiClassTests.test_a_declared_sqli_route_promotes_an_unlisted_parameter(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `MultiClassTests.test_redirect_names_are_matched_by_shape_not_only_exact_name(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `MultiClassTests.test_a_redirect_named_select_is_a_candidate(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `ProbeKeyTests.test_two_pages_with_the_same_form_action_are_one_probe(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `ProbeKeyTests.test_two_parameters_on_one_page_are_two_probes(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `ProbeKeyTests.test_two_classes_on_one_parameter_are_two_probes(self)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `ProbeKeyTests.test_a_missing_action_path_falls_back_to_the_page(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `ProbeKeyTests.test_trailing_slashes_fold(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `PlaybookNameTests.test_the_single_class_mapping_is_unchanged(self)` | 111 | راجع التنفيذ والـcallers في الملف. |

## tests/test_browser_auth.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Detector.probes(self, candidate: Candidate)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `_Detector.evaluate(self, probe: Probe, obs: Observation)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `_Manager.__init__(self, config, guard, cookies=None, headers=None)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `_Manager.__enter__(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `_Manager.__exit__(self, *exc)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `_Manager.observe(self, url, token, action='')` | 64 | راجع التنفيذ والـcallers في الملف. |
| `BrowserAuthTests.setUp(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `BrowserAuthTests.test_bearer_becomes_authorization_header(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `BrowserAuthTests.test_foreign_host_is_refused(self)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `BrowserAuthTests.test_runner_passes_headers_to_manager(self)` | 90 | راجع التنفيذ والـcallers في الملف. |

## tests/test_browser_discovery.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Page.__init__(self, links=None)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Page.evaluate(self, script, arg=None)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_Page.wait_for_timeout(self, milliseconds)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `ParseLinksTests.test_only_safe_same_origin_navigation_links_survive(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `ParseLinksTests.test_missing_url_is_resolved_against_the_origin(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `ParseLinksTests.test_malformed_input_is_ignored(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `NavigatorTests.test_opens_each_dom_link_and_settles_between_them(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `NavigatorTests.test_re_reads_dom_and_adds_new_links_without_duplicates(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `NavigatorTests.test_re_reads_dom_and_adds_new_links_without_duplicates.evaluate(script, arg=None)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `NavigatorTests.test_failed_click_is_reported_and_other_links_continue(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `NavigatorTests.test_click_policy_accepts_safe_same_origin_paths_only(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `NavigatorTests.test_evaluate_failure_is_bounded(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `NavigatorTests.test_max_links_is_a_hard_bound(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `NavigatorTests.test_path_links_are_opened_too(self)` | 138 | راجع التنفيذ والـcallers في الملف. |

## tests/test_browser_discovery_collector.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Engine.__init__(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_Engine._deduped(self, project, hostname, playbook_id, service_id=None)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_project(root: Path)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `RegistrationTests.test_collector_is_registered_and_opt_in_only(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `PersistenceTests.test_endpoint_and_inputs_use_existing_db_apis(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `PersistenceTests.test_findings_carry_url_and_param_for_prefill(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `BridgeTests._seed(self, project, scan_id, param, path, url)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `BridgeTests.test_identifier_and_boolean_parameters_get_assisted_suggestions(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `BridgeTests._seed_path_param(self, project, scan_id, param, path, url)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `BridgeTests.test_path_parameter_is_not_prefilled_as_a_query(self)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `BridgeTests.test_idor_result_does_not_claim_param_prefill(self)` | 175 | راجع التنفيذ والـcallers في الملف. |
| `BridgeTests.test_non_browser_findings_are_ignored(self)` | 192 | راجع التنفيذ والـcallers في الملف. |

## tests/test_browser_guard_port.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_guard(allowlist)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `SplitAuthorityTests.test_bare_host_has_no_port(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `SplitAuthorityTests.test_host_and_port(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `SplitAuthorityTests.test_wildcard_stays_host_only(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `GuardPortTests.test_named_port_is_exact(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `GuardPortTests.test_default_ports_are_compared_as_ports(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `GuardPortTests.test_bare_host_still_means_any_port(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `GuardPortTests.test_wildcard_entry(self)` | 50 | راجع التنفيذ والـcallers في الملف. |

## tests/test_browser_layer.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_ConfigCase.setUp(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `_ConfigCase.write(self, **changes)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `_ConfigCase.load(self, **changes)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `ConfigTests.test_empty_allowlist_is_a_hard_error(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `ConfigTests.test_allow_host_can_extend_but_not_replace_the_file(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `ConfigTests.test_non_safe_method_needs_explicit_run_flag(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `ConfigTests.test_unknown_key_is_rejected_not_ignored(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `ConfigTests.test_overrides_change_one_value(self)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `ConfigTests.test_missing_config_is_an_error(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `ConfigTests.test_downloads_must_stay_disabled(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests._Route.__init__(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests._Route.abort(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests._Route.continue_(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests._Request.__init__(self, url, method='GET', resource_type='document')` | 117 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.guard(self, **changes)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_exact_host_allowed_and_unknown_blocked(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_wildcard_matches_apex_and_subdomain(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_non_http_schemes_are_blocked(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_disallowed_method_blocked_even_on_allowed_host(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_route_records_and_aborts(self)` | 147 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_429_sets_stop_reason(self)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_403_on_a_static_asset_does_not_stop_the_run(self)` | 167 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_403_on_probe_traffic_still_stops_the_run(self)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_429_on_a_static_asset_still_stops_the_run(self)` | 196 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_unknown_resource_type_is_treated_as_probe_traffic(self)` | 211 | راجع التنفيذ والـcallers في الملف. |
| `InstrumentationTests.test_all_hooks_present_by_default(self)` | 223 | راجع التنفيذ والـcallers في الملف. |
| `InstrumentationTests.test_disabling_a_sink_removes_its_hook(self)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `InstrumentationTests.test_token_is_unique_per_probe(self)` | 240 | راجع التنفيذ والـcallers في الملف. |
| `InstrumentationTests.test_prototype_property_is_identifier_safe(self)` | 243 | راجع التنفيذ والـcallers في الملف. |
| `JsVersionTests.setUpClass(cls)` | 250 | راجع التنفيذ والـcallers في الملف. |
| `JsVersionTests.test_angular_1_7_7_is_affected_by_cve_2020_7676(self)` | 255 | راجع التنفيذ والـcallers في الملف. |
| `JsVersionTests.test_angular_1_8_0_is_not_flagged(self)` | 259 | راجع التنفيذ والـcallers في الملف. |
| `JsVersionTests.test_source_version_is_extracted_from_a_filename(self)` | 262 | راجع التنفيذ والـcallers في الملف. |
| `JsVersionTests.test_unversioned_script_is_ignored(self)` | 266 | راجع التنفيذ والـcallers في الملف. |
| `PrecisionTests.test_canary_inside_a_same_origin_query_is_not_the_destination(self)` | 273 | راجع التنفيذ والـcallers في الملف. |
| `PrecisionTests.test_link_write_to_a_same_origin_href_is_a_note_not_a_finding(self)` | 281 | راجع التنفيذ والـcallers في الملف. |
| `PrecisionTests.test_link_write_to_the_canary_host_is_a_finding(self)` | 295 | راجع التنفيذ والـcallers في الملف. |
| `PrecisionTests.test_payload_keeps_quotes_and_angles_literal(self)` | 309 | راجع التنفيذ والـcallers في الملف. |
| `PrecisionTests.test_fragment_route_injects_inside_hash(self)` | 317 | Juice Shop's DOM page is ``/#/search?q=``, not the JSON API. |
| `PrecisionTests.test_fragment_execution_is_a_medium_dom_finding(self)` | 326 | The fragment never reaches the server, so execution is DOM-side even |
| `PrecisionTests.test_dom_xss_needs_a_page_side_markup_sink(self)` | 344 | Execution alone is not enough: server-rendered markup that runs is |
| `PrecisionTests.test_csti_accepts_an_interpolated_attribute(self)` | 358 | The server only sees {{1337*7}}; 9359 can only come from evaluation. |
| `PrecisionTests.test_csti_rejects_plain_reflection(self)` | 372 | راجع التنفيذ والـcallers في الملف. |
| `_AlwaysDetector.__init__(self, mode='always')` | 386 | راجع التنفيذ والـcallers في الملف. |
| `_AlwaysDetector.probes(self, candidate: Candidate)` | 390 | راجع التنفيذ والـcallers في الملف. |
| `_AlwaysDetector.evaluate(self, probe: Probe, obs: Observation)` | 394 | راجع التنفيذ والـcallers في الملف. |
| `_AlwaysDetector.inconclusive(self, probe: Probe, obs: Observation)` | 406 | راجع التنفيذ والـcallers في الملف. |
| `_FakeManager.__init__(self, config, guard, cookies=None)` | 411 | راجع التنفيذ والـcallers في الملف. |
| `_FakeManager.__enter__(self)` | 415 | راجع التنفيذ والـcallers في الملف. |
| `_FakeManager.__exit__(self, *exc)` | 418 | راجع التنفيذ والـcallers في الملف. |
| `_FakeManager.observe(self, url, token, action='')` | 421 | راجع التنفيذ والـcallers في الملف. |
| `_StopManager.observe(self, url, token, action='')` | 428 | راجع التنفيذ والـcallers في الملف. |
| `RunnerTests.runner(self, detector, manager_factory=_FakeManager, **overrides)` | 434 | راجع التنفيذ والـcallers في الملف. |
| `RunnerTests.candidate(self)` | 440 | راجع التنفيذ والـcallers في الملف. |
| `RunnerTests.test_three_of_three_is_a_finding(self)` | 443 | راجع التنفيذ والـcallers في الملف. |
| `RunnerTests.test_one_of_three_is_never_presented_as_a_finding(self)` | 449 | راجع التنفيذ والـcallers في الملف. |
| `RunnerTests.test_silence_produces_a_note_not_a_finding(self)` | 456 | راجع التنفيذ والـcallers في الملف. |
| `RunnerTests.test_429_stops_the_run(self)` | 462 | راجع التنفيذ والـcallers في الملف. |
| `RunnerTests.test_page_budget_stops_before_confirmation(self)` | 468 | راجع التنفيذ والـcallers في الملف. |

## tests/test_browser_recorder.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Request.__init__(self, method, url, resource_type='xhr', post_data=None, content_type='')` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__init__(self, url, status)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_Page.__init__(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_Page.on(self, event, handler)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `SameOriginTests.test_exact_origin_default_ports_match(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `SameOriginTests.test_scheme_host_and_nondefault_port_are_significant(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.setUp(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_only_xhr_and_fetch_same_origin_are_recorded(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_query_names_are_deduplicated_and_values_are_not_kept(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_json_body_keys_are_flattened_to_a_bounded_depth(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_form_body_names_are_extracted(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_identifier_shaped_path_segments_are_named_without_values(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_plain_words_are_not_path_parameters(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_static_route_number_is_not_a_path_parameter(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_repeated_static_route_number_stays_out(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_terminal_numeric_object_id_is_still_a_candidate(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_repeated_terminal_route_number_stays_out(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_varying_inner_object_ids_are_candidates(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_duplicate_shape_updates_status_and_does_not_duplicate(self)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_endpoint_observation_uses_empty_query_names(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_attach_is_exception_safe(self)` | 158 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_response_event_updates_known_request(self)` | 167 | راجع التنفيذ والـcallers في الملف. |
| `RecorderTests.test_max_requests_is_a_hard_bound(self)` | 176 | راجع التنفيذ والـcallers في الملف. |

## tests/test_browser_session_install.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_FakeContext.__init__(self, cookie_error: Exception | None=None)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `_FakeContext.add_cookies(self, cookies)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_FakeContext.add_init_script(self, script=None, **_kwargs)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_FakeContext.new_page(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_FakeContext.close(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_config()` | 39 | راجع التنفيذ والـcallers في الملف. |
| `CookieRejectionTests._manager(self, context)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `CookieRejectionTests.test_a_rejected_jar_refuses_the_observation(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `CookieRejectionTests.test_an_accepted_jar_proceeds_to_navigate(self)` | 66 | راجع التنفيذ والـcallers في الملف. |

## tests/test_browser_token_keys.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Context.__init__(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_Context.add_cookies(self, cookies)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_Context.add_init_script(self, script=None, **_kwargs)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_Context.new_page(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_Context.close(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_config()` | 36 | راجع التنفيذ والـcallers في الملف. |
| `TokenStorageTests.test_every_conventional_key_receives_the_bearer(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `TokenStorageTests.test_no_authorization_header_writes_no_storage(self)` | 58 | راجع التنفيذ والـcallers في الملف. |

## tests/test_budget.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `acquire_worker(path, gate, release)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `FakeClock.__init__(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `FakeClock.__call__(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `FakeClock.sleep(self, seconds)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.setUp(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.tearDown(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.request(self, status, body=b'', headers=None, source='a')` | 41 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_burst_inflight_and_rate(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_plain_403_and_csrf_never_open_circuit(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_repeated_signal_circuit_halfopen_and_recovery(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_retry_after_survives_new_instance_and_exceeds_backoff_cap(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_sources_are_isolated_and_audit_has_no_secrets(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_provider_signatures_and_negative_controls(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_two_processes_share_actual_admission(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_external_active_tool_blocked_before_spawn(self)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_transition_requires_same_source_and_configuration_preserves_cooldown(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_dns_queries_and_tcp_retry_are_separately_charged(self)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_dns_queries_and_tcp_retry_are_separately_charged.resolve(*args, **kwargs)` | 158 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_dns_queries_and_tcp_retry_are_separately_charged.fake_resolve(instance, *args, **kwargs)` | 164 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_real_parallel_http_shares_bucket_and_releases(self)` | 175 | راجع التنفيذ والـcallers في الملف. |
| `BudgetTests.test_real_parallel_http_shares_bucket_and_releases.get()` | 184 | راجع التنفيذ والـcallers في الملف. |
| `LockContentionRetryTest.test_a_transient_lock_is_retried_not_raised(self)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `LockContentionRetryTest.test_a_transient_lock_is_retried_not_raised.flaky(host, source, context=None)` | 217 | راجع التنفيذ والـcallers في الملف. |
| `LockContentionRetryTest.test_the_retry_gives_up_within_the_wait_budget(self)` | 229 | راجع التنفيذ والـcallers في الملف. |

## tests/test_budget_recovery.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Temp.setUp(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `_Temp.tearDown(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_Temp.quarantined(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_Temp.torn_page(self, path: Path)` | 29 | Overwrite the last page with 0xFF: a torn write, not a schema issue. |
| `ConstructionTests.test_a_healthy_store_is_left_alone(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ConstructionTests.test_garbage_is_quarantined_not_deleted(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `ConstructionTests.test_a_torn_page_is_detected_before_the_first_request(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `LivePathTests.test_damage_during_a_request_is_repaired_once(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `LivePathTests.test_damage_during_a_request_is_repaired_once.flaky(*args, **kwargs)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `LivePathTests.test_a_second_failure_raises_the_actionable_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `LivePathTests.test_contention_is_not_treated_as_damage(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `CliTests.test_check_reports_a_healthy_store(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `CliTests.test_check_refuses_to_repair_without_the_flag(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `CliTests.test_fix_quarantines_and_creates_a_usable_store(self)` | 120 | راجع التنفيذ والـcallers في الملف. |

## tests/test_budget_store_doctor.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_fresh_store(root: Path)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `StoreDoctorTests.test_a_healthy_store_reports_healthy(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `StoreDoctorTests.test_a_locked_store_is_reported_instead_of_awaited(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `StoreDoctorTests.test_a_corrupt_file_is_reported_not_crashed(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `StoreDoctorTests.test_the_cli_check_exits_two_without_hanging(self)` | 72 | راجع التنفيذ والـcallers في الملف. |

## tests/test_cache_poisoning_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_CacheHTTP.__init__(self, mode='confirmed')` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_CacheHTTP.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests._finding(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests._run(self, fake, inputs=None)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_canary_replayed_on_same_key_confirms(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_reflection_without_replay_is_not_found(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_unreflected_header_is_not_found(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_replay_without_shared_cache_signal_is_inconclusive(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_age_only_replay_is_inconclusive(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_304_replay_is_inconclusive(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_missing_confirmation_sends_nothing(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_canary_on_control_key_invalidates_cache_claim(self)` | 135 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_transport_failure_is_inconclusive_not_negative(self)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_scope_refusal_sends_nothing(self)` | 147 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_header_outside_allowlist_is_rejected(self)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_registry_inputs_and_critical_contract(self)` | 163 | راجع التنفيذ والـcallers في الملف. |

## tests/test_cache_signal.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `hit(headers)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `CacheStatusHitTests.test_a_plain_hit(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `CacheStatusHitTests.test_fastly_style_tcp_hit(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `CacheStatusHitTests.test_hit_with_a_trailing_origin(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `CacheStatusHitTests.test_first_token_of_a_list(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `CacheStatusHitTests.test_a_word_that_merely_contains_hit_is_not_a_hit(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `CacheStatusHitTests.test_a_miss_is_not_a_hit(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `CacheStatusHitTests.test_age_and_public_policy_are_not_a_hit(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `CacheStatusHitTests.test_cloudflare_hit_is_read(self)` | 49 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_admin_bfla.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, allow=False, confirm=False)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `AdminBflaTests.test_reachable_admin_route_is_a_candidate_without_delete(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `AdminBflaTests.test_admin_route_denial_is_negative(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `AdminBflaTests.test_explicit_delete_opt_in_confirms_and_checks_the_owner(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `AdminBflaTests.test_explicit_delete_opt_in_confirms_and_checks_the_owner.options(_req, _parts)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `AdminBflaTests.test_explicit_delete_opt_in_confirms_and_checks_the_owner.delete(_req, _parts)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `AdminBflaTests.test_explicit_delete_opt_in_confirms_and_checks_the_owner.owner_get(_req, _parts)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `AdminBflaTests.test_delete_without_state_change_opt_in_sends_no_delete(self)` | 61 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_balance_inflation.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, allow=False)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `BalanceInflationTests.test_default_is_a_dossier_with_no_request(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `BalanceInflationTests.test_inflated_refund_confirms(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `BalanceInflationTests.test_inflated_refund_confirms.credit(_req, _parts)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `BalanceInflationTests.test_inflated_refund_confirms.create(_req, _parts)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `BalanceInflationTests.test_inflated_refund_confirms.update(_req, _parts)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `BalanceInflationTests.test_small_delta_stays_candidate(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `BalanceInflationTests.test_small_delta_stays_candidate.credit(_req, _parts)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `BalanceInflationTests.test_small_delta_stays_candidate.create(_req, _parts)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `BalanceInflationTests.test_small_delta_stays_candidate.update(_req, _parts)` | 72 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_bola_identity.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_headers(req)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_context(fixture, *, route, object_id, query=False)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectIdentityTests.test_exact_identifier_confirms(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectIdentityTests.test_identifier_inside_a_number_is_not_identity(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectIdentityTests.test_identifier_inside_a_number_is_not_identity.handler(req, parts)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectIdentityTests.test_soft_404_route_cannot_confirm(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectIdentityTests.test_soft_404_route_cannot_confirm.handler(req, parts)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryIdentityTests.test_exact_query_identifier_confirms(self)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryIdentityTests.test_exact_query_identifier_confirms.handler(req, parts)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryIdentityTests.test_a_peer_object_with_another_id_does_not_confirm(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryIdentityTests.test_a_peer_object_with_another_id_does_not_confirm.handler(req, parts)` | 100 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_bola_object_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, **profile)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectReadTests.test_peer_read_is_confirmed_with_the_owner_marker(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectReadTests.test_peer_denial_is_negative(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectReadTests.test_peer_denial_is_negative.owner(_req, _parts)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectReadTests.test_peer_denial_is_negative.peer(req, parts)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectReadTests.test_peer_2xx_without_the_marker_is_not_confirmed(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectReadTests.test_peer_2xx_without_the_marker_is_not_confirmed.handler(req, _parts)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `BolaObjectReadTests.test_missing_object_id_sends_nothing(self)` | 61 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_bola_query_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryReadTests.test_peer_read_of_the_query_object_is_confirmed(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryReadTests.test_peer_read_of_the_query_object_is_confirmed.handler(req, parts)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryReadTests.test_peer_denial_is_negative(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryReadTests.test_peer_denial_is_negative.handler(req, parts)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryReadTests.test_peer_2xx_without_the_identifier_is_not_confirmed(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryReadTests.test_peer_2xx_without_the_identifier_is_not_confirmed.handler(req, parts)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `BolaQueryReadTests.test_missing_profile_sends_nothing(self)` | 69 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_bola_transport.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, *, profile=None)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `BolaTransportTests.test_post_only_path_is_replayed_as_post(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `BolaTransportTests.test_post_only_path_is_replayed_as_post.handler(req, parts)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `BolaTransportTests.test_post_only_query_lookup_sends_the_identifier_in_the_body(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `BolaTransportTests.test_post_only_query_lookup_sends_the_identifier_in_the_body.handler(req, parts)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `BolaTransportTests.test_graphql_object_is_confirmed_by_ownership_not_by_the_echo(self)` | 81 | The route answers veh-a for any id; only the owner field can prove it. |
| `BolaTransportTests.test_unbound_graphql_without_declared_accounts_stays_blocked(self)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `BolaTransportTests.test_null_graphql_object_for_the_peer_is_a_negative(self)` | 124 | GraphQL denies with 200 + null; that is object authz, not an error. |
| `BolaTransportTests.test_null_graphql_object_for_the_peer_is_a_negative.handler(req, _parts)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `BolaTransportTests.test_plain_get_still_uses_one_owner_control_and_one_peer_read(self)` | 151 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_coupon_sqli.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, field: str='coupon_code')` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CouponSqliTests.test_quote_triggered_database_error_is_confirmed(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `CouponSqliTests.test_quote_triggered_database_error_is_confirmed.handler(req, _parts)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `CouponSqliTests.test_nested_coupon_field_is_sent_as_an_object(self)` | 40 | A dotted profile path becomes {"coupon": {"code": value}}. |
| `CouponSqliTests.test_nested_coupon_field_is_sent_as_an_object.handler(req, _parts)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `CouponSqliTests.test_clean_rejection_stays_negative(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `CouponSqliTests.test_server_error_without_a_sql_marker_is_a_candidate(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `CouponSqliTests.test_server_error_without_a_sql_marker_is_a_candidate.handler(req, _parts)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `CouponSqliTests.test_missing_route_sends_nothing(self)` | 75 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_dynamic_price.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, catalog=True, fallback=10)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_catalog_price_wins_over_the_profile_fallback(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_catalog_price_wins_over_the_profile_fallback.credit(_req, _parts)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_catalog_price_wins_over_the_profile_fallback.create(_req, _parts)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_catalog_price_wins_over_the_profile_fallback.update(_req, _parts)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_create_response_credit_is_used_when_the_catalog_is_absent(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_create_response_credit_is_used_when_the_catalog_is_absent.credit(_req, _parts)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_create_response_credit_is_used_when_the_catalog_is_absent.create(_req, _parts)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_create_response_credit_is_used_when_the_catalog_is_absent.update(_req, _parts)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_catalog_failure_falls_back_to_the_profile_price(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_catalog_failure_falls_back_to_the_profile_price.credit(_req, _parts)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_catalog_failure_falls_back_to_the_profile_price.create(_req, _parts)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_catalog_failure_falls_back_to_the_profile_price.update(_req, _parts)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_balance_inflation_uses_the_catalog_price(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_balance_inflation_uses_the_catalog_price.credit(_req, _parts)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_balance_inflation_uses_the_catalog_price.create(_req, _parts)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `DynamicPriceTests.test_balance_inflation_uses_the_catalog_price.update(_req, _parts)` | 119 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_excessive_data.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `ExcessiveDataTests.test_peer_pii_fields_are_confirmed_without_values(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `ExcessiveDataTests.test_pii_value_under_a_generic_key_is_confirmed(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `ExcessiveDataTests.test_the_callers_own_address_is_not_an_exposure(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `ExcessiveDataTests.test_peer_denial_is_negative(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `ExcessiveDataTests.test_plain_object_without_pii_is_negative(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `ExcessiveDataTests.test_missing_object_id_sends_nothing(self)` | 80 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_internal_property_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, **fields)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyReadTests.test_declared_internal_field_is_confirmed(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyReadTests.test_heuristic_internal_field_is_a_candidate(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyReadTests.test_storage_and_processing_names_are_a_candidate(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyReadTests.test_ordinary_fields_are_negative(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyReadTests.test_owner_denial_is_blocked(self)` | 57 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_internal_property_update.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, allow=False)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyUpdateTests.test_default_is_a_dossier_with_no_request(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyUpdateTests.test_marker_round_trip_is_confirmed(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyUpdateTests.test_marker_round_trip_is_confirmed.put(req, _parts)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyUpdateTests.test_marker_round_trip_is_confirmed.get(_req, _parts)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyUpdateTests.test_absent_marker_stays_candidate(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `InternalPropertyUpdateTests.test_rejected_update_is_blocked(self)` | 61 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_jwt_alg_none.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_b64(data)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `context(fixture, allow=False)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `JwtAlgNoneTests.test_default_is_a_dossier_with_no_request(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `JwtAlgNoneTests.test_unsigned_token_with_matching_subject_is_confirmed(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `JwtAlgNoneTests.test_unsigned_token_with_matching_subject_is_confirmed.handler(req, _parts)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `JwtAlgNoneTests.test_unsigned_token_rejection_is_negative(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `JwtAlgNoneTests.test_unsigned_token_rejection_is_negative.handler(req, _parts)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `JwtAlgNoneTests.test_missing_token_sends_nothing(self)` | 69 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_jwt_preflight.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_b64(data)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `token(exp=None)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `context(fixture, captured)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `JwtPreflightTests.test_expired_token_is_blocked_without_a_request(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `JwtPreflightTests.test_rejected_session_stops_before_the_forged_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `JwtPreflightTests.test_rejected_session_stops_before_the_forged_request.handler(_req, _parts)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `JwtPreflightTests.test_valid_preflight_then_forged_acceptance_still_confirms(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `JwtPreflightTests.test_valid_preflight_then_forged_acceptance_still_confirms.handler(req, _parts)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `JwtPreflightTests.test_preflight_transport_error_blocks(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `JwtPreflightTests.test_preflight_transport_error_blocks.handler(_req, _parts)` | 67 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_otp_reset_flow.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, allow=False)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `OtpResetFlowTests.test_default_is_a_dossier_with_no_request(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `OtpResetFlowTests.test_disclosed_otp_field_is_confirmed_without_storing_the_code(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `OtpResetFlowTests.test_accepted_reset_without_a_disclosed_code_is_a_candidate(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `OtpResetFlowTests.test_missing_test_account_is_blocked(self)` | 46 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_refund_without_return.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, allow=False)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `RefundWithoutReturnTests.test_default_is_a_dossier_with_no_request(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `RefundWithoutReturnTests.test_status_update_refunds_one_price(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `RefundWithoutReturnTests.test_status_update_refunds_one_price.credit(_req, _parts)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `RefundWithoutReturnTests.test_status_update_refunds_one_price.create(_req, _parts)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `RefundWithoutReturnTests.test_status_update_refunds_one_price.update(_req, _parts)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `RefundWithoutReturnTests.test_rejected_update_is_blocked(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `RefundWithoutReturnTests.test_rejected_update_is_blocked.credit(_req, _parts)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `RefundWithoutReturnTests.test_rejected_update_is_blocked.create(_req, _parts)` | 67 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_ssrf_url_fetch.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, allow=False)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `SsrfUrlFetchTests.test_default_is_a_dossier_with_no_request(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `SsrfUrlFetchTests.test_canary_returned_by_the_target_is_confirmed(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `SsrfUrlFetchTests.test_accepted_without_canary_stays_candidate(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `SsrfUrlFetchTests.test_rejected_callback_is_blocked(self)` | 52 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capability_unauth_object_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `context(fixture, routes)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `UnauthObjectReadTests.test_anonymous_object_is_confirmed_without_any_authorization(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `UnauthObjectReadTests.test_protected_route_is_negative(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `UnauthObjectReadTests.test_empty_json_is_not_evidence(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `UnauthObjectReadTests.test_post_only_inventory_is_blocked(self)` | 41 | راجع التنفيذ والـcallers في الملف. |

## tests/test_captcha_reuse.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Stub.__init__(self, responder, host='example.test')` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__.fake_http(method, url, **kw)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__exit__(self, *exc)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest._run(self, responder, **inputs)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_two_acceptances_confirm_reuse(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_second_refusal_is_not_found(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_second_refusal_is_not_found.responder(method, url, kw)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_rejected_first_value_stops_as_inconclusive(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_rejected_first_value_stops_as_inconclusive.responder(method, url, kw)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_exactly_two_posts_at_most(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_exactly_two_posts_at_most.responder(method, url, kw)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_gate_refusal_is_inconclusive(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_gate_refusal_is_inconclusive.responder(method, url, kw)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `CaptchaReuseTest.test_missing_value_is_error(self)` | 93 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capture_contradiction.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `load(name: str)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `finding(allow: str | None=None, frame: str | None=None, csp: str | None=None, status: int=405)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `MethodClaimTest.setUp(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `MethodClaimTest.test_trace_draft_is_contradicted_by_post_only(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `MethodClaimTest.test_trace_draft_survives_when_trace_is_advertised(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `MethodClaimTest.test_method_draft_without_allow_header_is_not_contradicted(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `MethodClaimTest.test_end_to_end_trace_draft_scores_zero_on_post_only(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `MethodClaimTest.test_end_to_end_trace_draft_still_scores_on_trace(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `MethodClaimTest.test_allow_draft_needs_its_named_write_verbs(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `StatusClaimTest.load_book(self, name)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `StatusClaimTest.test_xst_draft_is_contradicted_by_a_4xx(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `StatusClaimTest.test_oauth_draft_is_contradicted_by_a_4xx(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `StatusClaimTest.test_crossdomain_draft_requires_its_200(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `StatusClaimTest.test_xst_draft_is_not_contradicted_by_a_200(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `StatusClaimTest.test_a_draft_without_a_status_claim_is_untouched(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceClaimTest.setUp(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceClaimTest.test_present_x_frame_options_contradicts_the_absence_claim(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceClaimTest.test_absent_protection_is_not_contradicted(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceClaimTest.test_csp_with_frame_ancestors_contradicts_the_absence_claim(self)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceClaimTest.test_csp_without_frame_ancestors_is_not_a_contradiction(self)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `AbsenceClaimTest.test_end_to_end_clickjacking_scores_zero_when_header_present(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `page(path: str, query: str='', content_type: str='text/html')` | 148 | راجع التنفيذ والـcallers في الملف. |
| `ReflectionClaimTest.setUp(self)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `ReflectionClaimTest.test_form_only_observation_is_contradicted(self)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `ReflectionClaimTest.test_a_real_query_is_not_contradicted(self)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `ReflectionClaimTest.test_end_to_end_scores_zero_without_a_query(self)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `ServedArtifactClaimTest.setUp(self)` | 191 | راجع التنفيذ والـcallers في الملف. |
| `ServedArtifactClaimTest.test_robots_discovery_page_is_not_the_artifact(self)` | 195 | راجع التنفيذ والـcallers في الملف. |
| `ServedArtifactClaimTest.test_the_served_bak_file_is_not_contradicted(self)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `ServedArtifactClaimTest.test_a_format_claiming_draft_is_judged_on_its_body_not_the_suffix(self)` | 204 | راجع التنفيذ والـcallers في الملف. |
| `ServedArtifactClaimTest.test_end_to_end_backup_draft_scores_zero_on_robots(self)` | 209 | راجع التنفيذ والـcallers في الملف. |

## tests/test_capture_hints.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `HostHints.test_url_value_yields_host_port_and_path(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `HostHints.test_internal_suffix_host(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `HostHints.test_loopback_only_through_key_context(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `HostHints.test_html_page_is_not_mined_for_hosts(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `HostHints.test_private_ip_regex_in_machine_body(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `HostHints.test_bare_route_path_value(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `CredentialHints.test_credential_value_never_recorded(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `CredentialHints.test_empty_credential_is_not_a_disclosure(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `FileHints.test_traceback_file_paths(self)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `FileHints.test_relative_and_url_paths_are_not_files(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `Caps.test_host_cap(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `Caps.test_disable_switch(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `Caps.test_malformed_body_is_empty(self)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `EnvFile.test_dotenv_discloses_hosts_and_key_names(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `EnvFile.test_single_assignment_is_not_an_env_file(self)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiPaths.test_path_keys_are_disclosures(self)` | 147 | راجع التنفيذ والـcallers في الملف. |

## tests/test_chains.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `finding(fid: int, host: str, path: str, *, formats=(), hints=None, headers=None, status=200, params=())` | 23 | راجع التنفيذ والـcallers في الملف. |
| `spec(**over)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `SpecValidation.test_linkless_chain_is_rejected(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `SpecValidation.test_auto_try_true_is_rejected(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `SpecValidation.test_backward_link_is_rejected(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `SpecValidation.test_undeclared_disclosure_is_rejected(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `SpecValidation.test_empty_predicate_is_rejected(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `Matching.setUp(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `Matching.test_dependency_verifies(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `Matching.test_missing_pivot_host_does_not_fire(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `Matching.test_disclosure_absent_does_not_fire(self)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `Matching.test_step_without_recognised_playbook_does_not_fire(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `Matching.test_host_suffix_matches_subdomain(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `Matching.test_path_suffix_link_for_traceback(self)` | 136 | راجع التنفيذ والـcallers في الملف. |
| `Matching.test_credential_disclosure_is_names_only(self)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `NoExecutionPath.test_module_does_not_import_the_executor(self)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `Persistence.test_list_recorded_on_empty_project(self)` | 190 | راجع التنفيذ والـcallers في الملف. |

## tests/test_chains_no_double_use.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_finding(fid: int, host: str, path: str, formats: list[str], files: list[str] | None=None)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `_spec()` | 55 | راجع التنفيذ والـcallers في الملف. |
| `DoubleUseTest.test_one_finding_cannot_fill_both_steps(self)` | 62 | D-C: the same finding must not be consumed twice in one evaluation. |
| `DoubleUseTest.test_two_distinct_findings_still_match(self)` | 76 | Control: the fix must not block a legitimate two-page pivot. |

## tests/test_checks_evidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DetectionArtifactTests._finding(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `DetectionArtifactTests._run_sqlmap(self, stdout, cookie=None)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `DetectionArtifactTests.test_full_log_persisted_redacted_and_pointed(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `DetectionArtifactTests.test_artifact_cap_truncates_with_explicit_marker(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `DetectionArtifactTests.test_cap_preserves_trailing_artifact_pointer(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `DetectionArtifactTests.test_empty_output_writes_no_artifact(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `_FakeResponse.__init__(self, status, headers, body)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `_FakeResponse.read(self, amount=-1)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `_FakeResponse.__enter__(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `_FakeResponse.__exit__(self, *exc)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `_FakeOpener.__init__(self, response)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `_FakeOpener.open(self, req, timeout=None)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `HTTPCaptureTests._capture(self, status, headers, body)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `HTTPCaptureTests.test_request_line_and_bounded_excerpt(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `HTTPCaptureTests.test_excerpt_masks_credentials_before_storing(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `HTTPCaptureTests.test_excerpt_is_bounded(self)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `HTTPCaptureTests.test_origin_response_not_captured_without_the_argument(self)` | 146 | راجع التنفيذ والـcallers في الملف. |
| `StructuredCheckWiringTests._finding(self, path='/')` | 157 | راجع التنفيذ والـcallers في الملف. |
| `StructuredCheckWiringTests.test_xst_result_carries_the_trace_exchange(self)` | 162 | راجع التنفيذ والـcallers في الملف. |
| `StructuredCheckWiringTests.test_xst_result_carries_the_trace_exchange.fake_http(method, url, **kwargs)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `StructuredCheckWiringTests.test_shellshock_carries_the_probe_exchange(self)` | 185 | راجع التنفيذ والـcallers في الملف. |
| `StructuredCheckWiringTests.test_shellshock_carries_the_probe_exchange.fake_http(method, url, **kwargs)` | 186 | راجع التنفيذ والـcallers في الملف. |

## tests/test_class_detectors_2026_11_11.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Stub.__init__(self, responder, host='example.test')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__.fake_http(method, url, **kw)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__exit__(self, *exc)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderInjectionTest._run(self, responder)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderInjectionTest.test_host_in_a_reset_link_confirms(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderInjectionTest.test_host_in_a_reset_link_confirms.responder(method, url, kw)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderInjectionTest.test_a_refused_host_is_not_a_finding(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderInjectionTest.test_prose_reflection_is_inconclusive(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderInjectionTest.test_prose_reflection_is_inconclusive.responder(method, url, kw)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderInjectionTest.test_transport_failure_never_confirms(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest._run(self, responder, inputs=None)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_a_real_read_confirms_and_the_control_stays_clean(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_a_real_read_confirms_and_the_control_stays_clean.responder(method, url, kw)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_a_dirty_control_invalidates_the_run(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_no_marker_is_not_found(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_a_login_gate_is_inconclusive(self)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_a_login_gate_is_inconclusive.responder(method, url, kw)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_missing_inputs_are_an_error(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_the_operator_cookie_is_sent_on_every_request(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_the_operator_cookie_is_sent_on_every_request.responder(method, url, kw)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_the_bound_session_is_used_without_a_cookie(self)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_a_custom_file_and_marker_confirm_through_an_encoded_bypass(self)` | 158 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_a_custom_file_and_marker_confirm_through_an_encoded_bypass.responder(method, url, kw)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_encoded_payloads_are_not_double_encoded(self)` | 175 | راجع التنفيذ والـcallers في الملف. |
| `TraversalFileReadTest.test_encoded_payloads_are_not_double_encoded.responder(method, url, kw)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `DisclosureEndpointTest._run(self, kind, responder)` | 193 | راجع التنفيذ والـcallers في الملف. |
| `DisclosureEndpointTest.test_robots_with_rules_confirms(self)` | 198 | راجع التنفيذ والـcallers في الملف. |
| `DisclosureEndpointTest.test_robots_empty_is_not_found(self)` | 204 | راجع التنفيذ والـcallers في الملف. |
| `DisclosureEndpointTest.test_crossdomain_wildcard_confirms(self)` | 208 | راجع التنفيذ والـcallers في الملف. |
| `DisclosureEndpointTest.test_version_header_needs_a_number(self)` | 213 | راجع التنفيذ والـcallers في الملف. |
| `DisclosureEndpointTest.test_version_header_with_a_number_confirms(self)` | 218 | راجع التنفيذ والـcallers في الملف. |
| `DisclosureEndpointTest.test_unknown_kind_is_an_error(self)` | 224 | راجع التنفيذ والـcallers في الملف. |
| `RegistrationTest.test_the_three_detectors_are_registered(self)` | 230 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationSurfaceTest._run(self, responder, inputs=None)` | 241 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationSurfaceTest.test_a_stream_and_named_field_is_surface_only_not_confirmed(self)` | 248 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationSurfaceTest.test_source_mentions_are_not_a_confirmation(self)` | 258 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationSurfaceTest.test_a_clean_page_is_not_found(self)` | 264 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationSurfaceTest.test_a_gate_is_inconclusive(self)` | 268 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationSurfaceTest.test_missing_url_is_an_error(self)` | 273 | راجع التنفيذ والـcallers في الملف. |

## tests/test_class_detectors_2026_11_14.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_b64(raw: bytes)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_jwt(payload: dict, secret: bytes, alg: str='HS256')` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__init__(self, responder)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__.fake_http(method, url, **kw)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__exit__(self, *exc)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest._run(self, responder, token, inputs=None)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest.test_a_weak_key_with_an_accepted_forged_claim_confirms(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest.test_a_weak_key_with_an_accepted_forged_claim_confirms.responder(method, url, kw)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest.test_a_weak_key_with_an_accepted_forged_claim_confirms.responder2(method, url, kw)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest.test_a_strong_key_never_confirms(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest.test_a_strong_key_never_confirms.responder(method, url, kw)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest.test_a_weak_key_that_is_not_accepted_is_inconclusive(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest.test_a_weak_key_that_is_not_accepted_is_inconclusive.responder(method, url, kw)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest.test_missing_claim_is_an_error(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `JwtWeakSecretTest.test_transport_failure_is_inconclusive(self)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationAcceptanceTest._run(self, responder)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationAcceptanceTest.test_benign_stream_accepted_while_control_is_rejected(self)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationAcceptanceTest.test_benign_stream_accepted_while_control_is_rejected.responder(method, url, kw)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationAcceptanceTest.test_same_response_for_both_is_not_found(self)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationAcceptanceTest.test_a_gate_is_inconclusive(self)` | 174 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationAcceptanceTest.test_control_without_error_marker_is_not_enough(self)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationAcceptanceTest.test_control_without_error_marker_is_not_enough.responder(method, url, kw)` | 179 | راجع التنفيذ والـcallers في الملف. |
| `JavaDeserializationAcceptanceTest.test_missing_url_is_an_error(self)` | 189 | راجع التنفيذ والـcallers في الملف. |
| `LogInjectionTest._run(self, responder)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `LogInjectionTest.test_a_forged_line_inside_a_log_container_confirms(self)` | 206 | راجع التنفيذ والـcallers في الملف. |
| `LogInjectionTest.test_a_forged_line_inside_a_log_container_confirms.responder(method, url, kw)` | 207 | راجع التنفيذ والـcallers في الملف. |
| `LogInjectionTest.test_plain_reflection_without_a_log_container_is_inconclusive(self)` | 217 | راجع التنفيذ والـcallers في الملف. |
| `LogInjectionTest.test_plain_reflection_without_a_log_container_is_inconclusive.responder(method, url, kw)` | 218 | راجع التنفيذ والـcallers في الملف. |
| `LogInjectionTest.test_a_gate_is_inconclusive(self)` | 227 | راجع التنفيذ والـcallers في الملف. |
| `LogInjectionTest.test_the_marker_in_the_baseline_is_not_found(self)` | 231 | راجع التنفيذ والـcallers في الملف. |
| `LogInjectionTest.test_bad_fields_json_is_an_error(self)` | 235 | راجع التنفيذ والـcallers في الملف. |
| `RegistrationTest.test_new_detectors_are_registered_with_input_specs(self)` | 244 | راجع التنفيذ والـcallers في الملف. |

## tests/test_collector_capabilities.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CapabilityCollectorTests.test_off_is_the_default(self)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CapabilityCollectorTests.test_named_modules_are_selected(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `CapabilityCollectorTests.test_on_selects_every_module(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `CapabilityCollectorTests.test_crapi_profile_matches_the_lab_host(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `CapabilityCollectorTests.test_profile_base_url_wins_over_the_bare_root(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `CapabilityCollectorTests.test_only_confirmed_and_candidate_become_findings(self)` | 46 | راجع التنفيذ والـcallers في الملف. |

## tests/test_collector_preflight.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CrawlerPreflightFlagTests.test_preflight_asks_the_contract_help_flag(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerPreflightFlagTests.test_preflight_asks_the_contract_help_flag.fake_run(cmd, **kwargs)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerPreflightFlagTests.test_an_unregistered_engine_still_probes_with_h(self)` | 46 | No contract means no claim: fall back to the old flag, once. |
| `CrawlerPreflightFlagTests.test_an_unregistered_engine_still_probes_with_h.fake_run(cmd, **kwargs)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `IntrospectionExitCodeTests._record(self, **kwargs)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `IntrospectionExitCodeTests.test_probe_exit_two_is_not_recorded_as_partial(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `IntrospectionExitCodeTests.test_target_command_exit_two_still_marks_partial(self)` | 75 | The exemption is narrow: real target commands keep their signal. |
| `IntrospectionExitCodeTests.test_probe_timeout_still_marks_partial(self)` | 81 | A hung help probe is a real problem, not a bad flag spelling. |
| `IntrospectionExitCodeTests.test_run_sets_introspection_for_the_probe_argv(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `IntrospectionExitCodeTests.test_run_leaves_a_target_command_unmarked(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `UnmeteredAdapterTests.test_arjun_is_not_spawned_when_it_cannot_be_metered(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `UnmeteredAdapterTests.test_arjun_is_not_spawned_when_it_cannot_be_metered.fake_run(cmd, **kwargs)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `UnmeteredAdapterTests.test_arjun_is_spawned_when_it_can_be_metered(self)` | 135 | راجع التنفيذ والـcallers في الملف. |
| `UnmeteredAdapterTests.test_arjun_is_spawned_when_it_can_be_metered.fake_run(cmd, **kwargs)` | 138 | راجع التنفيذ والـcallers في الملف. |

## tests/test_config_surface.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ConfigSurfaceTests._seed(self, paths)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests._fake(self, seen)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests._fake.request(url, headers, method='GET')` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests.test_allow_header_becomes_method_evidence(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests.test_webdav_surface_is_recorded_once(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests.test_missing_frame_protection_is_evidence(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests.test_existing_frame_protection_is_not_reported(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests.test_static_asset_is_not_probed(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests.test_scope_refusal_does_not_crash_or_report(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests.test_scope_refusal_does_not_crash_or_report.refuse(url, headers, method='GET')` | 90 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests.test_policy_files_are_read_once_per_host(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `ConfigSurfaceTests.test_policy_files_are_read_once_per_host.request(url, headers, method='GET')` | 101 | راجع التنفيذ والـcallers في الملف. |

## tests/test_confirmed_promotion.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PromotionTests.setUp(self)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `PromotionTests._promoted(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `PromotionTests.test_confirmed_verdict_becomes_a_finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PromotionTests.test_promotion_keeps_the_evidence_subject(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `PromotionTests.test_not_found_never_promotes(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `PromotionTests.test_repeat_confirmation_dedupes_onto_one_row(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `PromotionTests.test_unknown_playbook_falls_back_to_info_category(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `PromotionTests.test_promote_ignores_non_confirmed_results(self)` | 91 | راجع التنفيذ والـcallers في الملف. |

## tests/test_cookie_evidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_finding(path: str, cookies, *, scheme='http', extra_headers=None, forms=None)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_suggested(finding)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `CookieAttributeTokensTest.test_plain_http_does_not_claim_missing_secure(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `CookieAttributeTokensTest.test_https_can_claim_missing_secure(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `CookieAttributeTokensTest.test_unknown_scheme_fails_closed(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `CookieAttributeTokensTest.test_samesite_none_insecure_is_its_own_token(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `CookieAttributeTokensTest.test_a_well_configured_cookie_produces_nothing(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `CookieAttributeTokensTest.test_junk_facts_are_ignored(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `CookieAttributeTokensTest.test_namespace_parses_from_playbook_text(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `ResponseTokensTest.test_cookie_facts_reach_the_matcher(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `ResponseTokensTest.test_redacted_set_cookie_header_is_never_promoted(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `CsrfReachabilityTest.test_csrf_route_is_suggested(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `CsrfReachabilityTest.test_a_route_with_no_form_is_not_a_state_change(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `CsrfReachabilityTest.test_a_visible_token_field_suppresses_the_draft(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `CsrfReachabilityTest.test_login_page_is_excluded(self)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `CsrfReachabilityTest.test_no_cookie_facts_means_no_suggestion(self)` | 146 | راجع التنفيذ والـcallers في الملف. |

## tests/test_crawl_modes.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Headers.__init__(self, pairs)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_Headers.items(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_Headers.get(self, key, default=None)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__init__(self, status=200, headers=(), body=b'<title>Home</title>', url='https://app.example.test/x')` | 43 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__enter__(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__exit__(self, *exc)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `_Response.read(self, amount=-1)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `_Response.geturl(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `_obs(status, final='https://app.example.test/x', location='', title='Home', error=None, headers=None)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_same_page_in_both_modes(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_identical_404_is_same_not_anon_only(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_401_then_200_is_a_login_wall(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_redirect_to_login_then_200_is_a_login_wall(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_redirect_to_login_script_is_a_login_wall(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_login_help_is_not_treated_as_a_login_wall(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_different_title_in_session_is_reviewable(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_session_blocked_is_never_silently_called_same(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_no_session_is_uncompared_not_same(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `ClassifyTests.test_transport_failure_is_unreachable(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `CookieFactsTests.test_name_and_attributes_without_the_value(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `CookieFactsTests.test_absent_samesite_is_recorded_as_absent(self)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `CookieFactsTests.test_a_secret_looking_name_is_dropped_whole(self)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `CookieFactsTests.test_an_unprintable_name_is_skipped(self)` | 149 | راجع التنفيذ والـcallers في الملف. |
| `CookieFactsTests.test_every_set_cookie_header_is_read(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `JsRouteHintTests.test_the_dvwa_popup_shape_is_extracted(self)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `JsRouteHintTests.test_spa_route_forms_are_extracted(self)` | 176 | راجع التنفيذ والـcallers في الملف. |
| `JsRouteHintTests.test_plain_javascript_is_not_a_route(self)` | 183 | راجع التنفيذ والـcallers في الملف. |
| `PostActionTests.test_the_dvwa_generator_shape_is_extracted(self)` | 201 | راجع التنفيذ والـcallers في الملف. |
| `PostActionTests.test_a_named_field_makes_it_an_ordinary_form(self)` | 208 | راجع التنفيذ والـcallers في الملف. |
| `PostActionTests.test_a_hidden_token_makes_it_an_ordinary_form(self)` | 213 | راجع التنفيذ والـcallers في الملف. |
| `PostActionTests.test_a_form_without_a_submit_control_is_not_an_action(self)` | 218 | راجع التنفيذ والـcallers في الملف. |
| `PostActionTests.test_a_get_form_is_not_an_action(self)` | 222 | راجع التنفيذ والـcallers في الملف. |
| `PostActionTests.test_the_action_is_resolved_against_the_page(self)` | 226 | راجع التنفيذ والـcallers في الملف. |
| `PostActionTests.test_the_list_is_bounded(self)` | 231 | راجع التنفيذ والـcallers في الملف. |
| `ScriptRefTests.test_the_dvwa_xhr_shape_is_extracted(self)` | 248 | راجع التنفيذ والـcallers في الملف. |
| `ScriptRefTests.test_fetch_and_jquery_url_keys_are_extracted(self)` | 254 | راجع التنفيذ والـcallers في الملف. |
| `ScriptRefTests.test_cross_origin_and_inline_schemes_are_refused(self)` | 260 | راجع التنفيذ والـcallers في الملف. |
| `ScriptRefTests.test_a_string_that_is_not_an_endpoint_is_not_a_route(self)` | 265 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.setUp(self)` | 271 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_anonymous_capture_never_sends_cookies(self)` | 276 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_anonymous_capture_never_sends_cookies.fake(url, *args, **kwargs)` | 279 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_authenticated_capture_is_host_bound_and_redacts_secrets(self)` | 289 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_authenticated_capture_is_host_bound_and_redacts_secrets.fake(url, *args, **kwargs)` | 292 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_https_transport_failure_retries_the_http_twin(self)` | 318 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_https_transport_failure_retries_the_http_twin.fake(url, *args, **kwargs)` | 322 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_http_twin_is_refused_when_scope_forbids_it(self)` | 336 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_http_twin_is_refused_when_scope_forbids_it.fake(*args, **kwargs)` | 339 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_http_twin_is_refused_when_scope_forbids_it.deny(target, project_dir)` | 344 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_an_http_url_has_no_twin(self)` | 355 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_an_http_url_has_no_twin.fake(*args, **kwargs)` | 358 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_transport_failure_records_why_it_failed(self)` | 366 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_transport_failure_records_why_it_failed.fake(*args, **kwargs)` | 371 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_302_is_observed_instead_of_followed(self)` | 380 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTests.test_302_is_observed_instead_of_followed.fake(*args, **kwargs)` | 386 | راجع التنفيذ والـcallers في الملف. |
| `HeaderCaptureTests._capture(self, pairs)` | 406 | راجع التنفيذ والـcallers في الملف. |
| `HeaderCaptureTests._capture.fake(*args, **kwargs)` | 407 | راجع التنفيذ والـcallers في الملف. |
| `HeaderCaptureTests.test_repeated_header_keeps_every_copy(self)` | 415 | راجع التنفيذ والـcallers في الملف. |
| `HeaderCaptureTests.test_cors_headers_are_captured(self)` | 419 | راجع التنفيذ والـcallers في الملف. |
| `HeaderCaptureTests.test_repeated_redacted_header_never_leaks(self)` | 431 | راجع التنفيذ والـcallers في الملف. |
| `HeaderCaptureTests.test_repeated_set_cookie_keeps_both_facts(self)` | 435 | راجع التنفيذ والـcallers في الملف. |
| `HeaderCaptureTests.test_repeated_header_stays_bounded(self)` | 443 | راجع التنفيذ والـcallers في الملف. |
| `RecordTests.test_rows_persist_and_mirror_into_the_run_directory(self)` | 449 | راجع التنفيذ والـcallers في الملف. |
| `RecordTests.test_enrichment_attaches_the_response_to_the_endpoint_finding(self)` | 473 | راجع التنفيذ والـcallers في الملف. |
| `ProjectionTests._row(self, **extra)` | 511 | راجع التنفيذ والـcallers في الملف. |
| `ProjectionTests.test_cookie_facts_survive_the_projection(self)` | 519 | راجع التنفيذ والـcallers في الملف. |
| `ProjectionTests.test_signals_survive_the_projection(self)` | 525 | راجع التنفيذ والـcallers في الملف. |
| `ProjectionTests.test_absent_fields_project_as_none_not_missing(self)` | 530 | راجع التنفيذ والـcallers في الملف. |
| `ProjectionTests.test_whitelist_stays_closed(self)` | 537 | راجع التنفيذ والـcallers في الملف. |
| `CrawlModesPageTests.test_page_shows_the_comparison_and_the_missing_auth_mode(self)` | 556 | راجع التنفيذ والـcallers في الملف. |
| `MatcherGateTests._finding(self, raw)` | 577 | راجع التنفيذ والـcallers في الملف. |
| `MatcherGateTests.test_response_tokens_promote_structural_evidence_only(self)` | 582 | راجع التنفيذ والـcallers في الملف. |
| `MatcherGateTests.test_navigation_and_absence_statuses_are_not_positive_evidence(self)` | 595 | راجع التنفيذ والـcallers في الملف. |
| `MatcherGateTests.test_login_redirect_cannot_floor_an_exposure_playbook(self)` | 610 | راجع التنفيذ والـcallers في الملف. |
| `MatcherGateTests.test_captured_header_reaches_the_tier_b_gate(self)` | 624 | راجع التنفيذ والـcallers في الملف. |
| `BodyFormatTests.test_real_formats_are_detected_and_unrelated_pages_are_not(self)` | 640 | راجع التنفيذ والـcallers في الملف. |
| `BodyFormatTests.test_json_field_names_are_evidence_but_values_are_not(self)` | 650 | راجع التنفيذ والـcallers في الملف. |
| `BodyFormatTests.test_captured_json_key_satisfies_the_gate_for_a_named_field(self)` | 660 | راجع التنفيذ والـcallers في الملف. |
| `BodyFormatTests.test_body_format_is_tier_b_when_the_draft_names_it(self)` | 676 | راجع التنفيذ والـcallers في الملف. |
| `BodyFormatTests.test_a_plain_200_still_cannot_carry_a_route_word(self)` | 692 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerDualModeTests.test_both_modes_run_when_engines_fail(self)` | 706 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerDualModeTests.test_both_modes_run_when_engines_fail.fake_python(host, project, auth=True)` | 709 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerDualModeTests.test_both_modes_run_when_engines_fail.no_external(*args, **kwargs)` | 713 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerDualModeTests.test_anonymous_scan_does_not_invent_an_authenticated_pass(self)` | 726 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerDualModeTests.test_anonymous_scan_does_not_invent_an_authenticated_pass.fake_python(host, project, auth=True)` | 729 | راجع التنفيذ والـcallers في الملف. |

## tests/test_crawler_gateway.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `FakeBudget.__init__(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `FakeBudget.acquire(self, host, source, context=None, max_wait=125)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `FakeBudget.finish(self, token, status=None, headers=None, body=b'', error=False)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `_Upstream.do_GET(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `_Upstream.do_POST(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `_Upstream.log_message(self, *args)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `GatewayTest.setUp(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `GatewayTest.tearDown(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `GatewayTest.start(self, scope_lines, **kwargs)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `GatewayTest.exchange(gw, request: bytes)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `GatewayTest.test_out_of_scope_tunnel_is_refused_before_dial(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `GatewayTest.test_plain_exchange_claims_and_finishes_one_permit(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `GatewayTest.test_plain_post_body_is_forwarded_not_dropped(self)` | 135 | راجع التنفيذ والـcallers في الملف. |
| `GatewayTest.test_exchange_cap_refuses_before_sending(self)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `GatewayTest.test_a_gateway_that_carried_traffic_admits_the_crawler(self)` | 161 | The circle, closed end to end with real traffic. |
| `GatewayTest.test_relative_target_is_rejected(self)` | 202 | راجع التنفيذ والـcallers في الملف. |
| `FlakyBudget.__init__(self, failures=2)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `FlakyBudget.acquire(self, host, source, context=None, max_wait=125)` | 213 | راجع التنفيذ والـcallers في الملف. |
| `LockContentionTest.test_gateway_retries_a_locked_budget_instead_of_dropping_the_tunnel(self)` | 221 | راجع التنفيذ والـcallers في الملف. |
| `LockContentionTest.test_handler_answers_429_when_the_budget_stays_locked(self)` | 226 | راجع التنفيذ والـcallers في الملف. |
| `GateDiagnosticTest.test_missing_binary_is_named_inside_the_gate_message(self)` | 248 | راجع التنفيذ والـcallers في الملف. |
| `GateDiagnosticTest.test_installed_binary_gets_no_missing_note(self)` | 257 | راجع التنفيذ والـcallers في الملف. |
| `_Declared.__init__(self, url: str)` | 274 | راجع التنفيذ والـcallers في الملف. |
| `_Declared.__enter__(self)` | 278 | راجع التنفيذ والـcallers في الملف. |
| `_Declared.__exit__(self, *exc)` | 283 | راجع التنفيذ والـcallers في الملف. |
| `KatanaProfileTest.profile_cmd(self, proxy='http://127.0.0.1:9000', **overrides)` | 290 | راجع التنفيذ والـcallers في الملف. |
| `KatanaProfileTest.test_a_crawler_is_admitted_by_its_transport_not_by_a_note(self)` | 304 | راجع التنفيذ والـcallers في الملف. |
| `KatanaProfileTest.test_an_undeclared_gateway_admits_nothing_inside_a_run(self)` | 313 | راجع التنفيذ والـcallers في الملف. |
| `KatanaProfileTest.test_without_the_gateway_there_is_no_proxy_flag_and_no_admission(self)` | 326 | راجع التنفيذ والـcallers في الملف. |
| `KatanaProfileTest.test_a_declared_gateway_must_be_the_one_the_command_uses(self)` | 334 | راجع التنفيذ والـcallers في الملف. |
| `KatanaProfileTest.test_loopback_gateway_with_acceptance_is_admitted(self)` | 342 | راجع التنفيذ والـcallers في الملف. |
| `KatanaProfileTest.test_non_loopback_proxy_is_never_a_metered_transport(self)` | 347 | راجع التنفيذ والـcallers في الملف. |
| `KatanaProfileTest.test_missing_scope_rate_or_redirect_flag_is_blocked(self)` | 353 | راجع التنفيذ والـcallers في الملف. |
| `KatanaProfileTest.test_headless_is_never_admitted(self)` | 358 | راجع التنفيذ والـcallers في الملف. |
| `HakrawlerProfileTest.env(self, proxy='http://127.0.0.1:9000')` | 366 | راجع التنفيذ والـcallers في الملف. |
| `HakrawlerProfileTest.test_environment_proxy_to_the_gateway_is_admitted(self)` | 372 | راجع التنفيذ والـcallers في الملف. |
| `HakrawlerProfileTest.test_without_the_environment_proxy_it_stays_blocked(self)` | 377 | راجع التنفيذ والـcallers في الملف. |
| `HakrawlerProfileTest.test_one_non_loopback_variable_is_enough_to_block(self)` | 381 | راجع التنفيذ والـcallers في الملف. |
| `DetectionToolAdmissionTest.test_bounded_detection_with_the_loopback_gateway_is_admitted(self)` | 395 | راجع التنفيذ والـcallers في الملف. |
| `DetectionToolAdmissionTest.test_without_the_gateway_it_stays_blocked(self)` | 398 | راجع التنفيذ والـcallers في الملف. |
| `DetectionToolAdmissionTest.test_a_foreign_proxy_is_not_a_metered_transport(self)` | 401 | راجع التنفيذ والـcallers في الملف. |
| `DetectionToolAdmissionTest.test_an_unbounded_depth_is_blocked_even_with_a_gateway(self)` | 405 | راجع التنفيذ والـcallers في الملف. |
| `EngineSilenceTests._run(self, results)` | 420 | راجع التنفيذ والـcallers في الملف. |
| `EngineSilenceTests.test_a_failed_engine_reports_its_exit_code(self)` | 436 | راجع التنفيذ والـcallers في الملف. |
| `EngineSilenceTests.test_output_we_cannot_use_is_reported_as_such(self)` | 446 | راجع التنفيذ والـcallers في الملف. |
| `EngineSilenceTests.test_empty_stdout_with_stderr_names_the_message(self)` | 456 | راجع التنفيذ والـcallers في الملف. |
| `EngineSilenceTests.test_total_silence_is_reported_as_such(self)` | 465 | راجع التنفيذ والـcallers في الملف. |
| `EngineSilenceTests.test_a_help_page_without_the_redirect_flag_says_so(self)` | 475 | راجع التنفيذ والـcallers في الملف. |
| `ProjectLockWaitTests.test_the_wait_is_bounded_and_explained(self)` | 485 | راجع التنفيذ والـcallers في الملف. |
| `ProjectLockWaitTests.test_the_same_lock_stays_reentrant(self)` | 499 | راجع التنفيذ والـcallers في الملف. |
| `OutcomeChannelTests.test_a_missing_binary_lands_in_the_outcome_list(self)` | 516 | راجع التنفيذ والـcallers في الملف. |
| `OutcomeChannelTests.test_the_scan_wrapper_sets_the_sink_before_running_a_collector(self)` | 530 | راجع التنفيذ والـcallers في الملف. |

## tests/test_crawler_seed_budget.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CrawlerPageSemanticsTests.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerPageSemanticsTests._crawl(self, pages)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerPageSemanticsTests._crawl.fake(url, auth=True)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerPageSemanticsTests.test_a_context_redirect_resolves_links_from_the_final_url(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerPageSemanticsTests.test_a_404_seed_is_not_recorded_as_an_endpoint(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerSeedBudgetTests.test_default_budget_stays_bounded(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerSeedBudgetTests.test_operator_seeds_extend_the_budget(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerSeedBudgetTests.test_hard_ceiling_is_never_exceeded(self)` | 62 | راجع التنفيذ والـcallers في الملف. |

## tests/test_credentials.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CredentialsTest.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `CredentialsTest.test_roundtrip_and_location(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CredentialsTest.test_delete_and_missing(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `CredentialsTest.test_redact(self)` | 30 | راجع التنفيذ والـcallers في الملف. |

## tests/test_csrf_phpinfo_second_order.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_post_form(action='/save', fields='<input name="email"><input type="submit">')` | 22 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__init__(self, code=200, headers=None, body='', scheme='https', host='example.test')` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__enter__(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__enter__.fake_http(method, url, **kw)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__exit__(self, *exc)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest._run(self, **kw)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_a_token_less_post_form_on_a_cookie_without_samesite_confirms(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_the_summary_says_nothing_was_submitted(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_an_anti_csrf_field_is_not_found(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_the_django_field_name_is_recognised(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_a_request_verification_token_is_recognised(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_one_tokenized_form_does_not_excuse_a_second_bare_form(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_samesite_lax_is_a_defence_against_a_cross_site_post(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_samesite_strict_is_a_defence(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_a_get_only_page_cannot_be_judged(self)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_a_page_without_forms_cannot_be_judged(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_a_redirect_is_not_a_verdict(self)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_a_json_body_is_not_a_verdict(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_a_transport_failure_says_rerun(self)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_a_missing_url_is_an_error(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_the_evidence_names_the_fields_but_never_their_values(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `CsrfSurfaceTest.test_it_does_not_follow_redirects(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest._run(self, **kw)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest.test_a_real_phpinfo_report_confirms(self)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest.test_the_evidence_quotes_no_configuration_value(self)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest.test_the_function_marker_alone_is_not_enough(self)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest.test_a_page_that_mentions_php_only_is_not_found(self)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest.test_a_soft_404_is_not_found(self)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest.test_403_is_access_controlled_not_a_finding(self)` | 187 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest.test_404_is_absent(self)` | 192 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest.test_500_is_inconclusive(self)` | 196 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoPageTest.test_a_transport_failure_is_inconclusive(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest._run(self, **kw)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest._run_markup(self, body)` | 216 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_an_unescaped_stored_value_confirms(self)` | 222 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_a_plain_marker_says_encoding_was_not_tested(self)` | 227 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_an_escaped_stored_value_is_not_found(self)` | 231 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_a_raw_markup_marker_confirms_unescaped_storage(self)` | 236 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_an_absent_marker_is_inconclusive(self)` | 241 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_both_forms_on_one_page_cannot_be_attributed(self)` | 246 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_a_marker_in_the_request_url_is_refused(self)` | 253 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_a_short_marker_is_refused(self)` | 262 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_a_login_gate_is_inconclusive(self)` | 269 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSinkTest.test_the_evidence_never_quotes_the_marker(self)` | 274 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSessionCookieTest._run(self, body='', code=200, headers=None, resolved='PHPSESSID=lab')` | 290 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSessionCookieTest.test_the_bound_session_cookie_is_sent_and_confirms(self)` | 298 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSessionCookieTest.test_a_pasted_cookie_still_wins(self)` | 305 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSessionCookieTest.test_without_a_session_or_a_cookie_the_answer_names_the_fix(self)` | 317 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderSessionCookieTest.test_a_session_bound_to_another_host_changes_nothing(self)` | 325 | راجع التنفيذ والـcallers في الملف. |
| `RegistrationTest.test_all_three_are_automated(self)` | 340 | راجع التنفيذ والـcallers في الملف. |
| `RegistrationTest.test_each_asks_for_a_page_and_no_write(self)` | 345 | راجع التنفيذ والـcallers في الملف. |
| `RegistrationTest.test_second_order_exposes_an_optional_write_confirmation(self)` | 356 | راجع التنفيذ والـcallers في الملف. |
| `AutoRunGuardTest.test_second_order_is_skipped_without_an_operator_marker(self)` | 373 | راجع التنفيذ والـcallers في الملف. |
| `AutoRunGuardTest.test_the_two_page_checks_can_be_prefilled_from_a_finding(self)` | 380 | راجع التنفيذ والـcallers في الملف. |

## tests/test_csrf_token_suppression.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `finding(fid: int, *, fields=(), path='/vulnerabilities/csrf/')` | 34 | A stored capture shaped like the collector writes it. |
| `CsrfTokenSuppressionTests.setUpClass(cls)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.hits(self, fid, **kw)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_a_visible_token_suppresses_the_missing_token_draft(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_no_token_still_reaches_the_draft(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_an_invalid_token_draft_is_never_suppressed(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_common_token_names_are_recognised(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_a_hidden_token_like_field_is_recognised(self)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_a_visible_field_merely_called_token_is_not_enough(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_a_draft_that_is_not_about_csrf_is_untouched(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_a_websocket_handshake_draft_is_untouched(self)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_only_the_two_missing_token_drafts_are_in_scope(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_a_route_with_no_captured_input_is_not_a_state_change(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenSuppressionTests.test_a_form_without_a_token_keeps_the_draft(self)` | 129 | راجع التنفيذ والـcallers في الملف. |

## tests/test_curriculum_index.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TestCurriculumIndex.test_index_is_current(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TestCurriculumIndex.test_cards_cover_every_shipped_playbook(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TestCurriculumIndex.test_zero_input_class_is_explicit(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `TestCurriculumIndex.test_pack_members_load(self)` | 38 | راجع التنفيذ والـcallers في الملف. |

## tests/test_dalfox_verdict.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DalfoxVerdictTests._run(self, stdout: str)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `DalfoxVerdictTests.test_a_reworded_zero_still_reads_as_not_found(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `DalfoxVerdictTests.test_a_verified_finding_still_confirms(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `DalfoxVerdictTests.test_a_non_zero_count_is_not_read_as_zero(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `DalfoxVerdictTests.test_the_old_phrase_fallback_is_kept(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `DalfoxVerdictTests.test_a_reflection_without_verification_is_inconclusive(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `DalfoxVerdictTests.test_zero_xss_without_a_reflection_stays_not_found(self)` | 61 | راجع التنفيذ والـcallers في الملف. |

## tests/test_desync.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DesyncTests.inputs(self, url, classification='CL.TE')` | 10 | راجع التنفيذ والـcallers في الملف. |
| `DesyncTests.run_check(self, inputs)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `DesyncTests.test_four_classifications_positive_secure_and_latency_controls(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `DesyncTests.test_confirmation_scope_and_isolation_refuse_before_socket(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `DesyncTests.test_disturbance_and_missing_oracle_are_inconclusive(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `DesyncTests.test_raw_cap_scope_timeout_and_circuit_release(self)` | 56 | راجع التنفيذ والـcallers في الملف. |

## tests/test_detection_probes.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DetectionProbeTests.setUp(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.run_probe(self, func, fake, **extra)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.run_probe.transport(method, url, **kw)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_lfi_canary_repeated_and_absent_controls(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_lfi_canary_repeated_and_absent_controls.http(method, url, kw, index)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_lfi_cannot_confirm_reflected_baseline_marker(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_login_redirect_never_becomes_lfi_negative(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_stored_markup_requires_independent_get(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_stored_markup_requires_independent_get.http(method, url, kw, index)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_stored_reflection_on_post_is_not_persistence(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_stored_reflection_on_post_is_not_persistence.http(method, url, kw, index)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_cross_service_form_never_gets_credentials(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_held_out_prediction(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_held_out_prediction.http(method, url, kw, index)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_small_nonconstant_sequence_not_declared_secure(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_small_nonconstant_sequence_not_declared_secure.http(method, url, kw, index)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_server_clock_is_confirmed(self)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_server_clock_is_confirmed.http(method, url, kw, index)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_hash_of_a_counter_is_confirmed(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_hash_of_a_counter_is_confirmed.http(method, url, kw, index)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_random_hex_is_never_confirmed(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_random_hex_is_never_confirmed.http(method, url, kw, index)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_brute_three_wrong_attempts_two_second_floors(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_brute_three_wrong_attempts_two_second_floors.http(method, url, kw, index)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_throttle_stops_after_first_signal(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_throttle_stops_after_first_signal.http(method, url, kw, index)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_rate_limit_headers_are_evidence_not_extra_attempts(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_rate_limit_headers_are_evidence_not_extra_attempts.http(method, url, kw, index)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_role_page_needs_anonymous_and_privileged_controls(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_role_page_needs_anonymous_and_privileged_controls.http(method, url, kw, index)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_role_page_public_marker_is_not_bypass_proof(self)` | 160 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_base64_requires_two_fresh_plaintext_outputs(self)` | 164 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_base64_requires_two_fresh_plaintext_outputs.http(method, url, kw, index)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_command_split_marker_rejects_verbatim_echo(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_command_split_marker_rejects_verbatim_echo.http(method, url, kw, index)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_command_two_split_markers_confirm_without_shell_session(self)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_command_two_split_markers_confirm_without_shell_session.http(method, url, **kw)` | 180 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_all_new_probes_require_runner_confirmation_before_traffic(self)` | 189 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_original_baseline_and_small_repeatable_difference(self)` | 195 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_original_baseline_and_small_repeatable_difference.http(method, url, **kw)` | 197 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_context_sweep_finds_a_parenthesised_close(self)` | 212 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_context_sweep_finds_a_parenthesised_close.http(method, url, **kw)` | 217 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_json_body_and_auth_headers_are_sent(self)` | 231 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_json_body_and_auth_headers_are_sent.http(method, url, **kw)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_input_echo_only_cannot_confirm(self)` | 252 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_input_echo_only_cannot_confirm.http(method, url, **kw)` | 253 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_cookie_carried_and_login_not_found_guard_in_existing_checks(self)` | 260 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_upload_submit_fields_and_relative_path_fetch(self)` | 266 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_upload_submit_fields_and_relative_path_fetch.http(method, url, kw, index)` | 268 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_time_based_payload_is_confirmed_by_measured_delay(self)` | 279 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_time_based_payload_is_confirmed_by_measured_delay.http(method, url, **kw)` | 284 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_json_sink_needs_parsed_value_and_dom_sink(self)` | 301 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_json_sink_needs_parsed_value_and_dom_sink.http(method, url, kw, index)` | 302 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_json_reflection_without_dom_sink_is_inconclusive(self)` | 315 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_json_reflection_without_dom_sink_is_inconclusive.http(method, url, kw, index)` | 316 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_json_encoded_value_is_not_confirmed(self)` | 324 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_json_encoded_value_is_not_confirmed.http(method, url, kw, index)` | 325 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_access_is_anonymous_and_content_shaped(self)` | 335 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_access_is_anonymous_and_content_shaped.http(method, url, kw, index)` | 336 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_login_redirect_is_not_a_bypass(self)` | 345 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_login_redirect_is_not_a_bypass.http(method, url, kw, index)` | 346 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_page_uses_the_cookie_and_the_file_stays_anonymous(self)` | 353 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_page_uses_the_cookie_and_the_file_stays_anonymous.http(method, url, kw, index)` | 354 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_page_falls_back_to_the_bound_session(self)` | 364 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_page_falls_back_to_the_bound_session.http(method, url, kw, index)` | 365 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_detection_does_not_depend_on_path_or_file_name(self)` | 374 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_direct_file_detection_does_not_depend_on_path_or_file_name.http(method, url, kw, index)` | 375 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_user_agent_gate_differential_is_confirmed(self)` | 386 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_user_agent_gate_differential_is_confirmed.http(method, url, kw, index)` | 387 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_user_agent_requests_carry_the_operator_cookie(self)` | 396 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_user_agent_requests_carry_the_operator_cookie.http(method, url, kw, index)` | 397 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_user_agent_detection_does_not_depend_on_names(self)` | 408 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_user_agent_detection_does_not_depend_on_names.http(method, url, kw, index)` | 409 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_cookie_markup_without_consumer_is_inconclusive(self)` | 418 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_cookie_markup_without_consumer_is_inconclusive.http(method, url, kw, index)` | 419 | راجع التنفيذ والـcallers في الملف. |

## tests/test_disambiguation.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `entry(eid: str, cls: str, evidence: str, **extra)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `suggestion(fid: int, pid: str, score: float)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `TfidfEmbedTests.setUp(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `TfidfEmbedTests.test_generic_word_weighs_less_than_a_distinctive_one(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `TfidfEmbedTests.test_boilerplate_weighs_less_than_technical_vocabulary(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `TfidfEmbedTests.test_ordering_is_strict_and_measurable_not_a_rounding_artifact(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `TfidfEmbedTests.test_a_term_absent_from_the_corpus_gets_the_maximum_weight(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `TfidfEmbedTests.test_unfitted_embedder_reproduces_lexical_v2(self)` | 92 | The ablation's control: no fit, no idf, same vectors as v2. |
| `TfidfEmbedTests.test_char_grams_are_an_optional_feature_not_the_basis(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `TfidfEmbedTests.test_v3_is_opt_in_and_v2_stays_the_default(self)` | 109 | TF-IDF measured +0 over v2, so it does not get to be the default. |
| `DiscriminatorTests.setUp(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `DiscriminatorTests._layer(self, **kw)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `DiscriminatorTests._finding(self, formats)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `DiscriminatorTests.test_discriminator_flips_a_tie_the_cosine_loses(self)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `DiscriminatorTests.test_zero_gamma_is_the_plain_cosine_control(self)` | 167 | With gamma=0 the discriminator must have no effect at all — that is |
| `DiscriminatorTests.test_absent_discriminator_earns_nothing(self)` | 179 | راجع التنفيذ والـcallers في الملف. |
| `DiscriminatorTests.test_bonus_is_proportional_to_the_matched_share(self)` | 186 | راجع التنفيذ والـcallers في الملف. |
| `DiscriminatorTests.test_bonus_saturates_and_never_exceeds_gamma(self)` | 196 | Two confirming terms are worth more than one but still bounded by |
| `DiscriminatorTests.test_matching_is_word_bounded_not_a_bare_substring(self)` | 221 | `red` must not fire on `shared`/`required` — the failure mode a plain |
| `NegativeControlTests.setUp(self)` | 246 | راجع التنفيذ والـcallers في الملف. |
| `NegativeControlTests._entries(self, negative: str='a login form with a password field')` | 251 | راجع التنفيذ والـcallers في الملف. |
| `NegativeControlTests._group(self)` | 260 | راجع التنفيذ والـcallers في الملف. |
| `NegativeControlTests.test_off_by_default_and_never_embedded(self)` | 264 | The default configuration must not pay for 44 extra embeddings. |
| `NegativeControlTests.test_penalty_lowers_the_score_of_the_class_it_describes(self)` | 271 | A negative control that *is* the observation is the worst case: the |
| `NegativeControlTests.test_threshold_disqualifies_instead_of_shifting(self)` | 289 | A threshold is a veto, not a weight: the class is zeroed, which is a |
| `NegativeControlTests.test_unreachable_threshold_is_identical_to_the_feature_being_off(self)` | 300 | A threshold no cosine can reach is the measurement switch the round-4 |
| `JsonKeyTests.setUp(self)` | 325 | راجع التنفيذ والـcallers في الملف. |
| `JsonKeyTests._layer(self, **kw)` | 328 | راجع التنفيذ والـcallers في الملف. |
| `JsonKeyTests._finding(self, keys)` | 337 | راجع التنفيذ والـcallers في الملف. |
| `JsonKeyTests.test_keys_are_extracted_and_normalised(self)` | 342 | راجع التنفيذ والـcallers في الملف. |
| `JsonKeyTests.test_jaccard_prefers_the_class_whose_evidence_names_more_keys(self)` | 347 | The real corpus writes field names literally (`sealed`, `cluster_name`, |
| `JsonKeyTests.test_multi_word_key_written_as_prose_does_not_count(self)` | 369 | The asymmetry that limits this feature: the observation side has |
| `JsonKeyTests.test_no_vocabulary_means_no_feature(self)` | 381 | Without the scan's field-name vocabulary there is nothing to |
| `JsonKeyTests.test_observation_without_keys_is_untouched(self)` | 394 | `/x/093/` is `text/plain` with zero JSON keys; the feature cannot see |
| `JsonKeyTests.test_weight_zero_keeps_the_feature_off(self)` | 405 | راجع التنفيذ والـcallers في الملف. |
| `SchemaTests.test_valid_entry_round_trips(self)` | 416 | راجع التنفيذ والـcallers في الملف. |
| `SchemaTests.test_request_line_is_not_evidence(self)` | 421 | راجع التنفيذ والـcallers في الملف. |
| `SchemaTests.test_ai_draft_is_rejected(self)` | 431 | راجع التنفيذ والـcallers في الملف. |
| `SchemaTests.test_unknown_class_is_an_error_not_a_skip(self)` | 441 | راجع التنفيذ والـcallers في الملف. |
| `SchemaTests.test_discriminators_default_to_empty(self)` | 461 | No entry carries a hand-written term unless a measured collision |
| `SchemaTests.test_discriminator_must_be_lowercase_and_matchable(self)` | 469 | راجع التنفيذ والـcallers في الملف. |
| `SchemaTests.test_duplicate_discriminator_is_rejected(self)` | 479 | راجع التنفيذ والـcallers في الملف. |
| `EmbedTests.test_deterministic_across_instances(self)` | 491 | راجع التنفيذ والـcallers في الملف. |
| `EmbedTests.test_dissimilar_text_is_less_similar(self)` | 497 | راجع التنفيذ والـcallers في الملف. |
| `RerankTests.setUp(self)` | 507 | راجع التنفيذ والـcallers في الملف. |
| `RerankTests._layer(self, **kw)` | 516 | راجع التنفيذ والـcallers في الملف. |
| `RerankTests.test_single_candidate_is_untouched(self)` | 519 | راجع التنفيذ والـcallers في الملف. |
| `RerankTests.test_no_near_tie_is_untouched(self)` | 526 | راجع التنفيذ والـcallers في الملف. |
| `RerankTests.test_near_tie_without_coverage_falls_back(self)` | 533 | راجع التنفيذ والـcallers في الملف. |
| `RerankTests.test_near_tie_with_coverage_reorders_and_preserves_set(self)` | 540 | راجع التنفيذ والـcallers في الملف. |
| `RerankTests.test_uncovered_candidate_is_never_jumped(self)` | 551 | راجع التنفيذ والـcallers في الملف. |
| `RerankTests.test_rank_order_outside_the_band_keeps_its_slot(self)` | 560 | `match_all` ranks by tier + A-29 order key, so rank 1 can carry a |
| `RerankTests.test_no_embedder_means_no_change(self)` | 576 | راجع التنفيذ والـcallers في الملف. |
| `RerankTests.test_min_entries_guard_disables_thin_classes(self)` | 584 | راجع التنفيذ والـcallers في الملف. |
| `ParseTests.test_four_way_split(self)` | 616 | راجع التنفيذ والـcallers في الملف. |
| `ParseTests.test_html_headings_become_sections(self)` | 628 | راجع التنفيذ والـcallers في الملف. |

## tests/test_doc_copy_guard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_finding(path, content_type, body, *, with_stats=True)` | 69 | A finding shaped exactly like the crawler's endpoint evidence. |
| `_fired(finding)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `PasswdOnDocRoute.test_real_file_fires_on_doc_route(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `PasswdOnDocRoute.test_quoted_fragment_stays_suppressed(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `PasswdOnDocRoute.test_neutral_route_fragment_still_fires(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `PasswdOnDocRoute.test_missing_stats_keeps_the_old_suppression(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiDocumentVsPaste.test_yaml_document_fires(self)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiDocumentVsPaste.test_text_plain_paste_on_neutral_route_is_suppressed(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiDocumentVsPaste.test_text_plain_is_allowed_when_the_route_names_the_artifact(self)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiDocumentVsPaste.test_json_root_with_a_non_spec_key_is_a_sample(self)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `OpenApiDocumentVsPaste.test_conforming_json_document_fires(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigGrammar.test_prose_mention_is_not_the_document(self)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigGrammar.test_real_config_still_fires(self)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `HtmlQuotedSample.test_tomcat_decoy_quoting_the_page_is_suppressed(self)` | 174 | راجع التنفيذ والـcallers في الملف. |
| `HtmlQuotedSample.test_real_manager_page_fires(self)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `HtmlQuotedSample.test_a_page_that_only_links_the_manager_does_not_fire(self)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `ResetFormOnDocRoute.test_real_form_fires(self)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `ResetFormOnDocRoute.test_guide_page_with_escaped_sample_stays_suppressed(self)` | 205 | راجع التنفيذ والـcallers في الملف. |
| `StructuralPosition.test_route_segment_spelling_a_header_is_not_header_evidence(self)` | 214 | راجع التنفيذ والـcallers في الملف. |
| `StructuralPosition.test_a_captured_allow_header_is_still_evidence(self)` | 220 | راجع التنفيذ والـcallers في الملف. |
| `StructuralPosition.test_prose_listing_of_autoindex_markers_is_a_quotation(self)` | 228 | راجع التنفيذ والـcallers في الملف. |
| `StructuralPosition.test_a_debug_page_that_prints_its_marker_in_a_paragraph_is_not_a_quotation(self)` | 234 | راجع التنفيذ والـcallers في الملف. |
| `StructuralPosition.test_a_documentation_route_treats_a_paragraph_mention_as_commentary(self)` | 245 | راجع التنفيذ والـcallers في الملف. |
| `StructuralPosition.test_a_real_listing_keeps_its_markers(self)` | 257 | راجع التنفيذ والـcallers في الملف. |
| `ThresholdVariants.test_passwd_at_exactly_three_records_fires_on_a_doc_route(self)` | 268 | راجع التنفيذ والـcallers في الملف. |
| `ThresholdVariants.test_single_section_git_config_fires(self)` | 277 | راجع التنفيذ والـcallers في الملف. |
| `ThresholdVariants.test_reset_form_in_a_table_fires(self)` | 286 | راجع التنفيذ والـcallers في الملف. |
| `ThresholdVariants.test_spec_with_octet_stream_media_needs_its_route_name(self)` | 297 | راجع التنفيذ والـcallers في الملف. |
| `HeadingOnADocRoute.test_a_guide_heading_does_not_serve_a_format(self)` | 310 | راجع التنفيذ والـcallers في الملف. |
| `HeadingOnADocRoute.test_the_same_heading_on_a_real_console_route_is_evidence(self)` | 317 | راجع التنفيذ والـcallers في الملف. |
| `HeadingOnADocRoute.test_a_marker_outside_the_heading_still_serves_the_format(self)` | 324 | راجع التنفيذ والـcallers في الملف. |

## tests/test_dom_xss_csp.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_probe(vector='markup')` | 30 | راجع التنفيذ والـcallers في الملف. |
| `_obs(csp=None, html=None)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `CspViolationTests.test_a_blocked_inline_handler_names_the_directive(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `CspViolationTests.test_without_a_violation_csp_is_not_blamed(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `CspViolationTests.test_a_violation_for_another_token_is_not_attributed(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `CspViolationTests.test_a_non_script_directive_is_not_a_blocked_probe(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `InstrumentationRecordsViolationsTests.setUp(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `InstrumentationRecordsViolationsTests.test_the_listener_is_installed_and_exposed(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `InstrumentationRecordsViolationsTests.test_the_generated_script_is_valid_javascript(self)` | 91 | راجع التنفيذ والـcallers في الملف. |

## tests/test_encoder.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `RoundTripTests.test_all_codecs_roundtrip(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `RoundTripTests.test_xor_roundtrip_char_and_numeric_key(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `RoundTripTests.test_form_codec_handles_plus_as_space(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `RoundTripTests.test_list_codecs_covers_registry(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `InvalidInputTests.test_bad_payloads_raise(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `InvalidInputTests.test_gzip_decode_rejects_expansion_beyond_cap(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `InvalidInputTests.test_jwt_decode_real_shape(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `InvalidInputTests.test_checks_helpers_share_implementation(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `ScanReuseTests.test_url_encoded_secret_still_detected(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `ScanReuseTests.test_base64_blob_secret_still_detected(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `ScanReuseTests.test_hex_embedded_secret_still_detected(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `ScanReuseTests.test_binary_garbage_never_crashes_nor_matches(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `ScanReuseTests.test_plain_and_encoded_same_secret_yield_one(self)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `ScanReuseTests.test_decoded_variants_bounded_and_total(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.setUp(self)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_form_roundtrip(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_form_error_is_shown_not_500(self)` | 149 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_api_ok_and_400(self)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `CliTests.test_list_and_convert(self)` | 167 | راجع التنفيذ والـcallers في الملف. |
| `CliTests.test_cli_bad_codec_exit_2(self)` | 177 | راجع التنفيذ والـcallers في الملف. |

## tests/test_encoding_oracle.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `finding(fid: int, path: str, *, formats=(), params=())` | 29 | A stored capture the matcher can read (same shape the collector writes). |
| `_b64(text: str)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `EncodedTextDetectorTests.test_an_encoded_message_is_detected(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `EncodedTextDetectorTests.test_an_inline_asset_is_not_an_encoded_message(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `EncodedTextDetectorTests.test_a_digest_is_not_an_encoded_message(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `EncodedTextDetectorTests.test_an_ordinary_page_is_not_an_encoded_message(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `EncodedTextDetectorTests.test_the_detector_reads_raw_case(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `EncodingOracleEvidenceTests.setUpClass(cls)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `EncodingOracleEvidenceTests.test_the_draft_now_carries_a_tier_b_token(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `EncodingOracleEvidenceTests.test_a_synthetic_oracle_response_is_suggested(self)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `EncodingOracleEvidenceTests.test_the_route_alone_does_not_suggest_it(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `EncodingOracleEvidenceTests.test_another_format_does_not_suggest_it(self)` | 101 | راجع التنفيذ والـcallers في الملف. |

## tests/test_endpoint_capture.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_observation(classification='auth-gated')` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CaptureCase.setUp(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `CaptureCase.tearDown(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `CaptureCase.add(self, path, source='crawler')` | 52 | راجع التنفيذ والـcallers في الملف. |
| `CaptureCase._wait(predicate, timeout=5.0)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `ExactlyOnceTests.test_new_endpoint_is_enqueued_and_rediscovery_is_not(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `ExactlyOnceTests.test_new_endpoint_is_enqueued_and_rediscovery_is_not.fake_capture(project, session, lines, row, scan_id=None)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `ExactlyOnceTests.test_reservation_is_the_exactly_once_guard(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `ExactlyOnceTests.test_without_an_active_scan_nothing_is_reserved(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `DualModeCaptureTests.test_capture_uses_the_operator_session_and_stores_both_modes(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `DualModeCaptureTests.test_capture_is_refused_outside_scope(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `DualModeCaptureTests.test_finding_gets_the_stored_capture_even_when_its_writer_did_not(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `DualModeCaptureTests.test_existing_crawl_modes_evidence_is_never_overwritten(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `PriorityBackfillTests.test_draft_tokens_come_before_the_tail(self)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `PriorityBackfillTests.test_draft_tokens_come_before_the_tail.fake_capture(project, session, lines, row, scan_id=None)` | 177 | راجع التنفيذ والـcallers في الملف. |
| `PriorityBackfillTests.test_priority_only_leaves_the_tail_pending(self)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `PriorityBackfillTests.test_second_backfill_does_not_fetch_again(self)` | 197 | راجع التنفيذ والـcallers في الملف. |
| `PriorityBackfillTests.test_second_backfill_does_not_fetch_again.fake_capture(project, session, lines, row, scan_id=None)` | 201 | راجع التنفيذ والـcallers في الملف. |

## tests/test_endpoint_inputs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_finding(value, raw, *, fid=1, path=None)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `_pb(indicator, *, steps=None, pid='t-form', **over)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `ParseFormTests.test_action_method_and_name_type_only(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `ParseFormTests.test_values_are_never_extracted(self)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `ParseFormTests.test_query_params_are_unique_names(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `ParseFormTests.test_evidence_tokens_include_form_namespace_and_file_type(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `InventoryTests.setUp(self)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `InventoryTests.add(self, path, query='')` | 124 | راجع التنفيذ والـcallers في الملف. |
| `InventoryTests.test_every_endpoint_is_listed_with_forms_and_params(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `InventoryTests.test_a_suggestion_removes_the_candidate_flag_but_not_the_row(self)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `MatcherFormEvidenceTests.test_file_input_floors_an_upload_playbook(self)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `MatcherFormEvidenceTests.test_generic_text_field_does_not_floor(self)` | 184 | راجع التنفيذ والـcallers في الملف. |
| `MatcherFormEvidenceTests.test_generic_name_field_is_not_mechanism_evidence(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `MatcherFormEvidenceTests.test_file_input_does_not_floor_an_unrelated_upload_step(self)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `MatcherFormEvidenceTests.test_sink_named_text_field_floors_its_playbook(self)` | 224 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests._row(self, forms=(), params=(), query='')` | 238 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_query_string_names_are_candidates(self)` | 242 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_login_fields_and_selects_are_skipped(self)` | 247 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_generic_names_stay_closed_while_the_record_selector_survives(self)` | 257 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_lone_id_field_is_a_record_selector(self)` | 270 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_id_on_a_multi_input_form_is_still_a_record_selector(self)` | 283 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_query_id_survives_a_second_query_parameter(self)` | 298 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_three_random_generic_inputs_stay_closed(self)` | 306 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_post_candidate_carries_its_body_names(self)` | 312 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_whitelist_key_name_is_not_an_lfi_parameter(self)` | 320 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_id_shaped_query_parameter_is_a_sqlmap_question(self)` | 329 | راجع التنفيذ والـcallers في الملف. |
| `InputCandidateTests.test_sink_fields_map_to_one_probe_class(self)` | 344 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.setUp(self)` | 368 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.add(self, path, page)` | 375 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.suggestions(self)` | 386 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.bridge(self)` | 395 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.injection_suggestions(self)` | 399 | G-23: sqlmap suggestions queued by the login-form bridge. |
| `LoginBridgeTests.test_one_suggestion_per_form_however_many_routes_serve_it(self)` | 413 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_two_different_login_forms_stay_two(self)` | 421 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_password_change_form_is_not_a_login_surface(self)` | 428 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_a_registration_form_is_not_a_login_surface(self)` | 438 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_the_login_form_next_to_it_still_counts(self)` | 449 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_a_token_only_password_form_is_not_a_login(self)` | 458 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_a_login_form_does_not_queue_an_injection_suggestion(self)` | 470 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_a_registration_form_queues_no_injection_suggestion(self)` | 478 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_a_plain_search_form_gets_no_LOGIN_bridge_suggestion(self)` | 486 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_no_injection_suggestion_per_login_form_however_many_routes(self)` | 498 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_account_recovery_form_is_not_a_login_surface(self)` | 504 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_the_suggestion_names_the_identity_slot(self)` | 517 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_profile_upload_form_with_password_is_not_a_login(self)` | 529 | راجع التنفيذ والـcallers في الملف. |
| `LoginBridgeTests.test_js_json_login_gets_a_json_sqlmap_suggestion(self)` | 545 | راجع التنفيذ والـcallers في الملف. |
| `ReflectionGateTests.setUp(self)` | 577 | راجع التنفيذ والـcallers في الملف. |
| `ReflectionGateTests.add_form(self)` | 584 | راجع التنفيذ والـcallers في الملف. |
| `ReflectionGateTests.suggestions(self)` | 599 | راجع التنفيذ والـcallers في الملف. |
| `ReflectionGateTests.test_no_reflection_means_no_dalfox_bridge_suggestion(self)` | 607 | راجع التنفيذ والـcallers في الملف. |
| `ReflectionGateTests.test_raw_reflection_for_the_same_param_admits_dalfox(self)` | 612 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.setUp(self)` | 630 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.add(self, path, page='', cookies=None, post_actions=None)` | 637 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.csrf_hits(self)` | 657 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.findings(self)` | 660 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.bridge(self)` | 668 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_a_session_cookie_is_recorded_but_not_claimed(self)` | 686 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_one_finding_per_cookie_name_not_per_route(self)` | 694 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_a_second_cookie_name_is_a_second_question(self)` | 700 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_the_probe_never_runs_without_the_flag(self)` | 707 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_a_confirmed_sequence_is_the_only_thing_that_claims_weakness(self)` | 717 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_an_inconclusive_probe_claims_nothing(self)` | 730 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_a_redacted_cookie_name_never_becomes_a_suggestion(self)` | 744 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_a_non_session_cookie_is_not_a_weak_id_question(self)` | 751 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_token_less_password_form_without_samesite_is_a_csrf_candidate(self)` | 756 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_samesite_is_the_defence_that_silences_the_rule(self)` | 761 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_a_token_field_silences_the_rule(self)` | 767 | راجع التنفيذ والـcallers في الملف. |
| `CookieBridgeTests.test_a_login_form_is_not_a_csrf_candidate(self)` | 775 | راجع التنفيذ والـcallers في الملف. |
| `AuthzBridgeTests.setUp(self)` | 799 | راجع التنفيذ والـcallers في الملف. |
| `AuthzBridgeTests.run_bridge(self, anon_payload, priv_payload, ord_payload, priv_role='admin', ord_role='user')` | 821 | راجع التنفيذ والـcallers في الملف. |
| `AuthzBridgeTests.test_authenticated_is_not_treated_as_a_lower_role(self)` | 839 | راجع التنفيذ والـcallers في الملف. |
| `AuthzBridgeTests.test_a_lower_role_receiving_the_collection_is_a_finding(self)` | 854 | راجع التنفيذ والـcallers في الملف. |
| `AuthzBridgeTests.test_a_public_collection_is_not_an_authorization_flaw(self)` | 859 | راجع التنفيذ والـcallers في الملف. |
| `AuthzBridgeTests.test_a_denied_lower_role_is_not_a_finding(self)` | 864 | راجع التنفيذ والـcallers في الملف. |
| `AuthzBridgeTests.test_no_privileged_role_means_no_claim(self)` | 869 | راجع التنفيذ والـcallers في الملف. |
| `AuthzBridgeTests.test_an_error_envelope_is_not_a_collection(self)` | 879 | راجع التنفيذ والـcallers في الملف. |
| `AuthzCandidateTests.setUp(self)` | 906 | راجع التنفيذ والـcallers في الملف. |
| `AuthzCandidateTests._capture(self, path, auth=None, anon=None)` | 913 | راجع التنفيذ والـcallers في الملف. |
| `AuthzCandidateTests._run(self)` | 928 | راجع التنفيذ والـcallers في الملف. |
| `AuthzCandidateTests._run.reply(_project, url, auth)` | 931 | راجع التنفيذ والـcallers في الملف. |
| `AuthzCandidateTests.test_an_endpoint_a_shipped_script_calls_is_a_candidate(self)` | 949 | راجع التنفيذ والـcallers في الملف. |
| `AuthzCandidateTests.test_a_static_asset_is_never_a_candidate(self)` | 959 | راجع التنفيذ والـcallers في الملف. |
| `AuthzCandidateTests.test_a_script_endpoint_is_tried_before_a_pile_of_guesses(self)` | 968 | راجع التنفيذ والـcallers في الملف. |
| `RequestTestGateTests.setUp(self)` | 982 | راجع التنفيذ والـcallers في الملف. |
| `RequestTestGateTests._post(self, playbook='file-upload-probe', param='uploaded')` | 998 | راجع التنفيذ والـcallers في الملف. |
| `RequestTestGateTests.test_request_queues_a_suggestion_and_never_executes(self)` | 1005 | راجع التنفيذ والـcallers في الملف. |
| `RequestTestGateTests.test_unknown_parameter_is_refused(self)` | 1017 | راجع التنفيذ والـcallers في الملف. |
| `RequestTestGateTests.test_playbook_without_a_check_is_refused(self)` | 1024 | راجع التنفيذ والـcallers في الملف. |
| `RequestTestGateTests.test_repeated_request_reuses_the_existing_suggestion(self)` | 1028 | راجع التنفيذ والـcallers في الملف. |
| `PostApprovalPageTests.setUp(self)` | 1039 | راجع التنفيذ والـcallers في الملف. |
| `PostApprovalPageTests.test_approve_page_carries_the_post_body_and_method(self)` | 1058 | راجع التنفيذ والـcallers في الملف. |
| `PostApprovalPageTests.test_ssti_method_field_is_prefilled_post(self)` | 1070 | راجع التنفيذ والـcallers في الملف. |
| `ApprovalPrefillTests._prefilled(self, playbook_id, raw)` | 1082 | راجع التنفيذ والـcallers في الملف. |
| `ApprovalPrefillTests.test_post_body_is_prefilled_from_the_captured_form(self)` | 1087 | راجع التنفيذ والـcallers في الملف. |
| `ApprovalPrefillTests.test_post_method_is_prefilled_for_a_method_field(self)` | 1095 | راجع التنفيذ والـcallers في الملف. |
| `ApprovalPrefillTests.test_get_url_carries_the_parameter_it_will_be_tested_on(self)` | 1102 | راجع التنفيذ والـcallers في الملف. |
| `ApprovalPrefillTests.test_get_finding_keeps_an_empty_body(self)` | 1118 | راجع التنفيذ والـcallers في الملف. |
| `CspRelaxationTests.test_a_self_only_policy_is_tight(self)` | 1132 | راجع التنفيذ والـcallers في الملف. |
| `CspRelaxationTests.test_unsafe_inline_is_named(self)` | 1137 | راجع التنفيذ والـcallers في الملف. |
| `CspRelaxationTests.test_a_nonce_neutralises_unsafe_inline(self)` | 1141 | راجع التنفيذ والـcallers في الملف. |
| `CspRelaxationTests.test_unsafe_eval_survives_a_nonce(self)` | 1151 | راجع التنفيذ والـcallers في الملف. |
| `CspRelaxationTests.test_strict_dynamic_makes_host_sources_moot_only_with_a_nonce(self)` | 1160 | راجع التنفيذ والـcallers في الملف. |
| `CspRelaxationTests.test_default_src_is_read_only_when_script_src_is_absent(self)` | 1171 | راجع التنفيذ والـcallers في الملف. |
| `CspRelaxationTests.test_wildcard_and_scheme_only_sources_are_named(self)` | 1178 | راجع التنفيذ والـcallers في الملف. |
| `CspRelaxationTests.test_a_policy_without_any_script_directive_is_the_strongest_case(self)` | 1185 | راجع التنفيذ والـcallers في الملف. |
| `CspRelaxationTests.test_a_specific_host_allowlist_is_not_flagged(self)` | 1189 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.setUp(self)` | 1207 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.add(self, path, csp=None, header_name='content-security-policy')` | 1214 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.bridge(self)` | 1231 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.test_a_permissive_policy_is_suggested(self)` | 1240 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.test_a_tight_policy_is_silent(self)` | 1245 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.test_no_csp_header_is_silent(self)` | 1249 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.test_report_only_is_not_this_class(self)` | 1254 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.test_the_header_name_is_matched_case_insensitively(self)` | 1262 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.test_one_suggestion_per_host_not_per_route(self)` | 1268 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.test_a_tight_route_does_not_shadow_a_permissive_one(self)` | 1274 | راجع التنفيذ والـcallers في الملف. |
| `CspBridgeTests.test_the_finding_carries_the_policy_text(self)` | 1281 | راجع التنفيذ والـcallers في الملف. |
| `InlineScriptParamTests.test_category_from_a_client_side_link_map(self)` | 1301 | راجع التنفيذ والـcallers في الملف. |
| `InlineScriptParamTests.test_tokens_and_templates_are_not_harvested(self)` | 1310 | راجع التنفيذ والـcallers في الملف. |
| `InlineScriptParamTests.test_no_script_block_means_no_names(self)` | 1317 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.setUp(self)` | 1329 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.add(self, path, page)` | 1336 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.login(self)` | 1347 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.bridge(self)` | 1352 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.rows(self)` | 1358 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_without_a_session_there_is_no_candidate(self)` | 1370 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_a_storage_field_with_a_session_is_a_suggestion(self)` | 1375 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_a_search_field_is_not_storage(self)` | 1383 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_a_get_form_is_not_storage(self)` | 1389 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_the_suggestion_is_never_a_claim(self)` | 1395 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.setUp(self)` | 1411 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.add(self, path, page)` | 1418 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.login(self)` | 1429 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.bridge(self)` | 1434 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.rows(self)` | 1440 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_without_a_session_there_is_no_candidate(self)` | 1452 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_a_storage_field_with_a_session_is_a_suggestion(self)` | 1457 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_a_search_field_is_not_storage(self)` | 1465 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_a_get_form_is_not_storage(self)` | 1471 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_the_suggestion_is_never_a_claim(self)` | 1477 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_auth_and_validation_forms_are_not_storage_candidates(self)` | 1489 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderBridgeTests.test_only_content_fields_are_second_order_candidates(self)` | 1500 | راجع التنفيذ والـcallers في الملف. |
| `EntityDecodeTests.test_a_single_escaped_ampersand_is_one_decode(self)` | 1518 | راجع التنفيذ والـcallers في الملف. |
| `EntityDecodeTests.test_a_double_escaped_ampersand_leaves_no_remnant(self)` | 1523 | راجع التنفيذ والـcallers في الملف. |
| `EntityDecodeTests.test_the_numeric_form_is_handled_too(self)` | 1529 | راجع التنفيذ والـcallers في الملف. |
| `EntityDecodeTests.test_a_normal_query_is_untouched(self)` | 1532 | راجع التنفيذ والـcallers في الملف. |

## tests/test_evidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `EvidenceTests.test_redaction_before_blob_manifest_and_index_known_secret(self)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_dedup_integrity_and_project_identifiers(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_binary_huge_unparseable_and_html_masked_fully(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_quota_and_disk_full_fail_explicitly(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_quota_and_disk_full_fail_explicitly.fail(path, *args, **kwargs)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_no_fts_still_readable_and_search_unavailable(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_retention_updates_index_and_preserves_pins_and_retests(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_capture_redacts_session_and_records_storage_failure(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_other_project_cannot_read_evidence_id(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_capture_during_parallel_reviewed_job_uses_separate_store_lock(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_transport_capture_optin_and_web_search_escaped(self)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_duplicate_set_cookie_values_redacted_before_disk(self)` | 147 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_duplicate_set_cookie_values_redacted_before_disk.Handler.log_message(self, *args)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `EvidenceTests.test_duplicate_set_cookie_values_redacted_before_disk.Handler.do_GET(self)` | 157 | راجع التنفيذ والـcallers في الملف. |

## tests/test_failure_marker_paging.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `FailureMarkerTest.setUp(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `FailureMarkerTest.test_round_trip(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `FailureMarkerTest.test_corrupt_marker_is_not_a_failure(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `FailureMarkerTest.test_running_row_plus_marker_reports_failed(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `ProjectPagingTest.setUp(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `ProjectPagingTest.tearDown(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `ProjectPagingTest.test_page_returns_only_that_slice(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `ProjectPagingTest.test_page_is_cheaper_than_the_whole_list(self)` | 74 | راجع التنفيذ والـcallers في الملف. |

## tests/test_force_gate.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ForceGateTest.test_draft_cannot_be_force_listed(self)` | 8 | راجع التنفيذ والـcallers في الملف. |
| `ForceGateTest.test_upload_probe_needs_an_upload_surface(self)` | 12 | راجع التنفيذ والـcallers في الملف. |

## tests/test_form_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `FormProbeTest.setUp(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `FormProbeTest.test_both_methods_are_inventoried_and_only_get_carries_params(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `FormProbeTest.test_raw_reflection_is_reported_and_post_form_ignored(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `FormProbeTest.test_raw_reflection_is_reported_and_post_form_ignored.fake(url, *a, **k)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `FormProbeTest.test_escaped_reflection_is_not_called_raw(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `FormProbeTest.test_escaped_reflection_is_not_called_raw.fake(url, *a, **k)` | 64 | راجع التنفيذ والـcallers في الملف. |

## tests/test_frame_protection_check.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `FrameProtectionCheckTest._run(self, headers=None, code=200, body=BODY, inputs=None)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest._run.fake_http(method, url, **kw)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_a_bare_html_page_is_confirmed(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_the_confirmation_states_it_was_not_rendered(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_x_frame_options_deny_is_not_found(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_x_frame_options_sameorigin_is_not_found(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_csp_frame_ancestors_none_is_not_found(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_a_named_ancestor_still_refuses_an_arbitrary_origin(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_csp_without_frame_ancestors_is_still_frameable(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_a_wildcard_ancestor_is_frameable(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_an_unjudgeable_x_frame_options_value_is_inconclusive(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_a_redirect_is_not_a_verdict(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_a_200_login_page_is_the_page_under_test(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_a_non_html_document_is_not_a_verdict(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_an_empty_html_body_is_not_a_verdict(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_a_transport_failure_is_inconclusive_and_says_so(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_a_transport_failure_is_inconclusive_and_says_so.boom(method, url, **kw)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_a_missing_url_is_an_error(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionCheckTest.test_the_evidence_keeps_the_headers_it_judged(self)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionRegistrationTest.test_the_draft_playbook_now_has_an_automated_check(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionRegistrationTest.test_it_asks_for_the_page_and_nothing_that_writes(self)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `FrameProtectionRegistrationTest.test_no_second_confirmation_is_required_for_a_header_read(self)` | 134 | راجع التنفيذ والـcallers في الملف. |

## tests/test_framework_training.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pb(pid='ft-draft-one', **over)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `DraftDirCase.setUp(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `DraftDirCase._import(self, books, text='a write-up about widgets')` | 42 | راجع التنفيذ والـcallers في الملف. |
| `TestStep0DraftRedirect.test_chat_import_lands_in_drafts_not_library(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `TestStep0DraftRedirect.test_existing_library_id_is_skipped(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `TestStep0DraftRedirect.test_equivalent_technique_in_drafts_is_skipped(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `TestStep0DraftRedirect.test_existing_draft_file_is_never_overwritten(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `TestStep0DraftRedirect.test_write_draft_new_reports_outcome(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `TestStep0DraftRedirect.test_write_draft_new_stamps_second_confirmation_for_authn(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `TestStep1Safety.test_shared_module_identity(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `TestStep1Safety.test_auto_save_refuses_whole_document(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `TestStep1Safety.test_web_form_strip_counts_and_keeps_benign(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `TestStep1Safety.test_llm_import_route_shows_banner_and_strips(self)` | 153 | راجع التنفيذ والـcallers في الملف. |
| `TestStep1Safety.test_negative_controls_pass(self)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup._clone(self, source, pid)` | 177 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup.test_write_drafts_skips_id_in_shipped_library(self)` | 183 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup.test_write_drafts_skips_equivalent_key_under_other_id(self)` | 195 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup.test_write_drafts_still_refreshes_its_own_file(self)` | 204 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup.test_import_writeup_near_miss_adds_related_note_without_merge(self)` | 212 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_import_writeup_stamps_provenance_and_low_confidence(self)` | 227 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_extract_many_forces_low_confidence(self)` | 242 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_miners_mined_prefix_and_deterministic_block(self)` | 250 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_markdown_miner_verification_defaults(self)` | 266 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_no_new_playbook_schema_field(self)` | 280 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_offline_route_stamps_source_and_block(self)` | 284 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_llm_route_stamps_source_and_block(self)` | 297 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_provenance_block_round_trips_through_form(self)` | 311 | راجع التنفيذ والـcallers في الملف. |
| `TestStep4ReviewSurface.test_tier_filter_and_machine_draft_badge(self)` | 332 | راجع التنفيذ والـcallers في الملف. |
| `TestStep4ReviewSurface.test_view_shows_draft_badge(self)` | 351 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject._write(self, directory, pb)` | 364 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject._client(self)` | 371 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_confirmed_reject_deletes_and_logs(self)` | 378 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_unconfirmed_reject_refuses(self)` | 395 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_reject_refuses_shipped_file(self)` | 403 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_reject_refuses_tested_tier_in_drafts(self)` | 411 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_reject_log_is_inert_for_the_loader(self)` | 419 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_view_offers_reject_only_for_machine_draft(self)` | 428 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.setUp(self)` | 442 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch._write(self, name, body)` | 448 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch._run(self, *args)` | 453 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch._manifest(self)` | 463 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_offline_batch_writes_drafts_and_manifest(self)` | 468 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_second_run_is_skipped_identical(self)` | 496 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_weapon_document_is_refused_and_batch_continues(self)` | 507 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_weapon_document_is_refused_and_batch_continues._fixture_intact(path)` | 520 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_llm_lane_cap_and_override(self)` | 557 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_llm_lane_writes_after_screening(self)` | 566 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_never_overwrites_an_operator_draft(self)` | 576 | راجع التنفيذ والـcallers في الملف. |
| `_propose_args(pid='agent-widget', **over)` | 591 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.setUp(self)` | 602 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose._context(self, allow=True)` | 614 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose._client(self)` | 620 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_disabled_toggle_refuses_and_writes_no_action(self)` | 627 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_writes_stamped_draft_only(self)` | 635 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_authn_and_sess_force_second_confirmation(self)` | 657 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_weapon_steps_fail_the_action_without_a_file(self)` | 668 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_existing_id_is_skipped(self)` | 675 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_equivalent_technique_is_skipped(self)` | 683 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_propose_counts_toward_the_turn_limit(self)` | 696 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_schema_is_strict_and_has_no_privileged_fields(self)` | 704 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_chat_form_shows_a_visible_toggle(self)` | 716 | راجع التنفيذ والـcallers في الملف. |
| `TestStep8PromptSplit.test_extract_raw_sends_rules_then_untrusted_attachment(self)` | 726 | راجع التنفيذ والـcallers في الملف. |
| `TestStep8PromptSplit.test_extract_raw_sends_rules_then_untrusted_attachment.fake_chat(messages, **kwargs)` | 731 | راجع التنفيذ والـcallers في الملف. |
| `TestStep9Boundaries._client(self)` | 748 | راجع التنفيذ والـcallers في الملف. |
| `TestStep9Boundaries.test_web_import_stays_one_draft_and_never_shadow_extracts(self)` | 755 | راجع التنفيذ والـcallers في الملف. |
| `TestStep9Boundaries.test_authoring_docs_note_g12_and_the_fences(self)` | 768 | راجع التنفيذ والـcallers في الملف. |

## tests/test_gate_script.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `GateTests.test_focused_patterns_cover_the_capability_and_control_tests(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `GateTests.test_the_gate_has_no_matrix_step(self)` | 22 | راجع التنفيذ والـcallers في الملف. |

## tests/test_header_route_override.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_flip(method, url, headers=None, **kwargs)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_redirect_flip(method, url, headers=None, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_always_404(method, url, headers=None, **kwargs)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_soft_404(method, url, headers=None, **kwargs)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `RouteOverrideProbeTests._run(self, http)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `RouteOverrideProbeTests.test_confirmed_when_header_flips_404_to_200(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `RouteOverrideProbeTests.test_redirect_is_not_a_hit(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `RouteOverrideProbeTests.test_no_header_trust_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `RouteOverrideProbeTests.test_soft_404_is_inconclusive(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `RouteOverrideProbeTests.test_transport_error_on_sentinel_is_inconclusive(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `RouteOverrideProbeTests.test_transport_error_on_sentinel_is_inconclusive.boom(method, url, headers=None, **kwargs)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `RouteOverrideProbeTests.test_probe_never_sends_a_body_or_cookie(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `RouteOverrideProbeTests.test_probe_never_sends_a_body_or_cookie.spy(method, url, **kwargs)` | 74 | راجع التنفيذ والـcallers في الملف. |

## tests/test_heading_scope.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `console_page()` | 26 | راجع التنفيذ والـcallers في الملف. |
| `docs_page(with_form: bool=False)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `HeadingScopeTest.test_real_console_under_docs_keeps_its_heading(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `HeadingScopeTest.test_documentation_page_under_docs_is_still_suppressed(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `HeadingScopeTest.test_docs_page_with_a_search_box_is_still_prose(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `HeadingScopeTest.test_console_at_a_normal_route_is_unchanged(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `HeadingScopeTest.test_heading_only_console_without_structure_is_still_ambiguous(self)` | 59 | راجع التنفيذ والـcallers في الملف. |

## tests/test_host_title_gate.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TierGateStatusTests.test_host_title_words_cannot_corroborate_a_status(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TierGateStatusTests.test_two_lookalike_route_words_are_one_signal(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TierGateStatusTests.test_a_structural_token_still_corroborates_a_status(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostDoesNotSuggestHostWideProbes.setUp(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostDoesNotSuggestHostWideProbes.test_cache_poisoning_is_not_suggested_from_a_title(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostDoesNotSuggestHostWideProbes.test_http_methods_xst_is_not_suggested_from_a_title(self)` | 54 | راجع التنفيذ والـcallers في الملف. |

## tests/test_idor_anonymous_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_call(anon, session=None, **overrides)` | 22 | anon/session are lists of (status, body) or an exception instance. |
| `_call.fake(method, url, headers=None, follow_redirects=True)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_an_object_without_a_session_is_confirmed(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_a_missing_marker_is_not_a_finding(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_401_is_a_held_gate(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_a_redirect_to_login_is_a_held_gate(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_a_login_page_that_echoes_the_marker_is_not_a_read(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_an_unstable_body_is_inconclusive(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_a_network_failure_is_inconclusive(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_a_policy_refusal_is_inconclusive(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_no_marker_and_no_query_value_makes_no_request(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_marker_can_be_supplied_explicitly(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_identical_session_view_is_reported(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_different_session_view_still_confirms_on_the_anonymous_read(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `AnonymousReadTests.test_session_view_failure_does_not_confirm(self)` | 107 | راجع التنفيذ والـcallers في الملف. |

## tests/test_ingestion_batch_second_confirm.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `BatchSecondConfirmTest.setUp(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `BatchSecondConfirmTest.tearDown(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `BatchSecondConfirmTest._run(self, *args)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `BatchSecondConfirmTest._draft(self, name: str)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `BatchSecondConfirmTest.test_offline_authn_draft_demands_second_confirmation(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `BatchSecondConfirmTest.test_offline_non_authn_draft_keeps_the_default(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `BatchSecondConfirmTest.test_llm_lane_uses_the_same_rule(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `BatchSecondConfirmTest.test_existing_true_flag_is_never_cleared(self)` | 98 | The rule only adds consent; it must not override an explicit true. |

## tests/test_instrumentation_canary.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CanaryDecodingTests.setUp(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `CanaryDecodingTests.test_the_matcher_decodes_entities_and_uri_components(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `CanaryDecodingTests.test_the_raw_match_is_still_tried_first(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `CanaryDecodingTests.test_the_generated_script_is_valid_javascript(self)` | 38 | راجع التنفيذ والـcallers في الملف. |

## tests/test_instrumentation_syntax.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `InstrumentationSyntaxTests.test_the_module_imports_with_warnings_as_errors(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `InstrumentationSyntaxTests.test_the_click_helper_kept_its_regex(self)` | 33 | راجع التنفيذ والـcallers في الملف. |

## tests/test_integration.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `IntegrationTests.test_http_redirect_blocked_before_request(self)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_http_redirect_blocked_before_request.Handler.do_GET(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_http_redirect_blocked_before_request.Handler.log_message(self, *args)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_fallback_crawls_nested_pages_and_sitemap(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_dns_transient_is_inconclusive(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_directory_fuzz_merges_with_crawler(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_standalone_fuzz_gets_own_scan(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_standalone_fuzz_gets_own_scan.execute(*args)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_rejected_fuzz_execution_marks_failure(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_repeat_suggestion_preserves_approval(self)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_resume_restores_original_plan(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_resume_restores_original_plan.collect(*args)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_project_lock_is_reentrant_and_serializes_threads(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_project_lock_is_reentrant_and_serializes_threads.worker()` | 122 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_evidence_roundtrip_and_tamper_detection(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_empty_selection_is_rejected(self)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_ipv6_url_target(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_auto_fuzz_keeps_scan_running_and_context(self)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_auto_fuzz_keeps_scan_running_and_context.recon(*args, **kwargs)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_auto_fuzz_keeps_scan_running_and_context.fuzz(*args)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_missing_binary_is_partial_not_clean(self)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_missing_binary_is_partial_not_clean.collect(*args)` | 174 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_all_template_syntax(self)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_fuzz_ui_only_receives_filtered_unique_hits(self)` | 189 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_lfi_filter_carries_job_headers_into_refetch(self)` | 203 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_lfi_filter_carries_job_headers_into_refetch.fake_urlopen(req, timeout=15)` | 205 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_lfi_filter_carries_job_headers_into_refetch.fake_urlopen._Resp.__enter__(self)` | 211 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_lfi_filter_carries_job_headers_into_refetch.fake_urlopen._Resp.__exit__(self, *_)` | 212 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_lfi_filter_carries_job_headers_into_refetch.fake_urlopen._Resp.read(self, n=-1)` | 213 | راجع التنفيذ والـcallers في الملف. |
| `IntegrationTests.test_fuzz_failure_reason_is_surfaced(self)` | 227 | راجع التنفيذ والـcallers في الملف. |

## tests/test_interactive_discovery.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_field(index, name, kind='text', tag='input', visible=True)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_form(*, action='/save', method='post', fields=None, submit=True, progress_markers=None)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_simple_post_form_is_eligible(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_simple_get_form_is_eligible(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_password_field_is_rejected(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_auth_progress_and_destructive_fields_are_rejected(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_destructive_action_is_rejected(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_cross_origin_and_multiple_submit_forms_are_rejected(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_select_and_checkbox_forms_are_rejected(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_placeholder_shape_follows_the_control_type(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_submit_control_is_never_filled(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_only_one_eligible_form_is_chosen(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_safe_url_removes_query_values(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_progress_context_requires_manual_review(self)` | 124 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_unknown_progress_marker_fails_closed_without_echo(self)` | 136 | راجع التنفيذ والـcallers في الملف. |
| `EligibilityTests.test_progress_context_is_a_manual_review_skip_not_an_eligible_form(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `TraceTests.Page.__init__(self)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `TraceTests.Page.on(self, name, handler)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `TraceTests.Request.__init__(self, method, url, kind)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `TraceTests.Response.__init__(self, url, status)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `TraceTests.test_only_after_submit_requests_are_reported(self)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.Route.__init__(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.Route.abort(self)` | 198 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.Route.continue_(self)` | 201 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.Request.__init__(self, method, url)` | 205 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests._guard(self)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_exactly_one_post_to_the_selected_action(self)` | 220 | راجع التنفيذ والـcallers في الملف. |
| `GuardTests.test_get_is_not_limited_by_the_post_guard(self)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `PersistenceTests._project(self, root: Path)` | 242 | راجع التنفيذ والـcallers في الملف. |
| `PersistenceTests.test_form_action_and_xhr_endpoint_are_persisted(self)` | 250 | راجع التنفيذ والـcallers في الملف. |
| `RegistrationTests.test_stage_is_opt_in_only(self)` | 272 | راجع التنفيذ والـcallers في الملف. |

## tests/test_js_api_extraction.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `JsApiExtractionTests.test_angular_httpclient_login_carries_post_and_fields(self)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `JsApiExtractionTests.test_fetch_json_body_and_method_are_extracted(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `JsApiExtractionTests.test_axios_method_call_is_extracted(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `JsApiExtractionTests.test_values_are_not_copied_into_evidence(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `JsApiExtractionTests.test_gateway_base_literals_are_combined_with_bare_api_routes(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `JsApiExtractionTests.test_bare_api_path_literals_in_route_tables_are_extracted(self)` | 62 | راجع التنفيذ والـcallers في الملف. |

## tests/test_js_sink_inventory.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SinkPatternTests.test_innerhtml_assignment(self)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `SinkPatternTests.test_document_write(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `SinkPatternTests.test_eval(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `SinkPatternTests.test_location_assignment(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `SinkPatternTests.test_prototype_pollution(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `SinkPatternTests.test_postmessage_listener(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `SinkPatternTests.test_equality_is_not_an_assignment(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `SinkPatternTests.test_plain_text_produces_nothing(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `SinkPatternTests.test_empty_body_produces_nothing(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `InventoryIsNotEvidenceTests._sink(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `InventoryIsNotEvidenceTests.test_sink_kind_is_inventory(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `InventoryIsNotEvidenceTests.test_no_playbook_scores_on_a_sink_finding(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `InventoryIsNotEvidenceTests.test_a_sink_does_not_move_another_finding_s_score(self)` | 71 | راجع التنفيذ والـcallers في الملف. |

## tests/test_js_source_versions.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SourceVersionShapeTests.test_flat_filename(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `SourceVersionShapeTests.test_npm_style_path(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `SourceVersionShapeTests.test_version_as_a_path_segment(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `SourceVersionShapeTests.test_flavour_between_version_and_extension(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `SourceVersionShapeTests.test_cache_busting_query_on_a_versioned_name(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `SourceVersionShapeTests.test_query_version_on_an_otherwise_plain_name(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `SourceVersionShapeTests.test_an_unversioned_script_is_still_ignored(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `SourceVersionShapeTests.test_a_route_segment_is_not_a_version(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `SourceVersionShapeTests.test_the_first_reading_of_a_library_wins(self)` | 56 | راجع التنفيذ والـcallers في الملف. |

## tests/test_js_version_parse.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_db()` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_probe()` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_obs(runtime, scripts=None)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `ParseVersionTests.test_the_strings_the_audit_called_invalid_are_valid(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `ParseVersionTests.test_a_filename_flavour_inside_the_version_is_stripped(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `ParseVersionTests.test_a_vendor_suffix_is_not_guessed(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `ParseVersionTests.test_a_flavoured_version_still_reaches_its_cve(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `UncomparableVersionIsReportedTests.setUp(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `UncomparableVersionIsReportedTests.test_an_unparsable_runtime_version_is_a_finding_not_silence(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `UncomparableVersionIsReportedTests.test_a_comparable_version_without_a_hit_stays_quiet(self)` | 80 | راجع التنفيذ والـcallers في الملف. |

## tests/test_json_endpoint_precondition.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_finding(value, *, path='/api/Feedbacks', formats=None, content_type=None)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `JsonDocumentDetectorTests.test_a_json_object_or_array_is_a_document(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `JsonDocumentDetectorTests.test_html_or_a_json_snippet_inside_html_is_not_a_json_document(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `PlaybookPreconditionTests.setUpClass(cls)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `PlaybookPreconditionTests.test_both_json_body_playbooks_declare_the_required_shape(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `PlaybookPreconditionTests.test_forged_feedback_needs_a_json_response(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `PlaybookPreconditionTests.test_json_form_confusion_needs_a_json_response(self)` | 60 | راجع التنفيذ والـcallers في الملف. |

## tests/test_jsparse_templates.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `JsTemplateTest.test_host_template_is_replaced_by_the_page_origin(self)` | 7 | راجع التنفيذ والـcallers في الملف. |

## tests/test_lab_training_ground_truth.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `tearDownModule()` | 30 | راجع التنفيذ والـcallers في الملف. |
| `_ensure_run()` | 37 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_table_scored_tp_fp_fn_precision_recall(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_zero_denominator_is_na_never_a_fake_100(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_request_caps_respected(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_verdict_pairs_and_forbidden_verdicts(self)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_canary_secrets_never_leak_into_evidence(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_auth_boundary_word_boundaries(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_graphql_collector_and_forbidden_suggestions(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_tech_banner_and_bare_controls(self)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_waf_header_and_bare_none_detected(self)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_csrf_403_vs_rate_limit_vs_waf_block(self)` | 187 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_exclude_suppression_with_control_twin(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_dbms_two_services_pins_and_conflict(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_perf_10k_under_phase16_ceiling(self)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_external_skips_declared_not_passed(self)` | 220 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_existing_fixtures_reused_not_copied(self)` | 234 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_baseline_frozen_and_digest_sensitive(self)` | 245 | راجع التنفيذ والـcallers في الملف. |
| `TrainingGroundTruthTests.test_tier_stats_from_real_events(self)` | 262 | راجع التنفيذ والـcallers في الملف. |

## tests/test_ldap_idor_detectors.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Stub.__init__(self, responder, host='example.test')` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__.fake_http(method, url, **kw)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__exit__(self, *exc)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `LdapInjectionTest._run(self, responder)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `LdapInjectionTest.test_wildcard_widening_confirms(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `LdapInjectionTest.test_wildcard_widening_confirms.responder(method, url, kw)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `LdapInjectionTest.test_identical_pages_are_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `LdapInjectionTest.test_server_error_is_inconclusive(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `LdapInjectionTest.test_refused_mutation_is_inconclusive(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `IdorSwapTest._run(self, responder, **inputs)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `IdorSwapTest.test_other_objects_marker_confirms(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `IdorSwapTest.test_other_objects_marker_confirms.responder(method, url, kw)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `IdorSwapTest.test_dirty_control_is_inconclusive(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `IdorSwapTest.test_gate_is_inconclusive(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `IdorSwapTest.test_without_a_marker_it_refuses_to_judge(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `IdorSwapTest.test_the_operator_cookie_is_sent_on_both_reads(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `IdorSwapTest.test_the_operator_cookie_is_sent_on_both_reads.responder(method, url, kw)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `IdorSwapTest.test_the_bound_session_is_used_without_a_cookie(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `RegistrationTest.test_registered(self)` | 140 | راجع التنفيذ والـcallers في الملف. |

## tests/test_lfi_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_LfiHTTP.__init__(self, delta_variant=None)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_LfiHTTP._variant(url)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_LfiHTTP.__call__(self, method, url, **kwargs)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `LfiTraversalProbeTests._finding(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `LfiTraversalProbeTests._inputs(self, **kw)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `LfiTraversalProbeTests._run(self, fake, inputs)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `LfiTraversalProbeTests.test_marker_only_and_bounded_at_four_requests(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `LfiTraversalProbeTests.test_variant_delta_is_inconclusive_approximation_only(self)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `LfiTraversalProbeTests.test_confirm_is_mandatory(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `LfiTraversalProbeTests.test_out_of_scope_url_is_refused(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `LfiTraversalProbeTests.test_registry_whitelist_and_playbook(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `FuzzClassBridgeTests._bridge(self, target, lists, hits)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `FuzzClassBridgeTests._playbook_ids(self)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `FuzzClassBridgeTests.test_lfi_hit_reaches_the_new_playbook(self)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `FuzzClassBridgeTests.test_unshaped_payload_in_single_class_job_still_bridges(self)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `FuzzClassBridgeTests.test_xss_and_sqli_hits_map_to_their_playbooks(self)` | 171 | راجع التنفيذ والـcallers في الملف. |
| `FuzzClassBridgeTests.test_mixed_class_job_with_unshaped_payload_does_not_bridge(self)` | 185 | راجع التنفيذ والـcallers في الملف. |
| `FuzzClassBridgeTests.test_dirs_hits_never_bridge(self)` | 194 | راجع التنفيذ والـcallers في الملف. |

## tests/test_llm_isolation.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `finding(index: int, allow=(), media='text/yaml', spec_paths=1)` | 17 | A doc-route YAML paste that fails the deterministic minimum (2 spec |
| `IsolationTest.test_restored_format_is_scoring_evidence(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `IsolationTest.test_restored_format_is_absent_from_the_population(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `IsolationTest.test_deterministic_findings_are_not_rewritten(self)` | 52 | راجع التنفيذ والـcallers في الملف. |

## tests/test_llm_verdict.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_finding(path='/docs/passwd-reference', body=PASSWD_FRAGMENT)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `FakeTransport.__init__(self, answer='{"label": "real_response", "confidence": 0.9, "reason": "layout"}', error=None)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `FakeTransport.__call__(self, body)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `ReviewerSetup.setUp(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `ReviewerSetup.tearDown(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `ReviewerSetup.reviewer(self, transport, **over)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `DisabledByDefault.test_from_env_is_none_without_the_flag(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `DisabledByDefault.test_from_env_is_none_without_a_key(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `DisabledByDefault.test_match_all_without_a_reviewer_never_annotates(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `CallShape.test_temperature_zero_and_prefilled_json(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `CallShape.test_successful_verdict_is_cached_by_signature(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `Fallback.test_transport_error_means_no_decision(self)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `Fallback.test_unparseable_answer_means_no_decision(self)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `Fallback.test_unknown_label_means_no_decision(self)` | 153 | راجع التنفيذ والـcallers في الملف. |
| `Fallback.test_match_all_falls_back_to_the_deterministic_suppression(self)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `RestoresOnlyInTheGrayZone.test_confident_real_response_restores_the_format(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `RestoresOnlyInTheGrayZone.test_low_confidence_keeps_the_suppression(self)` | 185 | راجع التنفيذ والـcallers في الملف. |
| `RestoresOnlyInTheGrayZone.test_documentation_copy_verdict_keeps_the_suppression(self)` | 192 | راجع التنفيذ والـcallers في الملف. |
| `RestoresOnlyInTheGrayZone.test_html_pages_are_never_sent_for_review(self)` | 198 | راجع التنفيذ والـcallers في الملف. |
| `RestoresOnlyInTheGrayZone.test_quoted_markers_are_never_reviewed(self)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `RestoresOnlyInTheGrayZone.test_call_cap_stops_the_scan_stalling(self)` | 219 | راجع التنفيذ والـcallers في الملف. |
| `AuditTrail.test_every_decision_logs_input_output_and_effect(self)` | 230 | راجع التنفيذ والـcallers في الملف. |
| `AuditTrail.test_excerpt_is_redacted_when_opted_in(self)` | 246 | راجع التنفيذ والـcallers في الملف. |

## tests/test_localdb.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `LocalDbTest.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `LocalDbTest.tearDown(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `LocalDbTest.values(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `LocalDbTest.test_scan_writes_local_then_exports(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `LocalDbTest.test_disabled_uses_project_db(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `LocalDbTest.test_recover_exports_newest_local_copy(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `LocalDbTest.test_journal_without_local_is_cleared(self)` | 64 | راجع التنفيذ والـcallers في الملف. |

## tests/test_location_evidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_finding(*, path='/login', raw=None, kind='endpoint', fid=1)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `LocationTokenTests.test_relative_location_is_promoted(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `LocationTokenTests.test_absolute_location_is_promoted(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `LocationTokenTests.test_location_does_not_leak_the_redirect_target_into_tokens(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `LocationIsNotAnAdmissionTests.setUp(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `LocationIsNotAnAdmissionTests.test_2fa_playbook_no_longer_fires_on_a_plain_login_redirect(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `LocationIsNotAnAdmissionTests.test_2fa_playbook_no_longer_fires_on_my_account_redirect(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `LocationIsNotAnAdmissionTests.test_location_still_corroborates_a_real_structural_signal(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `LocationIsNotAnAdmissionTests.test_status_plus_location_is_still_not_enough(self)` | 85 | راجع التنفيذ والـcallers في الملف. |

## tests/test_login_identity_slot.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_form(inner: str)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `IdentitySlotTests.test_a_search_box_does_not_steal_the_username_slot(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `IdentitySlotTests.test_tomcat_and_wordpress_names_are_recognised(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `IdentitySlotTests.test_framework_wrapped_names_are_unwrapped(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `IdentitySlotTests.test_a_wrapped_name_wins_over_a_preceding_text_field(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `IdentitySlotTests.test_an_unknown_single_text_field_still_works(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `IdentitySlotTests.test_a_change_password_form_is_still_refused(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `IdentitySlotTests.test_hidden_state_is_never_chosen_as_the_identity(self)` | 87 | راجع التنفيذ والـcallers في الملف. |

## tests/test_logs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `LogCaptureTests.setUp(self)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `LogCaptureTests.test_redaction_masks_headers_and_pairs(self)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `LogCaptureTests.test_formatter_uses_utc(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `LogCaptureTests.test_recent_filters_and_bounds(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `LogCaptureTests.test_recent_clamps_bad_limit(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `LogCaptureTests.test_terminal_tail_redacts_and_filters(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `LogCaptureTests.test_terminal_missing_is_explicit(self)` | 72 | راجع التنفيذ والـcallers في الملف. |

## tests/test_matcher_evidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pb(indicator, context=None, *, steps=None, body=None, keywords=None, pid='t-evidence', **over)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `_finding(value, *, kind='endpoint', path=None, raw='{}', fid=1)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `PlaceholderURLTests.test_trigger_url_path_is_the_evidence_not_the_host(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `PlaceholderURLTests.test_placeholder_words_alone_never_match(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `PlaceholderURLTests.test_extension_vocabulary_is_not_evidence(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_documented_request_path_in_the_body_bridges_a_cve_title(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_dotted_filename_is_not_reduced_to_generic_stem(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_raw_json_structural_evidence_keeps_metadata_weight(self)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_cve_identifier_is_one_structural_token(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_numeric_id_path_shape(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_file_artifacts_are_not_routes(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_query_values_are_not_paths(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_parameter_alias_alone_never_admits(self)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_parameter_alias_plus_one_soft_word_still_below_threshold(self)` | 158 | راجع التنفيذ والـcallers في الملف. |
| `StructuralEvidenceTests.test_parameter_alias_corroborates_a_real_anchor(self)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `PopulationAndKindTests.test_corpus_rarity_separates_a_specific_token_from_a_shared_one(self)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `PopulationAndKindTests.test_live_host_title_and_root_status_are_not_route_evidence(self)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `PopulationAndKindTests.test_osint_lead_kinds_are_never_suggested(self)` | 211 | راجع التنفيذ والـcallers في الملف. |
| `PopulationAndKindTests.test_collector_taxonomy_words_are_not_evidence(self)` | 220 | راجع التنفيذ والـcallers في الملف. |
| `PopulationAndKindTests.test_ubiquitous_route_segment_cannot_decide_alone(self)` | 225 | راجع التنفيذ والـcallers في الملف. |
| `PopulationAndKindTests.test_pathtoken_population_dilutes_ubiquitous_segments(self)` | 247 | راجع التنفيذ والـcallers في الملف. |
| `SemanticsTests.test_generic_overlap_alone_does_not_admit_a_suggestion(self)` | 262 | راجع التنفيذ والـcallers في الملف. |
| `SemanticsTests.test_force_list_still_bypasses_and_is_marked(self)` | 268 | راجع التنفيذ والـcallers في الملف. |
| `SemanticsTests.test_signal_override_still_bypasses_and_is_marked(self)` | 275 | راجع التنفيذ والـcallers في الملف. |
| `ErrorEvidenceFormatTests.test_database_error_bodies_are_detected(self)` | 287 | راجع التنفيذ والـcallers في الملف. |
| `ErrorEvidenceFormatTests.test_prose_about_sql_errors_is_not_a_database_error(self)` | 298 | راجع التنفيذ والـcallers في الملف. |
| `ErrorEvidenceFormatTests.test_framework_tracebacks_are_detected(self)` | 307 | راجع التنفيذ والـcallers في الملف. |
| `ErrorEvidenceFormatTests.test_prose_about_stack_traces_is_not_a_traceback(self)` | 320 | راجع التنفيذ والـcallers في الملف. |
| `ErrorEvidenceFormatTests.test_sql_error_draft_floors_on_the_format(self)` | 327 | راجع التنفيذ والـcallers في الملف. |
| `ErrorEvidenceFormatTests.test_cloud_metadata_documents_are_detected(self)` | 340 | راجع التنفيذ والـcallers في الملف. |
| `ErrorEvidenceFormatTests.test_private_key_block_is_detected_only_when_terminated(self)` | 350 | راجع التنفيذ والـcallers في الملف. |
| `ErrorEvidenceFormatTests.test_credential_drafts_floor_on_their_formats(self)` | 359 | راجع التنفيذ والـcallers في الملف. |
| `ErrorEvidenceFormatTests.test_stack_trace_draft_floors_on_the_format(self)` | 382 | راجع التنفيذ والـcallers في الملف. |

## tests/test_menu_routes.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ParseMenusTests.test_reads_options_and_hidden_inputs(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `ParseMenusTests.test_submit_control_is_collected_for_the_post(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `ParseMenusTests.test_body_routes_reads_forms_links_and_scripts(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `ParseMenusTests.test_body_routes_ignores_foreign_and_root(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `ParseMenusTests.test_no_select_is_empty(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `ParseMenusTests.test_two_option_select_is_not_a_route_list(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests._seed(self, action='http://example.test/portal.php', method='post', path='/portal.php')` | 78 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests._fake(self, targets)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests._fake.request(url, headers, data=None)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_records_the_route_each_option_declares(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_submit_control_is_sent_with_each_option(self)` | 131 | bWAPP answers the portal page unless `form=submit` is posted; that |
| `MenuRoutesRunTests.test_submit_control_is_sent_with_each_option.request(url, headers, data=None)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_option_cap_bounds_the_run(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_a_get_form_is_not_a_menu(self)` | 164 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_out_of_scope_action_is_refused_before_any_request(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_inline_page_routes_are_harvested(self)` | 180 | bWAPP answers 200 on portal.php for every option; the rendered page |
| `MenuRoutesRunTests.test_inline_page_routes_are_harvested.request(url, headers, data=None)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_body_routes_does_not_stop_at_the_recording_cap(self)` | 201 | Reading and recording are two different bounds: the raw read must see |
| `MenuRoutesRunTests.test_new_route_after_known_navigation_links_is_recorded(self)` | 208 | Measured on bWAPP: the rendered page names /secret_html.php after 27 |
| `MenuRoutesRunTests.test_new_route_after_known_navigation_links_is_recorded.request(url, headers, data=None)` | 221 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_inline_200_with_no_new_routes_records_nothing(self)` | 230 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_default_cap_covers_the_full_bwapp_menu(self)` | 237 | The 40-option default stopped at a quarter of bWAPP's 159 routes. |
| `MenuRoutesRunTests.test_default_cap_covers_the_full_bwapp_menu.request(url, headers, data=None)` | 244 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_menu_after_many_small_forms_is_not_skipped(self)` | 258 | Alphabetical inventory put portal.php after many tiny security |
| `MenuRoutesRunTests.test_menu_after_many_small_forms_is_not_skipped.request(url, headers, data=None)` | 292 | راجع التنفيذ والـcallers في الملف. |
| `MenuRoutesRunTests.test_largest_menu_gets_the_option_budget_first(self)` | 305 | Discovery must precede submission: with a one-option budget, the |
| `MenuRoutesRunTests.test_largest_menu_gets_the_option_budget_first.request(url, headers, data=None)` | 337 | راجع التنفيذ والـcallers في الملف. |

## tests/test_mutation_gate.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `MutationGateTests.setUp(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.tearDown(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.records(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_get_is_never_gated(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_default_policy_refuses_a_post(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_allow_without_a_scope_is_a_configuration_error(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_allow_outside_the_named_host_is_refused(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_allow_for_the_named_host_is_recorded(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_ask_without_a_tty_never_approves_itself(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_ask_accepts_only_the_word_yes(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_checks_http_refuses_a_post_before_any_network_call(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_a_loopback_lab_target_is_allowed_and_audited(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_an_explicit_deny_refuses_loopback_too(self)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `MutationGateTests.test_checks_http_get_still_reaches_the_transport(self)` | 96 | راجع التنفيذ والـcallers في الملف. |

## tests/test_oast.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `OASTTests.setUp(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `OASTTests.tearDown(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `OASTTests.prepare(self, base)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `OASTTests.test_real_encrypted_poll_metadata_only_and_duplicate(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `OASTTests.test_uniqueness_ttl_replay_unmatched_and_cross_project(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `OASTTests.test_consent_scope_revocation_and_timeout_are_explicit(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `OASTTests.test_public_http_and_unknown_service_refused(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `OASTTests.test_web_controls_consent_registration_and_revoke(self)` | 102 | راجع التنفيذ والـcallers في الملف. |

## tests/test_object_ids.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ObjectIdGrammarTests.test_generic_json_ids_are_extracted_with_their_types(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `ObjectIdGrammarTests.test_uuid_values_are_ids_but_credentials_are_not(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `ObjectIdGrammarTests.test_path_identifiers_are_typed_by_the_previous_segment(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `ObjectIdGrammarTests.test_field_and_value_shapes_are_strict(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `ObjectIdGrammarTests.test_template_substitution_and_affinity(self)` | 71 | راجع التنفيذ والـcallers في الملف. |

## tests/test_onboarding.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Response.__init__(self, status: int, payload)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_Response.read(self, *_args)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `_Response.getcode(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__enter__(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__exit__(self, *_args)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `_Fixture.__call__(self, req, timeout=10)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingTests.setUp(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingTests.tearDown(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingTests._run(self, **kwargs)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingTests.test_one_post_then_verified(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingTests.test_second_call_never_posts_again(self)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingTests.test_existing_object_skips_the_post(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingTests.test_failed_post_is_not_retried(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingTests.test_dry_run_sends_no_post_and_claims_nothing(self)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `_PathValueFixture.__call__(self, req, timeout=10)` | 160 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingPathValueTests.setUp(self)` | 175 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingPathValueTests.tearDown(self)` | 201 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingPathValueTests.test_vin_is_filled_in_check_and_post_urls(self)` | 204 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingPathValueTests.test_unfilled_placeholder_sends_nothing(self)` | 213 | راجع التنفيذ والـcallers في الملف. |
| `_MediaFixture.__call__(self, req, timeout=10)` | 232 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingMediaTests.setUp(self)` | 250 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingMediaTests.tearDown(self)` | 284 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingMediaTests._run(self, **kwargs)` | 287 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingMediaTests.test_field_check_multipart_and_id_verification(self)` | 292 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingMediaTests.test_existing_field_value_skips_the_post(self)` | 308 | راجع التنفيذ والـcallers في الملف. |
| `OnboardingMediaTests.test_sequence_stops_after_a_failed_action(self)` | 315 | راجع التنفيذ والـcallers في الملف. |

## tests/test_open_redirect_precondition.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `OpenRedirectPreconditionTests.setUp(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectPreconditionTests._endpoint(self, path, query='', page=None)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectPreconditionTests._matches(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectPreconditionTests.test_a_form_field_name_alone_is_not_queued(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectPreconditionTests.test_a_url_shaped_value_still_reaches_the_redirect_bridge(self)` | 52 | راجع التنفيذ والـcallers في الملف. |

## tests/test_origins.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `OriginsTest.setUp(self)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `OriginsTest.tearDown(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `OriginsTest.test_base_url_change_propagates_to_target_and_seed(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `OriginsTest.test_no_declared_origin_keeps_scheme_fallback(self)` | 39 | راجع التنفيذ والـcallers في الملف. |

## tests/test_param_discovery_deadline.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ParamDiscoveryDeadlineTests.test_miner_stops_probing_at_the_absolute_deadline(self)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `ParamDiscoveryDeadlineTests.test_miner_stops_probing_at_the_absolute_deadline.slow_get(url)` | 13 | راجع التنفيذ والـcallers في الملف. |

## tests/test_param_entity_decode.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `EntityParamTests._names(self, query, params=())` | 15 | راجع التنفيذ والـcallers في الملف. |
| `EntityParamTests.test_ampersand_entity_does_not_become_a_parameter(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `EntityParamTests.test_numeric_entity_spellings_are_decoded_too(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `EntityParamTests.test_double_encoded_entity_does_not_leak_a_name(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `EntityParamTests.test_clean_query_is_untouched(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `EntityParamTests.test_query_params_helper_matches_the_scan_path(self)` | 41 | راجع التنفيذ والـcallers في الملف. |

## tests/test_param_map.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_url_of(call)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests._fetch(self, reflected=(), silent=(), ignore_rest=True)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests._fetch.fetch(url)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_only_the_read_parameters_are_reported(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_an_ignored_parameter_is_still_probed(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_existing_query_is_kept_and_replaced_not_duplicated(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_each_name_gets_its_own_canary(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_base64_pass_uses_encoded_values(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_base64_pass_uses_encoded_values.fetch(url)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_pacing_is_applied_between_requests(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_max_names_caps_the_run(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_an_unstable_baseline_disables_the_length_signal(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_an_unstable_baseline_disables_the_length_signal.fetch(url)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_attribute_context_is_labelled(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_script_context_is_labelled(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_script_context_is_labelled.fetch(url)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `DiscoverTests.test_render_names_the_read_set(self)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `CliTests.test_a_host_outside_the_declared_scope_is_refused(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `CliTests.test_a_non_http_url_is_refused(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `LoopbackTests.test_a_real_local_page_maps_its_parameter(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `LoopbackTests.test_a_real_local_page_maps_its_parameter.Handler.do_GET(self)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `LoopbackTests.test_a_real_local_page_maps_its_parameter.Handler.log_message(self, *args)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `_real_fetch(url)` | 187 | راجع التنفيذ والـcallers في الملف. |

## tests/test_passive_http_checks.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Headers.__init__(self, pairs, cookies=())` | 14 | راجع التنفيذ والـcallers في الملف. |
| `_Headers.get_all(self, name, default=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Resp.__init__(self, status, pairs, body=b'', cookies=(), url='https://t.test/')` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_Resp.read(self, n=None)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_Resp.geturl(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_Resp.close(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_Resp.__enter__(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_Resp.__exit__(self, *a)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `PassiveChecksTest.setUp(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `PassiveChecksTest._run(self, root, spec)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `PassiveChecksTest._run.fake(url, *a, **k)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `PassiveChecksTest.test_reports_every_missing_header_banner_cookie_and_spec(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `PassiveChecksTest.test_clean_host_produces_no_header_or_cookie_noise(self)` | 72 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pending_2026_11_12.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Resp.__enter__(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_Resp.__exit__(self, *exc)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `_Resp.read(self, _n=None)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `_Resp.getcode(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__init__(self, handler, host='example.test', cookie='')` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__enter__(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__enter__.fake_http(method, url, **kw)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__exit__(self, *exc)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `_result(verdict, body, ctype='text/html; charset=utf-8')` | 67 | راجع التنفيذ والـcallers في الملف. |
| `HeaderCaseTest.test_http_preserves_the_operator_header_name(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `HeaderCaseTest.test_http_preserves_the_operator_header_name.Opener.open(self, req, timeout=None)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `WireHeaderCaseTest.test_the_wire_keeps_the_operator_header_spelling(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `WireHeaderCaseTest.test_the_wire_keeps_the_operator_header_spelling.FakeConnection.__init__(self, host, timeout=None, **kwargs)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `WireHeaderCaseTest.test_the_wire_keeps_the_operator_header_spelling.FakeConnection.request(self, method, url, body, headers, encode_chunked=False)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `WireHeaderCaseTest.test_the_wire_keeps_the_operator_header_spelling.FakeConnection.getresponse(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `WireHeaderCaseTest.test_the_wire_keeps_the_operator_header_spelling.FakeConnection.close(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `SubmitButtonTest.test_form_page_keeps_a_named_submit_button(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `SubmitButtonTest.test_a_json_body_is_not_turned_into_a_form(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `SubmitButtonTest.test_a_missing_submit_button_is_added_to_a_sqlmap_body(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `FatalRuntimeTest.test_a_missing_php_function_is_not_a_negative(self)` | 160 | راجع التنفيذ والـcallers في الملف. |
| `FatalRuntimeTest.test_a_normal_html_page_is_not_unavailable(self)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_a_raw_script_in_html_confirms(self)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_a_raw_script_in_html_confirms.handler(method, url, kw)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_encoded_only_is_not_found(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_encoded_only_is_not_found.handler(method, url, kw)` | 195 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_raw_json_markup_is_inconclusive(self)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_raw_json_markup_is_inconclusive.handler(method, url, kw)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_a_path_source_confirms_a_php_self_reflection(self)` | 226 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_a_path_source_confirms_a_php_self_reflection.handler(method, url, kw)` | 229 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_a_header_source_keeps_the_header_name(self)` | 247 | راجع التنفيذ والـcallers في الملف. |
| `ScriptReflectionTest.test_a_header_source_keeps_the_header_name.handler(method, url, kw)` | 250 | راجع التنفيذ والـcallers في الملف. |
| `BooleanAccessTest.test_locked_to_unlocked_confirms(self)` | 269 | راجع التنفيذ والـcallers في الملف. |
| `BooleanAccessTest.test_locked_to_unlocked_confirms.handler(method, url, kw)` | 270 | راجع التنفيذ والـcallers في الملف. |
| `BooleanAccessTest.test_both_locked_is_not_found(self)` | 281 | راجع التنفيذ والـcallers في الملف. |
| `BooleanAccessTest.test_a_baseline_without_a_denial_marker_is_inconclusive(self)` | 289 | راجع التنفيذ والـcallers في الملف. |
| `BooleanAccessTest.test_the_operator_cookie_is_sent_on_both_values(self)` | 297 | راجع التنفيذ والـcallers في الملف. |
| `BooleanAccessTest.test_the_operator_cookie_is_sent_on_both_values.handler(method, url, kw)` | 298 | راجع التنفيذ والـcallers في الملف. |
| `BooleanAccessTest.test_the_bound_session_is_used_without_a_cookie(self)` | 314 | راجع التنفيذ والـcallers في الملف. |
| `BooleanAccessTest.test_the_bound_session_is_used_without_a_cookie.handler(method, url, kw)` | 315 | راجع التنفيذ والـcallers في الملف. |
| `BooleanAccessTest.test_detection_does_not_depend_on_the_endpoint_or_parameter_name(self)` | 328 | The same defect at an unrelated route, with an unrelated name. |
| `BooleanAccessTest.test_detection_does_not_depend_on_the_endpoint_or_parameter_name.handler(method, url, kw)` | 330 | راجع التنفيذ والـcallers في الملف. |
| `SessionUrlTest._handler(self, location)` | 350 | راجع التنفيذ والـcallers في الملف. |
| `SessionUrlTest.test_a_matching_cookie_value_confirms(self)` | 353 | راجع التنفيذ والـcallers في الملف. |
| `SessionUrlTest.test_a_different_value_is_inconclusive(self)` | 363 | راجع التنفيذ والـcallers في الملف. |
| `SessionUrlTest.test_no_session_parameter_is_not_found(self)` | 372 | راجع التنفيذ والـcallers في الملف. |
| `SessionUrlTest.test_a_jsessionid_path_parameter_in_the_redirect_confirms(self)` | 380 | راجع التنفيذ والـcallers في الملف. |
| `SessionUrlTest.test_a_session_id_in_the_requested_url_confirms_without_a_redirect(self)` | 391 | راجع التنفيذ والـcallers في الملف. |
| `SessionUrlTest.test_the_operator_cookie_is_used_when_no_session_is_bound(self)` | 401 | راجع التنفيذ والـcallers في الملف. |
| `SessionUrlTest.test_without_any_session_it_refuses_to_guess(self)` | 412 | راجع التنفيذ والـcallers في الملف. |
| `SessionUrlTest.test_detection_does_not_depend_on_the_cookie_or_parameter_name(self)` | 421 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryTraversalTest.test_two_known_entries_at_depth_six_confirm(self)` | 433 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryTraversalTest.test_two_known_entries_at_depth_six_confirm.handler(method, url, kw)` | 434 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryTraversalTest.test_the_operator_cookie_is_sent_on_every_depth(self)` | 452 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryTraversalTest.test_the_operator_cookie_is_sent_on_every_depth.handler(method, url, kw)` | 453 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryTraversalTest.test_detection_does_not_depend_on_the_route_or_parameter_name(self)` | 475 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryTraversalTest.test_detection_does_not_depend_on_the_route_or_parameter_name.handler(method, url, kw)` | 476 | راجع التنفيذ والـcallers في الملف. |

## tests/test_phase14.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_missing(tool='katana')` | 26 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints._serve(self, routes)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints._serve.Handler.do_GET(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints._serve.Handler.log_message(self, *args)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.setUp(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints._run_js(self, routes)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_relative_js_ref_becomes_endpoint(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_angular_json_login_endpoint_keeps_method_and_fields(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_navigation_link_is_not_an_endpoint(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_offdomain_ref_never_becomes_endpoint(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_sourcemap_paths_become_endpoints(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_malformed_sourcemap_is_safe(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_sourcemap_url_helpers(self)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_katana_missing_means_none(self)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_katana_flag_drift_means_none(self)` | 146 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_katana_output_filtered_by_scope(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_new_secret_formats(self)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_secret_placeholders_still_dropped(self)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_cors_credentials_wildcard(self)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_cors_star_without_credentials_not_flagged(self)` | 189 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_js_endpoint_merges_with_crawler_source(self)` | 195 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks._finding(self)` | 215 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks._match(self, playbook_id, status='suggested')` | 220 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_second_confirmation_on_all_five(self)` | 228 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_run_check_refuses_without_confirm(self)` | 236 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_detection_only_flags_and_caps(self)` | 247 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_detection_only_flags_and_caps.fake_run(cmd, timeout=None, **kwargs)` | 252 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_refuses_risk_3_before_running_the_binary(self)` | 279 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_negative_and_missing_and_timeout(self)` | 293 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_timed_out_run_keeps_a_verdict_it_already_printed(self)` | 319 | The 300s cap is not a verdict: a proven finding survives the cap. |
| `Test142InpvalChecks.test_sqlmap_heuristic_warning_is_not_a_finding(self)` | 342 | Measured 2026-11-10 on bWAPP: sqlmap's own progress line — |
| `Test142InpvalChecks.test_sqlmap_heuristic_warning_with_testing_lines_is_inconclusive(self)` | 363 | Measured 2026-11-10 on /ba_captcha_bypass.php: the log held the |
| `Test142InpvalChecks.test_sqlmap_escalates_only_on_a_possible_injection_signal(self)` | 385 | Two-phase cost control (measured 2026-11-10): every suggested |
| `Test142InpvalChecks.test_sqlmap_escalates_only_on_a_possible_injection_signal.fake(cmd, **kwargs)` | 401 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_quiet_pass_is_admitted_by_the_gateway_profile(self)` | 416 | The quiet argv must satisfy the metered-gateway profile, or the run |
| `Test142InpvalChecks.test_sqlmap_quiet_pass_is_admitted_by_the_gateway_profile.fake(cmd, **kwargs)` | 427 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_quiet_negative_does_not_pay_for_the_deep_pass(self)` | 448 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_quiet_negative_does_not_pay_for_the_deep_pass.fake(cmd, **kwargs)` | 455 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_beu_miss_retries_full_default_suite(self)` | 469 | Escalation keeps the old ladder: the deep BEU pass misses, the full |
| `Test142InpvalChecks.test_sqlmap_beu_miss_retries_full_default_suite.fake_run(cmd, timeout=None, **kwargs)` | 476 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_both_passes_negative_stays_not_found(self)` | 504 | Escalated, then both deep passes are negative — that is a real |
| `Test142InpvalChecks.test_sqlmap_both_passes_negative_stays_not_found.fake(cmd, **kwargs)` | 510 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_flag_drift_is_inconclusive(self)` | 527 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_refuses_out_of_scope_url(self)` | 540 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_dalfox_confirmed_and_negative(self)` | 550 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_dalfox_uses_xss_wordlist_with_a_payload_cap(self)` | 569 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_dalfox_uses_xss_wordlist_with_a_payload_cap.fake_run(cmd, timeout=None, **kwargs)` | 574 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ssti_confirmed_with_request_cap(self)` | 594 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ssti_confirmed_with_request_cap.fake_http(method, url, headers=None, body=None, timeout=None)` | 599 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ssti_literal_echo_is_not_found(self)` | 617 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ssti_literal_echo_is_not_found.fake_http(method, url, headers=None, body=None, timeout=None)` | 620 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_commix_and_smuggler_parse(self)` | 631 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_commix_post_body_reaches_cmd_and_marker(self)` | 651 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_commix_post_body_reaches_cmd_and_marker.fake(cmd, timeout=None, **kwargs)` | 656 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_commix_post_body_length_capped(self)` | 673 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_smuggler_missing_is_error(self)` | 684 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_keyerror_becomes_error_not_crash(self)` | 694 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_keyerror_becomes_error_not_crash.boom(finding, inputs, project)` | 697 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ai_chat_cannot_auto_run_loud_checks(self)` | 707 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist._match(self, playbook_id, status='suggested')` | 720 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist._finding(self)` | 728 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist.test_typo_cookie_key_is_refused_and_nothing_runs(self)` | 733 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist.test_runner_owned_keys_stay_accepted(self)` | 750 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist.test_empty_optional_values_do_not_trip_the_whitelist(self)` | 758 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing._match(self, playbook_id, status='suggested')` | 779 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing._finding(self)` | 786 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing.test_budget_blocked_surfaces_as_error_not_inconclusive(self)` | 794 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing.test_adapter_contract_refusal_surfaces_too(self)` | 811 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing.test_gate_composition_end_to_end(self)` | 828 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing.test_approve_form_records_live_acceptance_and_requires_note(self)` | 839 | راجع التنفيذ والـcallers في الملف. |
| `Test142Prefill._discovered(self)` | 874 | راجع التنفيذ والـcallers في الملف. |
| `Test142Prefill.test_url_and_param_prefilled_from_discovered_param(self)` | 883 | راجع التنفيذ والـcallers في الملف. |
| `Test142Prefill.test_existing_defaults_and_empty_context_untouched(self)` | 895 | راجع التنفيذ والـcallers في الملف. |
| `Test142Prefill.test_approve_form_renders_prefill(self)` | 905 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth._run_sub(self, resolve=None, subfinder=None, crtsh=None, deep='')` | 921 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth._wild(self, wild_ips)` | 940 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth._wild.resolve(name)` | 941 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_wildcard_detected_and_filtered(self)` | 948 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_no_wildcard_no_filtering(self)` | 961 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_transient_probe_is_unknown(self)` | 973 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_deep_off_by_default(self)` | 981 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_deep_alterx_adds_resolved(self)` | 991 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_deep_gotator_fallback(self)` | 1004 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_deep_skips_brute_under_wildcard_but_keeps_recursive(self)` | 1017 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_recursive_crtsh_only_when_deep(self)` | 1030 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_dnsx_output_parsing(self)` | 1037 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_resolve_candidates_socket_fallback(self)` | 1049 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_resolve_ips_taxonomy(self)` | 1059 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_form_options_ok_and_bad(self)` | 1073 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_start_job_post_and_validation(self)` | 1096 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth._ffuf_ok(self, job_dir, results)` | 1121 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth._ffuf_ok.fake(cmd, timeout=None, **kwargs)` | 1124 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_cmd_flags(self)` | 1130 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_cmd_flags.fake(cmd, timeout=None, **kwargs)` | 1145 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_unknown_flag_retry(self)` | 1164 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_unknown_flag_retry.fake(cmd, timeout=None, **kwargs)` | 1176 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_retry_on_go_flag_phrasing(self)` | 1202 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_retry_on_go_flag_phrasing.fake(cmd, timeout=None, **kwargs)` | 1213 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_post_and_calibration_live(self)` | 1235 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_post_and_calibration_live.Handler._send(self, body)` | 1240 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_post_and_calibration_live.Handler.do_GET(self)` | 1248 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_post_and_calibration_live.Handler.log_message(self, *args)` | 1254 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_filters_drop(self)` | 1278 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_filters_drop.Handler.do_GET(self)` | 1283 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_filters_drop.Handler.log_message(self, *args)` | 1290 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_backups_wordlist_and_endpoint_kind(self)` | 1313 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_post_dedup_keeps_variants_get_merges(self)` | 1336 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_legacy_row_defaults(self)` | 1367 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_preset_options_roundtrip(self)` | 1372 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.setUp(self)` | 1389 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._tech(self, name='lodash', version='4.17.20')` | 1398 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_osv_matches_ranges(self)` | 1402 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._osv_payload(self)` | 1419 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_sync_osv_row_creates_and_dedupes(self)` | 1437 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_sync_osv_row_skips_non_package_names(self)` | 1454 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_sync_osv_row_failure_raises(self)` | 1463 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._fake_urlopen(self, payload=None, fail=False)` | 1472 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._fake_urlopen.FakeResp.__enter__(self)` | 1477 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._fake_urlopen.FakeResp.__exit__(self, *a)` | 1480 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._fake_urlopen.FakeResp.read(self)` | 1483 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_fetch_epss_parsing(self)` | 1490 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_fetch_epss_failure_is_empty(self)` | 1502 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_set_epss(self)` | 1508 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_epss_column_migration(self)` | 1521 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nuclei_rate_default_and_meta(self)` | 1540 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nuclei_wave_carries_rl_and_keeps_it_on_retry(self)` | 1551 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nuclei_wave_carries_rl_and_keeps_it_on_retry.fake(cmd, timeout=None, **kwargs)` | 1559 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_cli_nuclei_rate(self)` | 1576 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_naabu_top1000_default_and_full_opt_in(self)` | 1583 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_naabu_top1000_default_and_full_opt_in.fake(cmd, timeout=None, **kwargs)` | 1590 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nmap_scripts_default_and_vuln_opt_in(self)` | 1605 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nmap_missing_shape(self)` | 1629 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_stdlib_findings_marked_degraded(self)` | 1636 | راجع التنفيذ والـcallers في الملف. |
| `Test147HttpxTd.test_td_parsing(self)` | 1656 | راجع التنفيذ والـcallers في الملف. |
| `Test147HttpxTd.test_td_missing_binary_is_none(self)` | 1669 | راجع التنفيذ والـcallers في الملف. |
| `Test147HttpxTd.test_merge_with_banner(self)` | 1675 | راجع التنفيذ والـcallers في الملف. |
| `Test147HttpxTd.test_absent_httpx_keeps_current_behavior(self)` | 1695 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve(self)` | 1713 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler._form(self)` | 1717 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler._check(self)` | 1723 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler.do_GET(self)` | 1732 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler._reply(self, code, body, cookie=None, location=None)` | 1742 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler.do_POST(self)` | 1754 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler.log_message(self, *args)` | 1774 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._project127(self)` | 1782 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_fetch_form_state_parsing(self)` | 1789 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_fetch_form_state_unreachable_and_scope(self)` | 1800 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_otp_reaches_verdict_with_csrf(self)` | 1809 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_session_rotation_with_csrf(self)` | 1823 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_spray_confirms_weak_password_with_csrf(self)` | 1836 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_redirect_away_from_the_login_path_is_granted(self)` | 1855 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_redirect_back_to_the_login_path_is_denied(self)` | 1860 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_redirect_to_a_failure_path_is_denied(self)` | 1865 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_non_english_page_with_a_new_session_cookie_is_granted(self)` | 1870 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_analytics_cookie_alone_is_not_session_evidence(self)` | 1877 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_json_api_token_is_granted(self)` | 1884 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_json_error_bodies_are_denied(self)` | 1890 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_login_form_still_present_is_denied(self)` | 1899 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_legacy_english_marker_with_cookie_still_works(self)` | 1906 | راجع التنفيذ والـcallers في الملف. |
| `TestLookAuthenticated.test_plain_body_text_alone_is_never_granted(self)` | 1911 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_detection_context_is_permissive_and_single_use(self)` | 1920 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext._seed_ports(self, *ports)` | 1945 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_https_ports_from_findings(self)` | 1954 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_https_ports_capped(self)` | 1962 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_weak_tls11_on_8443_confirmed(self)` | 1967 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_weak_tls11_on_8443_confirmed.fake_tls(host, port=443)` | 1970 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_all_ports_fail_is_inconclusive(self)` | 1981 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_heartbleed_fingerprint_half_kept(self)` | 1990 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget._pb(self, indicator, context=None)` | 2008 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget._finding(self, value, kind='endpoint', raw='{}', path=None)` | 2016 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_substring_no_longer_matches(self)` | 2021 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget._pe_threshold()` | 2031 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_token_positive_control(self)` | 2035 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_raw_json_weight_reduced(self)` | 2047 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_seed_playbooks_still_fire(self)` | 2064 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_lfi_signatures(self)` | 2088 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_param_budget_is_per_host(self)` | 2104 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_param_budget_is_per_host.fake_get(url)` | 2115 | راجع التنفيذ والـcallers في الملف. |
| `TestDoubleGateLoudChecks.test_both_gates_on_all_six(self)` | 2148 | راجع التنفيذ والـcallers في الملف. |
| `TestDoubleGateLoudChecks.test_chat_refuses_all_six(self)` | 2170 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage._finding(self)` | 2196 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage._run_cmd(self, func, url, param)` | 2201 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage._run_cmd.fake(cmd, timeout=None, **kwargs)` | 2207 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_sqlmap_sends_cookie(self)` | 2225 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_sends_cookie(self)` | 2240 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_flag_drift_retries_with_v2_cookie(self)` | 2249 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_flag_drift_retries_with_v2_cookie.fake(cmd, timeout=None, **kwargs)` | 2255 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_flag_drift_on_both_passes_stays_inconclusive(self)` | 2278 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_flag_drift_on_both_passes_stays_inconclusive.fake(cmd, timeout=None, **kwargs)` | 2283 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_commix_sends_cookie(self)` | 2301 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_empty_jar_keeps_old_command(self)` | 2311 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_empty_jar_keeps_old_command.fake(cmd, timeout=None, **kwargs)` | 2317 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_fetch_scope_refusal_is_error(self)` | 2333 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs._finding(self)` | 2354 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_sqlmap_operator_cookie_wins_and_jar_skipped(self)` | 2359 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_sqlmap_operator_cookie_wins_and_jar_skipped.fake(cmd, timeout=None, **kwargs)` | 2365 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_sqlmap_operator_cookie_wins_and_jar_skipped.jar_must_not_run(*args, **kwargs)` | 2373 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_dalfox_and_commix_operator_cookie_reach_cmd(self)` | 2394 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_dalfox_and_commix_operator_cookie_reach_cmd.fake(cmd, timeout=None, _out=output)` | 2407 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_cookie_crlf_rejected_before_any_request(self)` | 2425 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_cookie_field_present_on_the_three_tool_checks(self)` | 2436 | راجع التنفيذ والـcallers في الملف. |

## tests/test_phase16.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pb(**over)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `_finding(value='widget panel on host', kind='endpoint', raw='{}', path=None)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_new_fields_validate(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_corpus_keeps_behavior_fields(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_optional_skill_fields_default_off(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_no_draft_ships_in_playbooks(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_body_required(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_bad_values_rejected(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_applies_to_tech_token(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_applies_to_unknown_tech_fails_closed(self)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters._finding_no_tech(self)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_applies_to_kind(self)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_no_applies_to_unaffected(self)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_exclude_main_tokens_only(self)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_exclude_and_semantics(self)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `Test161Loader.test_dual_dir_and_dedupe(self)` | 180 | راجع التنفيذ والـcallers في الملف. |
| `Test161Loader.test_missing_drafts_dir_is_fine(self)` | 203 | راجع التنفيذ والـcallers في الملف. |
| `Test161Loader.test_match_all_tech_map_plumbing(self)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `Test161Loader.test_match_and_record_enriches_tech(self)` | 220 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup._libdir(self)` | 249 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup._seed(self, *path_params)` | 260 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup._matches(self)` | 271 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup.test_case_and_param_variants_collapse_to_one_suggestion(self)` | 275 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup.test_different_params_keep_separate_suggestions(self)` | 283 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup.test_pathless_findings_never_collide(self)` | 291 | راجع التنفيذ والـcallers في الملف. |
| `Test161ImportUi.test_import_stamps_draft(self)` | 306 | راجع التنفيذ والـcallers في الملف. |
| `Test161ImportUi.test_prompt_accepts_new_fields(self)` | 326 | راجع التنفيذ والـcallers في الملف. |
| `Test161ImportUi.test_form_roundtrip_keeps_v2(self)` | 342 | راجع التنفيذ والـcallers في الملف. |
| `Test161ImportUi.test_ui_renders_steps_and_verification(self)` | 372 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_stat_counters(self)` | 400 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_prior_math_and_fallback(self)` | 414 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_effective_tier(self)` | 434 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_ranking_tier_then_effective(self)` | 442 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_threshold_on_effective(self)` | 467 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_one_execution_cannot_filter_the_prior(self)` | 475 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_two_executions_may_filter_the_prior(self)` | 488 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop._seed_match(self, playbook_id='skill-x', status='suggested', result='', tech_snapshot=None)` | 496 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop._lib(self, playbooks)` | 507 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_dedup_skips_and_reopens_on_tech_change(self)` | 516 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_inconclusive_never_dedups(self)` | 533 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_executed_counters_and_redacted_experience(self)` | 544 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_executed_counters_and_redacted_experience.echo(finding, inputs, project)` | 550 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_rejected_and_exclude_prompt_threshold(self)` | 579 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_append_exclude_safe(self)` | 590 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_reject_route_records(self)` | 615 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_exclude_route_end_to_end(self)` | 630 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_steps_and_weapon_count(self)` | 676 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_denylist_families_strip(self)` | 685 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_hint_first_clean_block(self)` | 710 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_category_mapping(self)` | 720 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_indicator_and_slug(self)` | 728 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_indicator_skips_weapon_lines(self)` | 737 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_deterministic(self)` | 743 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_caps(self)` | 749 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_route_needs_no_llm(self)` | 754 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_llm_draft_displays_draft_tier(self)` | 767 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_nuclei_miner_sanitizes(self)` | 813 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_nuclei_miner_skips_bad_files(self)` | 830 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_wstg_miner(self)` | 839 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_markdown_miner_and_missing_dir(self)` | 853 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_assert_clean_fires(self)` | 864 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_write_drafts_idempotent(self)` | 870 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_cli_nuclei_with_limit(self)` | 886 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_token_cache_counts(self)` | 900 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_token_cache_counts.count_pb(playbook)` | 905 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_token_cache_counts.count_finding(finding)` | 909 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_throughput_ceiling_at_10k(self)` | 923 | راجع التنفيذ والـcallers في الملف. |
| `Test165FreeTierDocs.test_ingestion_sends_only_writeup(self)` | 950 | راجع التنفيذ والـcallers في الملف. |
| `Test165FreeTierDocs.test_ingestion_sends_only_writeup.fake_chat(messages, temperature=0.1, max_tokens=1500)` | 956 | راجع التنفيذ والـcallers في الملف. |
| `Test165FreeTierDocs.test_docs_cover_free_tiers(self)` | 967 | راجع التنفيذ والـcallers في الملف. |

## tests/test_phase17.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `RetryAfterTests.test_seconds_and_http_date(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `RetryAfterTests.test_invalid_header_is_not_evidence(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `RetryAfterTests.test_ambiguous_text_not_throttle(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `RetryAfterTests.test_header_case_date_and_positive_message(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `OTPVerdictTests.test_ground_truth_matrix_over_real_http(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `OTPVerdictTests.test_scope_refusal_precedes_network(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `OTPVerdictTests.test_403_stops_without_another_guess_or_delay(self)` | 67 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_apache_traversal.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ApacheTraversalTest.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `ApacheTraversalTest.test_confirmed_when_traversal_200_and_control_denied(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `ApacheTraversalTest.test_not_found_when_traversal_refused(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `ApacheTraversalTest.test_inconclusive_on_catch_all_200(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `ApacheTraversalTest.test_scope_refusal_is_an_error_not_a_verdict(self)` | 44 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_exchange_proxylogon.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ExchangeProxyLogonTest.setUp(self)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `ExchangeProxyLogonTest.test_confirmed_on_500_with_localhost_backend(self)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `ExchangeProxyLogonTest.test_not_found_on_patched_503(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `ExchangeProxyLogonTest.test_not_found_when_no_backend_header_appears(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `ExchangeProxyLogonTest.test_inconclusive_when_baseline_already_shows_backend(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_fortinet_auth_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `FortinetAuthBypassTest.setUp(self)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `FortinetAuthBypassTest.test_confirmed_when_spoofed_request_is_200_and_plain_is_401(self)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `FortinetAuthBypassTest.test_not_found_when_headers_are_not_trusted(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `FortinetAuthBypassTest.test_inconclusive_when_endpoint_is_public(self)` | 35 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_grafana_traversal.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `GrafanaTraversalTest.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `GrafanaTraversalTest.test_confirmed_when_version_file_is_served(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `GrafanaTraversalTest.test_not_found_when_traversal_is_404(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `GrafanaTraversalTest.test_inconclusive_when_baseline_plugin_is_absent(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `GrafanaTraversalTest.test_inconclusive_when_200_is_not_a_version_file(self)` | 41 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_ivanti_auth_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `IvantiAuthBypassTest.setUp(self)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `IvantiAuthBypassTest.test_confirmed_on_empty_403(self)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `IvantiAuthBypassTest.test_not_found_when_block_page_is_served(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `IvantiAuthBypassTest.test_confirmed_on_unauthenticated_200_without_keeping_body(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `IvantiAuthBypassTest.test_inconclusive_on_login_redirect(self)` | 38 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_joomla_api_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `JoomlaApiAccessTest.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `JoomlaApiAccessTest.test_confirmed_on_unauthenticated_json(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `JoomlaApiAccessTest.test_not_found_when_both_paths_are_denied(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `JoomlaApiAccessTest.test_inconclusive_on_html_200(self)` | 35 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_panos_auth_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PanosAuthBypassTest.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `PanosAuthBypassTest.test_confirmed_when_header_returns_ztp_page(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `PanosAuthBypassTest.test_not_found_when_header_is_ignored(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `PanosAuthBypassTest.test_inconclusive_when_200_is_not_the_appliance_page(self)` | 36 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_spring4shell.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Spring4ShellTest.setUp(self)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `Spring4ShellTest.test_confirmed_when_only_the_binder_probe_is_rejected(self)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `Spring4ShellTest.test_not_found_when_probe_is_ignored(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `Spring4ShellTest.test_inconclusive_when_both_are_400(self)` | 35 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_struts_s2045.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `StrutsS2045Test.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `StrutsS2045Test.test_confirmed_when_marker_header_carries_the_product(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `StrutsS2045Test.test_not_found_when_header_is_not_evaluated(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `StrutsS2045Test.test_inconclusive_when_marker_is_wrong(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `StrutsS2045Test.test_waf_injected_marker_on_baseline_is_not_confirmed(self)` | 45 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Buffy_superset_default_key.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `flask_cookie(key: bytes, payload: str=PAYLOAD, stamp: str=STAMP)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `SupersetDefaultKeyTest.setUp(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `SupersetDefaultKeyTest.test_confirmed_when_cookie_verifies_with_default_key(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `SupersetDefaultKeyTest.test_not_found_when_cookie_uses_a_custom_key(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `SupersetDefaultKeyTest.test_inconclusive_without_a_session_cookie(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `SupersetDefaultKeyTest.test_inconclusive_when_cookie_format_is_not_itsdangerous(self)` | 52 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_2fa_simple_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TwoFactorBypassPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `TwoFactorBypassPilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `TwoFactorBypassPilotTests.test_account_reachable_after_first_factor_confirms(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `TwoFactorBypassPilotTests.test_account_reachable_after_first_factor_confirms.fake(method, url, **kw)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TwoFactorBypassPilotTests.test_second_factor_redirect_is_not_found(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `TwoFactorBypassPilotTests.test_second_factor_redirect_is_not_found.fake(method, url, **kw)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `TwoFactorBypassPilotTests.test_failed_login_is_not_found(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `TwoFactorBypassPilotTests.test_missing_credentials_is_error(self)` | 59 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_api_doc_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ApiDocExposurePilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `ApiDocExposurePilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `ApiDocExposurePilotTests.test_swagger_json_confirms(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `ApiDocExposurePilotTests.test_plain_html_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `ApiDocExposurePilotTests.test_missing_docs_is_not_found(self)` | 40 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_api_mass_assignment.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `MassAssignmentPilotTests._run(self, fake, cookie='session=pilot')` | 13 | راجع التنفيذ والـcallers في الملف. |
| `MassAssignmentPilotTests._run.wrapped(method, url, **kw)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `MassAssignmentPilotTests.test_hidden_discount_binding_confirms(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `MassAssignmentPilotTests.test_hidden_discount_binding_confirms.fake(method, url, **kw)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `MassAssignmentPilotTests.test_generic_rejection_is_not_found(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `MassAssignmentPilotTests.test_generic_rejection_is_not_found.fake(method, url, **kw)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `MassAssignmentPilotTests.test_missing_cookie_is_error(self)` | 53 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_api_sspp_query.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SsppQueryPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `SsppQueryPilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `SsppQueryPilotTests.test_distinct_internal_error_confirms(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `SsppQueryPilotTests.test_distinct_internal_error_confirms.fake(method, url, **kw)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `SsppQueryPilotTests.test_same_error_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `SsppQueryPilotTests.test_same_error_is_not_found.fake(method, url, **kw)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `SsppQueryPilotTests.test_server_error_is_not_confirmed(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `SsppQueryPilotTests.test_server_error_is_not_confirmed.fake(method, url, **kw)` | 46 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_api_unused_endpoint.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `UnusedEndpointPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `UnusedEndpointPilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `UnusedEndpointPilotTests.test_patch_advertised_confirms_without_patch(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `UnusedEndpointPilotTests.test_patch_advertised_confirms_without_patch.fake(method, url, **kw)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `UnusedEndpointPilotTests.test_read_only_endpoint_is_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `UnusedEndpointPilotTests.test_read_only_endpoint_is_not_found.fake(method, url, **kw)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `UnusedEndpointPilotTests.test_absent_endpoint_is_not_found(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `UnusedEndpointPilotTests.test_absent_endpoint_is_not_found.fake(method, url, **kw)` | 44 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_info_auth_bypass_header.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AuthBypassHeaderPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `AuthBypassHeaderPilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `AuthBypassHeaderPilotTests.test_spoofed_disclosed_header_confirms(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `AuthBypassHeaderPilotTests.test_spoofed_disclosed_header_confirms.fake(method, url, **kw)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `AuthBypassHeaderPilotTests.test_spoofed_request_still_denied_is_not_found(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `AuthBypassHeaderPilotTests.test_spoofed_request_still_denied_is_not_found.fake(method, url, **kw)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `AuthBypassHeaderPilotTests.test_already_public_admin_is_not_a_bypass(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `AuthBypassHeaderPilotTests.test_already_public_admin_is_not_a_bypass.fake(method, url, **kw)` | 51 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_info_backup_source.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `BackupSourcePilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `BackupSourcePilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `BackupSourcePilotTests.test_java_backup_confirms_without_secret(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `BackupSourcePilotTests.test_java_backup_confirms_without_secret.fake(method, url, **kw)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `BackupSourcePilotTests.test_missing_source_file_is_not_found(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `BackupSourcePilotTests.test_missing_source_file_is_not_found.fake(method, url, **kw)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `BackupSourcePilotTests.test_bad_url_is_error(self)` | 53 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_info_debug_page.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DebugPagePilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `DebugPagePilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `DebugPagePilotTests.test_phpinfo_with_secret_marker_confirms(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `DebugPagePilotTests.test_phpinfo_with_secret_marker_confirms.fake(method, url, **kw)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `DebugPagePilotTests.test_missing_secret_marker_is_not_found(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `DebugPagePilotTests.test_missing_secret_marker_is_not_found.fake(method, url, **kw)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `DebugPagePilotTests.test_comment_link_absent_uses_default_debug_path(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `DebugPagePilotTests.test_comment_link_absent_uses_default_debug_path.fake(method, url, **kw)` | 49 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_info_git_history.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `GitHistoryPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `GitHistoryPilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `GitHistoryPilotTests.test_readable_head_and_log_confirms(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `GitHistoryPilotTests.test_readable_head_and_log_confirms.fake(method, url, **kw)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `GitHistoryPilotTests.test_missing_head_is_not_found(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `GitHistoryPilotTests.test_missing_head_is_not_found.fake(method, url, **kw)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `GitHistoryPilotTests.test_log_without_commit_hash_is_not_found(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `GitHistoryPilotTests.test_log_without_commit_hash_is_not_found.fake(method, url, **kw)` | 50 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode2_websocket_cswsh.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CswshPilotTests._run(self, fake, path='/chat')` | 12 | راجع التنفيذ والـcallers في الملف. |
| `CswshPilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `CswshPilotTests.test_foreign_origin_upgrade_confirms(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `CswshPilotTests.test_rejected_upgrade_is_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `CswshPilotTests.test_csrf_token_in_url_is_not_confirmed(self)` | 40 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_cors_credentials.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CorsPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `CorsPilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `CorsPilotTests.test_reflected_origin_with_credentials_confirms(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `CorsPilotTests.test_wildcard_origin_is_not_confirmed(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `CorsPilotTests.test_missing_credentials_is_not_confirmed(self)` | 43 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_graphql_introspection.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `GraphqlPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlPilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlPilotTests.test_introspection_data_confirms(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlPilotTests.test_errors_response_is_not_found(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlPilotTests.test_missing_endpoint_is_not_found(self)` | 39 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_jwt_none_alg.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `JwtNonePilotTests._run(self, fake)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `JwtNonePilotTests._run.wrapped(method, url, **kw)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `JwtNonePilotTests.test_unsigned_token_confirms(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `JwtNonePilotTests.test_unsigned_token_confirms.fake(method, url, **kw)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `JwtNonePilotTests.test_signed_none_token_rejected(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `JwtNonePilotTests.test_signed_none_token_rejected.fake(method, url, **kw)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `JwtNonePilotTests.test_public_endpoint_is_not_confirmed(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `JwtNonePilotTests.test_public_endpoint_is_not_confirmed.fake(method, url, **kw)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `JwtNonePilotTests.test_malformed_token_is_error(self)` | 56 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_ldap_error_differential.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `LdapPilotTests._run(self, fake)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `LdapPilotTests._run.wrapped(method, url, **kw)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `LdapPilotTests.test_ldap_error_confirms(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `LdapPilotTests.test_ldap_error_confirms.fake(method, url, **kw)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `LdapPilotTests.test_same_response_is_not_found(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `LdapPilotTests.test_baseline_ldap_error_is_not_found(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `LdapPilotTests.test_baseline_ldap_error_is_not_found.fake(method, url, **kw)` | 43 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_oauth_redirect_uri.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `OAuthRedirectPilotTests._run(self, fake)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `OAuthRedirectPilotTests._run.wrapped(method, url, **kw)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `OAuthRedirectPilotTests.test_external_redirect_confirms(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `OAuthRedirectPilotTests.test_external_redirect_confirms.fake(method, url, **kw)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `OAuthRedirectPilotTests.test_fixed_location_is_not_found(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `OAuthRedirectPilotTests.test_missing_client_id_is_error(self)` | 45 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_open_redirect.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `OpenRedirectPilotTests._run(self, fake)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectPilotTests._run.wrapped(method, url, **kw)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectPilotTests.test_external_location_confirms(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectPilotTests.test_internal_location_is_not_found(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `OpenRedirectPilotTests.test_non_redirect_is_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_reflected_xss_marker.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ReflectedXssPilotTests._run(self, fake)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedXssPilotTests._run.wrapped(method, url, **kw)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedXssPilotTests.test_raw_marker_confirms(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedXssPilotTests.test_raw_marker_confirms.fake(method, url, **kw)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedXssPilotTests.test_encoded_marker_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedXssPilotTests.test_encoded_marker_is_not_found.fake(method, url, **kw)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedXssPilotTests.test_absent_marker_is_not_found(self)` | 47 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_sqli_boolean_differential.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SqliBooleanPilotTests._run(self, fake)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `SqliBooleanPilotTests._run.wrapped(method, url, **kw)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `SqliBooleanPilotTests.test_true_matches_and_false_differs(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `SqliBooleanPilotTests.test_true_matches_and_false_differs.fake(method, url, **kw)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `SqliBooleanPilotTests.test_equal_lengths_are_not_found(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `SqliBooleanPilotTests.test_error_response_is_not_found(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `SqliBooleanPilotTests.test_error_response_is_not_found.fake(method, url, **kw)` | 45 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_ssti_arithmetic.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SstiPilotTests._run(self, fake)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `SstiPilotTests._run.wrapped(method, url, **kw)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `SstiPilotTests.test_evaluated_product_confirms(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `SstiPilotTests.test_literal_expression_is_not_found(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `SstiPilotTests.test_literal_expression_is_not_found.fake(method, url, **kw)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `SstiPilotTests.test_wrong_product_is_not_found(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode3_xxe_internal_entity.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `XxePilotTests._run(self, fake)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `XxePilotTests._run.wrapped(method, url, **kw)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `XxePilotTests.test_expanded_entity_confirms(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `XxePilotTests.test_expanded_entity_confirms.fake(method, url, **kw)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `XxePilotTests.test_literal_entity_is_not_found(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `XxePilotTests.test_generic_error_is_not_found(self)` | 44 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_admin_case_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AdminCaseBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `AdminCaseBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `AdminCaseBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `AdminCaseBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_admin_dot_segment_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AdminDotSegmentBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `AdminDotSegmentBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `AdminDotSegmentBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `AdminDotSegmentBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_admin_double_encoded_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AdminDoubleEncodedBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `AdminDoubleEncodedBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `AdminDoubleEncodedBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `AdminDoubleEncodedBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_admin_double_slash_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AdminDoubleSlashBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `AdminDoubleSlashBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `AdminDoubleSlashBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `AdminDoubleSlashBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_admin_encoded_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AdminEncodedBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `AdminEncodedBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `AdminEncodedBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `AdminEncodedBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_admin_semicolon_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AdminSemicolonBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `AdminSemicolonBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `AdminSemicolonBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `AdminSemicolonBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_admin_static_extension_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AdminStaticExtensionBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `AdminStaticExtensionBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `AdminStaticExtensionBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `AdminStaticExtensionBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_admin_trailing_slash_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `AdminTrailingSlashBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `AdminTrailingSlashBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `AdminTrailingSlashBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `AdminTrailingSlashBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_apache_server_status.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ApacheServerStatusTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerStatusTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerStatusTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerStatusTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_api_version_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ApiVersionDisclosureTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `ApiVersionDisclosureTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `ApiVersionDisclosureTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `ApiVersionDisclosureTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_cache_control_missing_auth.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CacheControlMissingAuthTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CacheControlMissingAuthTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CacheControlMissingAuthTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CacheControlMissingAuthTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_composer_json_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ComposerJsonExposedTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `ComposerJsonExposedTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `ComposerJsonExposedTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `ComposerJsonExposedTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_content_type_confusion.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ContentTypeConfusionTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `ContentTypeConfusionTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `ContentTypeConfusionTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `ContentTypeConfusionTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_cookie_domain_broad.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CookieDomainBroadTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CookieDomainBroadTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CookieDomainBroadTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CookieDomainBroadTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_cors_expose_headers_wildcard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CorsExposeHeadersWildcardTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CorsExposeHeadersWildcardTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CorsExposeHeadersWildcardTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CorsExposeHeadersWildcardTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_cors_http_origin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CorsHttpOriginTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CorsHttpOriginTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CorsHttpOriginTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CorsHttpOriginTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_cors_methods_wildcard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CorsMethodsWildcardTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CorsMethodsWildcardTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CorsMethodsWildcardTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CorsMethodsWildcardTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_cors_null_origin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CorsNullOriginTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CorsNullOriginTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CorsNullOriginTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CorsNullOriginTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_cors_wildcard_credentials.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CorsWildcardCredentialsTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CorsWildcardCredentialsTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CorsWildcardCredentialsTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CorsWildcardCredentialsTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_csp_report_only.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CspReportOnlyTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CspReportOnlyTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CspReportOnlyTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CspReportOnlyTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_csrf_token_invalid.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CsrfTokenInvalidTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenInvalidTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenInvalidTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenInvalidTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_csrf_token_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CsrfTokenMissingTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenMissingTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenMissingTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `CsrfTokenMissingTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_docker_compose_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DockerComposeExposedTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeExposedTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeExposedTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeExposedTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_dockerfile_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DockerfileExposedTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposedTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposedTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposedTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_ds_store_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DsStoreExposedTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposedTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposedTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposedTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_graphql_batching.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `GraphqlBatchingTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlBatchingTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlBatchingTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlBatchingTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_graphql_get_query.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `GraphqlGetQueryTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlGetQueryTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlGetQueryTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlGetQueryTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_graphql_suggestions.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `GraphqlSuggestionsTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlSuggestionsTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlSuggestionsTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlSuggestionsTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_hg_requires_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `HgRequiresExposedTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `HgRequiresExposedTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `HgRequiresExposedTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `HgRequiresExposedTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_host_prefix_cookie_insecure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `HostPrefixCookieInsecureTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `HostPrefixCookieInsecureTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `HostPrefixCookieInsecureTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `HostPrefixCookieInsecureTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_hsts_missing_on_https.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `HstsMissingOnHttpsTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `HstsMissingOnHttpsTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `HstsMissingOnHttpsTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `HstsMissingOnHttpsTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_json_accepts_form.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `JsonAcceptsFormTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `JsonAcceptsFormTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `JsonAcceptsFormTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `JsonAcceptsFormTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_jsonp_callback.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `JsonpCallbackTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `JsonpCallbackTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `JsonpCallbackTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `JsonpCallbackTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_method_override_header_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `MethodOverrideHeaderBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `MethodOverrideHeaderBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `MethodOverrideHeaderBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `MethodOverrideHeaderBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_method_override_param.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `MethodOverrideParamTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `MethodOverrideParamTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `MethodOverrideParamTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `MethodOverrideParamTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_nginx_stub_status.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `NginxStubStatusTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_package_json_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PackageJsonExposedTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `PackageJsonExposedTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `PackageJsonExposedTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `PackageJsonExposedTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_permissions_policy_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PermissionsPolicyMissingTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `PermissionsPolicyMissingTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `PermissionsPolicyMissingTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `PermissionsPolicyMissingTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_rails_runtime_header.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `RailsRuntimeHeaderTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `RailsRuntimeHeaderTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `RailsRuntimeHeaderTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `RailsRuntimeHeaderTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_referrer_policy_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ReferrerPolicyMissingTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `ReferrerPolicyMissingTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `ReferrerPolicyMissingTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `ReferrerPolicyMissingTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_samesite_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SamesiteMissingTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `SamesiteMissingTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `SamesiteMissingTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `SamesiteMissingTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_server_banner_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ServerBannerDisclosureTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_svn_entries_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SvnEntriesExposedTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesExposedTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesExposedTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesExposedTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_symfony_debug_token.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SymfonyDebugTokenTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `SymfonyDebugTokenTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `SymfonyDebugTokenTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `SymfonyDebugTokenTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_web_inf_web_xml_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `WebInfWebXmlExposedTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `WebInfWebXmlExposedTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `WebInfWebXmlExposedTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `WebInfWebXmlExposedTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_x_aspnet_version_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `XAspnetVersionDisclosureTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `XAspnetVersionDisclosureTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `XAspnetVersionDisclosureTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `XAspnetVersionDisclosureTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_x_aspnetmvc_version_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `XAspnetmvcVersionDisclosureTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `XAspnetmvcVersionDisclosureTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `XAspnetmvcVersionDisclosureTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `XAspnetmvcVersionDisclosureTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_x_generator_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `XGeneratorDisclosureTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `XGeneratorDisclosureTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `XGeneratorDisclosureTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `XGeneratorDisclosureTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_x_powered_by_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `XPoweredByDisclosureTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `XPoweredByDisclosureTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `XPoweredByDisclosureTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `XPoweredByDisclosureTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode4_x_rewrite_url_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `XRewriteUrlBypassTests._run(self, confirmed)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `XRewriteUrlBypassTests._run.fake(method, url, **kw)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `XRewriteUrlBypassTests.test_confirmed_marker(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `XRewriteUrlBypassTests.test_not_found_marker(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_clickjacking.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ClickjackingPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingPilotTests.test_missing_both_protections_confirms(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingPilotTests.test_x_frame_options_denies_is_not_found(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `ClickjackingPilotTests.test_csp_frame_ancestors_denies_is_not_found(self)` | 33 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_crlf_header_injection.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CrlfHeaderInjectionPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `CrlfHeaderInjectionPilotTests._run.wrapped(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `CrlfHeaderInjectionPilotTests.test_injected_header_confirms(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `CrlfHeaderInjectionPilotTests.test_missing_injected_header_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_error_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ErrorDisclosurePilotTests._run(self, responses)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `ErrorDisclosurePilotTests._run.fake(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `ErrorDisclosurePilotTests.test_version_banner_confirms_and_keeps_marker_only(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `ErrorDisclosurePilotTests.test_generic_errors_are_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_host_header_auth_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `HostHeaderAuthBypassPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderAuthBypassPilotTests.test_denied_to_allowed_confirms(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderAuthBypassPilotTests.test_denied_to_allowed_confirms.fake(method, url, **kw)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `HostHeaderAuthBypassPilotTests.test_both_denied_is_not_found(self)` | 31 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_host_routing_ssrf.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `HostRoutingSsrfPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `HostRoutingSsrfPilotTests.test_internal_host_redirect_confirms(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `HostRoutingSsrfPilotTests.test_internal_host_redirect_confirms.fake(method, url, **kw)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `HostRoutingSsrfPilotTests.test_no_routing_difference_is_not_found(self)` | 30 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_method_access_control.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `MethodAccessControlPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `MethodAccessControlPilotTests.test_nonstandard_method_reaches_handler_confirms(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `MethodAccessControlPilotTests.test_nonstandard_method_reaches_handler_confirms.fake(method, url, **kw)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `MethodAccessControlPilotTests.test_both_methods_denied_is_not_found(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `MethodAccessControlPilotTests.test_alternate_404_is_not_found(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `MethodAccessControlPilotTests.test_alternate_404_is_not_found.fake(method, url, **kw)` | 33 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_nosql.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `NoSQLPilotTests._run(self, responses)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `NoSQLPilotTests._run.fake(method, url, **kw)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `NoSQLPilotTests.test_single_quote_error_confirms(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `NoSQLPilotTests.test_no_error_no_length_difference_is_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_url_access_control.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `UrlAccessControlPilotTests._run(self, fake)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `UrlAccessControlPilotTests.test_override_header_bypass_confirms(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `UrlAccessControlPilotTests.test_override_header_bypass_confirms.fake(method, url, **kw)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `UrlAccessControlPilotTests.test_override_still_denied_is_not_found(self)` | 29 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_username_enum.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `UsernameEnumerationPilotTests._run(self, responses)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationPilotTests._run.fake(method, url, **kw)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationPilotTests.test_different_error_markers_confirm(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationPilotTests.test_identical_errors_are_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationPilotTests.test_length_only_difference_is_not_found(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationPilotTests.test_length_only_difference_is_not_found.fake(method, url, **kw)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_Opencode_web_cache_deception.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `WebCacheDeceptionPilotTests._run(self, responses)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `WebCacheDeceptionPilotTests._run.fake(method, url, **kw)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `WebCacheDeceptionPilotTests.test_miss_then_hit_confirms_without_body(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `WebCacheDeceptionPilotTests.test_miss_then_miss_is_not_found(self)` | 37 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_adminer_panel.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TAdminerpanelreachable._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TAdminerpanelreachable.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TAdminerpanelreachable.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TAdminerpanelreachable.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TAdminerpanelreachable.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TAdminerpanelreachable.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_aem_crxde.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TAemcrxdeliteexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TAemcrxdeliteexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TAemcrxdeliteexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TAemcrxdeliteexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TAemcrxdeliteexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TAemcrxdeliteexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_bash_history_file.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TBashhistoryfileexposure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TBashhistoryfileexposure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TBashhistoryfileexposure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TBashhistoryfileexposure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TBashhistoryfileexposure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TBashhistoryfileexposure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_celery_flower.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TCeleryflowerunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TCeleryflowerunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TCeleryflowerunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TCeleryflowerunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TCeleryflowerunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TCeleryflowerunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_coldfusion_admin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TColdfusionadminexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TColdfusionadminexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TColdfusionadminexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TColdfusionadminexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TColdfusionadminexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TColdfusionadminexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_composer_lock.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TComposerlockfileexposure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TComposerlockfileexposure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TComposerlockfileexposure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TComposerlockfileexposure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TComposerlockfileexposure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TComposerlockfileexposure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_cortex_api.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TCortexapiunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TCortexapiunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TCortexapiunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TCortexapiunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TCortexapiunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TCortexapiunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_couchdb_unauth.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TCouchdbunauthapi._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TCouchdbunauthapi.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TCouchdbunauthapi.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TCouchdbunauthapi.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TCouchdbunauthapi.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TCouchdbunauthapi.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_debug_credentials.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TDebugcredentialsfile._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TDebugcredentialsfile.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TDebugcredentialsfile.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TDebugcredentialsfile.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TDebugcredentialsfile.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TDebugcredentialsfile.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_django_debug.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TDjangodebugpageexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TDjangodebugpageexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TDjangodebugpageexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TDjangodebugpageexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TDjangodebugpageexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TDjangodebugpageexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_dockerignore.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TDockerignorefileexposure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TDockerignorefileexposure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TDockerignorefileexposure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TDockerignorefileexposure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TDockerignorefileexposure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TDockerignorefileexposure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_dropwizard_admin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TDropwizardadminpanelunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TDropwizardadminpanelunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TDropwizardadminpanelunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TDropwizardadminpanelunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TDropwizardadminpanelunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TDropwizardadminpanelunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_elmah_axd.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TElmahaxdunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TElmahaxdunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TElmahaxdunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TElmahaxdunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TElmahaxdunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TElmahaxdunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_f5_bigip_cookie.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TF5Bigipcookiedisclosure._run(self, http, inputs=None)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `TF5Bigipcookiedisclosure.test_confirms_on_marker_match(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `TF5Bigipcookiedisclosure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `TF5Bigipcookiedisclosure.test_auth_enforced_is_not_found(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `TF5Bigipcookiedisclosure.test_wrong_response_is_not_found(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `TF5Bigipcookiedisclosure.test_transport_failure_is_inconclusive(self)` | 43 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_firebase_rt_db.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TFirebaserealtimedbunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TFirebaserealtimedbunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TFirebaserealtimedbunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TFirebaserealtimedbunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TFirebaserealtimedbunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TFirebaserealtimedbunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_flink_dashboard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TFlinkdashboardunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TFlinkdashboardunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TFlinkdashboardunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TFlinkdashboardunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TFlinkdashboardunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TFlinkdashboardunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_frontpage_vti.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TFrontpagevtiinfdisclosure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TFrontpagevtiinfdisclosure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TFrontpagevtiinfdisclosure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TFrontpagevtiinfdisclosure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TFrontpagevtiinfdisclosure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TFrontpagevtiinfdisclosure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_golang_expvar.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TGolangexpvarendpointexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TGolangexpvarendpointexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TGolangexpvarendpointexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TGolangexpvarendpointexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TGolangexpvarendpointexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TGolangexpvarendpointexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_groovy_console.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TGroovyconsoleexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TGroovyconsoleexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TGroovyconsoleexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TGroovyconsoleexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TGroovyconsoleexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TGroovyconsoleexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_haproxy_stats.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `THaproxystatspanelexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `THaproxystatspanelexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `THaproxystatspanelexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `THaproxystatspanelexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `THaproxystatspanelexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `THaproxystatspanelexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_htaccess.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `THtaccessfileexposure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `THtaccessfileexposure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `THtaccessfileexposure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `THtaccessfileexposure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `THtaccessfileexposure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `THtaccessfileexposure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_iis_service_cnf.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TIisservicecnfdisclosure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TIisservicecnfdisclosure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TIisservicecnfdisclosure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TIisservicecnfdisclosure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TIisservicecnfdisclosure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TIisservicecnfdisclosure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_influxdb_debug.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TInfluxdbdebugendpointsexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TInfluxdbdebugendpointsexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TInfluxdbdebugendpointsexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TInfluxdbdebugendpointsexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TInfluxdbdebugendpointsexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TInfluxdbdebugendpointsexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_keybase_txt.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TKeybasetxtconfigdisclosure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TKeybasetxtconfigdisclosure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TKeybasetxtconfigdisclosure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TKeybasetxtconfigdisclosure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TKeybasetxtconfigdisclosure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TKeybasetxtconfigdisclosure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_kiwi_tcms.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TKiwitcmsopeninstance._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TKiwitcmsopeninstance.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TKiwitcmsopeninstance.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TKiwitcmsopeninstance.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TKiwitcmsopeninstance.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TKiwitcmsopeninstance.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_kubernetes_api.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TKubernetesapiunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TKubernetesapiunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TKubernetesapiunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TKubernetesapiunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TKubernetesapiunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TKubernetesapiunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_laravel_ignition.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TLaraveldebugpageexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TLaraveldebugpageexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TLaraveldebugpageexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TLaraveldebugpageexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TLaraveldebugpageexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TLaraveldebugpageexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_maildev_webui.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TMaildevwebuiunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TMaildevwebuiunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TMaildevwebuiunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TMaildevwebuiunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TMaildevwebuiunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TMaildevwebuiunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_mailmap_file.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TMailmapfileexposure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TMailmapfileexposure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TMailmapfileexposure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TMailmapfileexposure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TMailmapfileexposure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TMailmapfileexposure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_phppgadmin_panel.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TPhppgadminpanelexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TPhppgadminpanelexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TPhppgadminpanelexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TPhppgadminpanelexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TPhppgadminpanelexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TPhppgadminpanelexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_phpunit_config.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TPhpunitconfigexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TPhpunitconfigexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TPhpunitconfigexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TPhpunitconfigexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TPhpunitconfigexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TPhpunitconfigexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_presto_coordinator.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TPrestocoordinatorunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TPrestocoordinatorunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TPrestocoordinatorunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TPrestocoordinatorunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TPrestocoordinatorunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TPrestocoordinatorunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_s3cmd_attrs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TS3Cmdattrsheaderdisclosure._run(self, http, inputs=None)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `TS3Cmdattrsheaderdisclosure.test_confirms_on_marker_match(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `TS3Cmdattrsheaderdisclosure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `TS3Cmdattrsheaderdisclosure.test_auth_enforced_is_not_found(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `TS3Cmdattrsheaderdisclosure.test_wrong_response_is_not_found(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `TS3Cmdattrsheaderdisclosure.test_transport_failure_is_inconclusive(self)` | 43 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_sentry_instance.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TSentryinstanceexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TSentryinstanceexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TSentryinstanceexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TSentryinstanceexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TSentryinstanceexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TSentryinstanceexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_sharepoint_web_services.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TSharepointwebservicesanon._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TSharepointwebservicesanon.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TSharepointwebservicesanon.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TSharepointwebservicesanon.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TSharepointwebservicesanon.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TSharepointwebservicesanon.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_sidekiq_dashboard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TSidekiqdashboardunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TSidekiqdashboardunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TSidekiqdashboardunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TSidekiqdashboardunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TSidekiqdashboardunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TSidekiqdashboardunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_slinky_admin_panel.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TSlinkyadminpanelexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TSlinkyadminpanelexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TSlinkyadminpanelexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TSlinkyadminpanelexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TSlinkyadminpanelexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TSlinkyadminpanelexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_sonarqube_open.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TSonarqubeopeninstance._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TSonarqubeopeninstance.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TSonarqubeopeninstance.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TSonarqubeopeninstance.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TSonarqubeopeninstance.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TSonarqubeopeninstance.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_splunk_open.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TSplunkopeninstance._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TSplunkopeninstance.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TSplunkopeninstance.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TSplunkopeninstance.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TSplunkopeninstance.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TSplunkopeninstance.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_spring_actuator.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TSpringactuatorendpointsunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TSpringactuatorendpointsunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TSpringactuatorendpointsunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TSpringactuatorendpointsunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TSpringactuatorendpointsunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TSpringactuatorendpointsunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_spring_boot_admin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TSpringbootadminpanelunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TSpringbootadminpanelunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TSpringbootadminpanelunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TSpringbootadminpanelunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TSpringbootadminpanelunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TSpringbootadminpanelunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_tinypilot_kvm.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TTinypilotkvmunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TTinypilotkvmunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TTinypilotkvmunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TTinypilotkvmunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TTinypilotkvmunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TTinypilotkvmunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_tomcat_examples.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TTomcatdefaultexamplesreachable._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TTomcatdefaultexamplesreachable.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TTomcatdefaultexamplesreachable.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TTomcatdefaultexamplesreachable.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TTomcatdefaultexamplesreachable.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TTomcatdefaultexamplesreachable.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_trace_axd.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TAspxtraceaxddisclosure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TAspxtraceaxddisclosure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TAspxtraceaxddisclosure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TAspxtraceaxddisclosure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TAspxtraceaxddisclosure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TAspxtraceaxddisclosure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_unauth_health.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TUnauthhealthendpointdisclosure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TUnauthhealthendpointdisclosure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TUnauthhealthendpointdisclosure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TUnauthhealthendpointdisclosure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TUnauthhealthendpointdisclosure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TUnauthhealthendpointdisclosure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_vault_unauth.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `THashicorpvaultunauth._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `THashicorpvaultunauth.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `THashicorpvaultunauth.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `THashicorpvaultunauth.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `THashicorpvaultunauth.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `THashicorpvaultunauth.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_vscode_launch.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TVscodelaunchjsonexposure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TVscodelaunchjsonexposure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TVscodelaunchjsonexposure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TVscodelaunchjsonexposure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TVscodelaunchjsonexposure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TVscodelaunchjsonexposure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_webcenter_tools.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TWebcentersupporttoolsexposed._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TWebcentersupporttoolsexposed.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TWebcentersupporttoolsexposed.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TWebcentersupporttoolsexposed.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TWebcentersupporttoolsexposed.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TWebcentersupporttoolsexposed.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_wp_rest_users.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TWordpressrestusersdisclosure._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TWordpressrestusersdisclosure.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TWordpressrestusersdisclosure.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TWordpressrestusersdisclosure.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TWordpressrestusersdisclosure.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TWordpressrestusersdisclosure.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode3_xmlrpc_methods.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TXmlrpcmethodslisting._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TXmlrpcmethodslisting.test_confirms_on_marker_match(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TXmlrpcmethodslisting.test_confirms_on_marker_match.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TXmlrpcmethodslisting.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TXmlrpcmethodslisting.test_wrong_response_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TXmlrpcmethodslisting.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_actuator.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ActuatorTests._finding(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `ActuatorTests._run(self, http, inputs=None)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `ActuatorTests.test_mapping_json_confirms_and_head_only_for_env(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `ActuatorTests.test_mapping_json_confirms_and_head_only_for_env.http(method, url, **kwargs)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `ActuatorTests.test_mapping_without_any_known_link_is_not_found(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `ActuatorTests.test_mapping_without_any_known_link_is_not_found.http(method, url, **kwargs)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `ActuatorTests.test_absent_actuator_is_not_found_and_bounded(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `ActuatorTests.test_absent_actuator_is_not_found_and_bounded.http(method, url, **kwargs)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `ActuatorTests.test_transport_failure_is_inconclusive(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `ActuatorTests.test_transport_failure_is_inconclusive.http(method, url, **kwargs)` | 66 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_adminer_login_page_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `AdminerLoginPageReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `AdminerLoginPageReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `AdminerLoginPageReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `AdminerLoginPageReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `AdminerLoginPageReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `AdminerLoginPageReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `AdminerLoginPageReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `AdminerLoginPageReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `AdminerLoginPageReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_alertmanager_api_endpoint_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `AlertmanagerApiEndpointExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `AlertmanagerApiEndpointExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `AlertmanagerApiEndpointExposureTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `AlertmanagerApiEndpointExposureTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `AlertmanagerApiEndpointExposureTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `AlertmanagerApiEndpointExposureTests.test_html_fallback_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `AlertmanagerApiEndpointExposureTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `AlertmanagerApiEndpointExposureTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `AlertmanagerApiEndpointExposureTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_apache_server_info_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerInfoExposureTests._finding(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerInfoExposureTests._run(self, fake, inputs=None)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerInfoExposureTests.test_confirmed_without_quoting_values(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerInfoExposureTests.test_200_without_structure_is_not_found(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerInfoExposureTests.test_404_and_403_are_not_found(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerInfoExposureTests.test_redirect_and_500_are_inconclusive(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `ApacheServerInfoExposureTests.test_missing_base_url_is_error(self)` | 67 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_appsettings_json_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `AppsettingsJsonFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `AppsettingsJsonFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `AppsettingsJsonFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `AppsettingsJsonFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `AppsettingsJsonFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `AppsettingsJsonFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `AppsettingsJsonFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `AppsettingsJsonFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `AppsettingsJsonFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_auth_response_cacheable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, hdrs)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `AuthResponseCacheableTests._finding(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `AuthResponseCacheableTests._run(self, fake, inputs=None)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `AuthResponseCacheableTests.test_confirmed_when_cookie_set_without_cache_headers(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `AuthResponseCacheableTests.test_no_store_cache_control_is_not_found(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `AuthResponseCacheableTests.test_pragma_no_cache_is_not_found(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `AuthResponseCacheableTests.test_no_set_cookie_is_not_found(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `AuthResponseCacheableTests.test_unavailable_page_is_inconclusive(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `AuthResponseCacheableTests.test_missing_url_is_error(self)` | 79 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_aws_access_key_pattern_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `AwsAccessKeyPatternScanTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `AwsAccessKeyPatternScanTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `AwsAccessKeyPatternScanTests.test_confirmed_on_pattern_matches_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `AwsAccessKeyPatternScanTests.test_too_few_matches_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `AwsAccessKeyPatternScanTests.test_non_html_body_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `AwsAccessKeyPatternScanTests.test_status_matrix(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `AwsAccessKeyPatternScanTests.test_missing_url_is_error(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `AwsAccessKeyPatternScanTests.test_out_of_scope_url_is_error(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_aws_credentials_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `AwsCredentialsFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `AwsCredentialsFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `AwsCredentialsFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `AwsCredentialsFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `AwsCredentialsFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `AwsCredentialsFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `AwsCredentialsFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `AwsCredentialsFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `AwsCredentialsFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_cache_deception.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CacheDeceptionTests._finding(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests._run(self, http, inputs=None)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_private_marker_with_cacheable_headers_confirms(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_private_marker_with_cacheable_headers_confirms.http(method, url, **kwargs)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_marker_without_cache_headers_is_not_found(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_marker_without_cache_headers_is_not_found.http(method, url, **kwargs)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_transport_failure_is_inconclusive(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_transport_failure_is_inconclusive.http(method, url, **kwargs)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_missing_marker_errors_before_requests(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_missing_marker_errors_before_requests.http(method, url, **kwargs)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_out_of_scope_refuses(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `CacheDeceptionTests.test_out_of_scope_refuses.http(method, url, **kwargs)` | 77 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_clientaccesspolicy_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ClientaccesspolicyFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `ClientaccesspolicyFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ClientaccesspolicyFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `ClientaccesspolicyFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `ClientaccesspolicyFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `ClientaccesspolicyFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `ClientaccesspolicyFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `ClientaccesspolicyFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `ClientaccesspolicyFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_coldfusion_administrator_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ColdfusionAdministratorReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `ColdfusionAdministratorReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ColdfusionAdministratorReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `ColdfusionAdministratorReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `ColdfusionAdministratorReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `ColdfusionAdministratorReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `ColdfusionAdministratorReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `ColdfusionAdministratorReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `ColdfusionAdministratorReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_composer_manifest_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ComposerManifestExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `ComposerManifestExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ComposerManifestExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `ComposerManifestExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `ComposerManifestExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `ComposerManifestExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `ComposerManifestExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `ComposerManifestExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `ComposerManifestExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_consul_web_ui_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ConsulWebUiReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `ConsulWebUiReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ConsulWebUiReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `ConsulWebUiReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `ConsulWebUiReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `ConsulWebUiReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `ConsulWebUiReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `ConsulWebUiReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `ConsulWebUiReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_cookie_flags_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, hdrs)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `CookieFlagsMissingTests._finding(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `CookieFlagsMissingTests._run(self, code, hdrs, url='https://example.test/account')` | 36 | راجع التنفيذ والـcallers في الملف. |
| `CookieFlagsMissingTests.test_confirmed_on_https_cookie_without_flags(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `CookieFlagsMissingTests.test_not_found_when_hard_flags_present(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `CookieFlagsMissingTests.test_samesite_only_gap_is_note_not_confirm(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `CookieFlagsMissingTests.test_no_set_cookie_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `CookieFlagsMissingTests.test_plain_http_skips_secure_requirement(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `CookieFlagsMissingTests.test_error_and_redirect_pages_are_inconclusive(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `CookieFlagsMissingTests.test_missing_url_is_error(self)` | 77 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_couchdb_all_dbs_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `CouchdbAllDbsExposureTests._finding(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `CouchdbAllDbsExposureTests._run(self, fake, inputs=None)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `CouchdbAllDbsExposureTests.test_confirmed_on_json_array_and_names_never_leak(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `CouchdbAllDbsExposureTests.test_html_fallback_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `CouchdbAllDbsExposureTests.test_non_array_json_is_not_found(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `CouchdbAllDbsExposureTests.test_empty_array_is_not_found(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `CouchdbAllDbsExposureTests.test_status_matrix(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `CouchdbAllDbsExposureTests.test_missing_base_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `CouchdbAllDbsExposureTests.test_out_of_scope_url_is_error(self)` | 93 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_crlf.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `CRLFTests._finding(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests._run(self, http, inputs=None)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_encoded_variant_canary_in_set_cookie_confirms(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_encoded_variant_canary_in_set_cookie_confirms.http(method, url, **kwargs)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_first_variant_real_crlf_confirms(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_first_variant_real_crlf_confirms.http(method, url, **kwargs)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_no_canary_reaches_header_is_not_found_and_bounded(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_no_canary_reaches_header_is_not_found_and_bounded.http(method, url, **kwargs)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_transport_failure_is_inconclusive(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_transport_failure_is_inconclusive.http(method, url, **kwargs)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_out_of_scope_refuses_before_any_request(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_out_of_scope_refuses_before_any_request.http(method, url, **kwargs)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_missing_fields_error_without_requests(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `CRLFTests.test_missing_fields_error_without_requests.http(method, url, **kwargs)` | 94 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_crlf_canary_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_param_of(url)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests._finding(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests._inputs(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests._run(self, fake)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests.test_confirmed_when_canary_header_appears(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests.test_confirmed_when_canary_header_appears.responder(url)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests.test_probe_value_is_single_encoded_on_the_wire(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests.test_location_reflection_only_is_not_found(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests.test_location_reflection_only_is_not_found.responder(url)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests.test_plain_200_is_not_found(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests.test_500_is_inconclusive_and_429_too(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `CrlfCanaryProbeTests.test_missing_param_is_error(self)` | 99 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_crossdomain_wildcard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `CrossdomainWildcardTests._finding(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `CrossdomainWildcardTests._run(self, fake, inputs=None)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `CrossdomainWildcardTests.test_confirmed_on_wildcard_grant(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `CrossdomainWildcardTests.test_restricted_policy_is_not_found(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `CrossdomainWildcardTests.test_404_is_not_found(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `CrossdomainWildcardTests.test_redirect_and_500_are_inconclusive(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `CrossdomainWildcardTests.test_missing_base_url_is_error(self)` | 64 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_cvs_root_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `CvsRootFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `CvsRootFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `CvsRootFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `CvsRootFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `CvsRootFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `CvsRootFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `CvsRootFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `CvsRootFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `CvsRootFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_debug_log.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DebugLogTests._run(self, http, inputs=None)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `DebugLogTests.test_prefix_markers_confirmed_and_lines_not_quoted(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `DebugLogTests.test_prefix_markers_confirmed_and_lines_not_quoted.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `DebugLogTests.test_absent_file_is_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `DebugLogTests.test_plain_text_without_markers_is_not_found(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `DebugLogTests.test_transport_failure_is_inconclusive(self)` | 44 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_dir_listing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DirListingTests._finding(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests._run(self, http, inputs=None)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_autoindex_signature_confirms_first_variant(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_autoindex_signature_confirms_first_variant.http(method, url, **kwargs)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_second_variant_trailing_slash_confirms(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_second_variant_trailing_slash_confirms.http(method, url, **kwargs)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_guarded_directory_is_not_found_and_bounded(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_guarded_directory_is_not_found_and_bounded.http(method, url, **kwargs)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_content_without_signature_is_not_found(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_content_without_signature_is_not_found.http(method, url, **kwargs)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_transport_failure_is_inconclusive(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_transport_failure_is_inconclusive.http(method, url, **kwargs)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_trailing_slash_input_runs_once(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_trailing_slash_input_runs_once.http(method, url, **kwargs)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_out_of_scope_refuses(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `DirListingTests.test_out_of_scope_refuses.http(method, url, **kwargs)` | 92 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_directory_listing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryListingTests._finding(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryListingTests._run(self, fake)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryListingTests.test_confirmed_on_apache_index_of(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryListingTests.test_confirmed_on_iis_parent_directory_with_anchors(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryListingTests.test_iis_parent_without_enough_anchors_is_not_found(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryListingTests.test_200_without_signature_is_not_found(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryListingTests.test_forbidden_and_404_are_not_found(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryListingTests.test_500_is_inconclusive(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `DirectoryListingTests.test_missing_url_is_error(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_docker_compose_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `DockerComposeFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_docker_config_auth_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `DockerConfigAuthFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `DockerConfigAuthFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `DockerConfigAuthFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `DockerConfigAuthFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `DockerConfigAuthFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `DockerConfigAuthFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `DockerConfigAuthFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `DockerConfigAuthFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `DockerConfigAuthFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_docker_registry.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DockerRegistryTests.setUp(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `DockerRegistryTests._run(self, http, inputs=None)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `DockerRegistryTests.test_v2_marker_header_confirms(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `DockerRegistryTests.test_v2_marker_header_confirms.http(method, url, **kwargs)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `DockerRegistryTests.test_auth_enforced_is_not_found(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `DockerRegistryTests.test_missing_marker_header_is_not_found(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `DockerRegistryTests.test_transport_failure_is_inconclusive(self)` | 45 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_dockerfile_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposureTests._finding(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposureTests._run(self, fake, inputs=None)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposureTests.test_confirmed_without_quoting_instruction_contents(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposureTests.test_200_without_from_line_is_not_found(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposureTests.test_404_and_403_are_not_found(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposureTests.test_redirect_and_500_are_inconclusive(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `DockerfileExposureTests.test_missing_base_url_is_error(self)` | 67 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_ds_store.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `DsStoreTests._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreTests.test_magic_marker_confirms_without_entry_names(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreTests.test_magic_marker_confirms_without_entry_names.http(method, url, **kwargs)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreTests.test_absent_file_is_not_found(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreTests.test_wrong_magic_is_not_found(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreTests.test_transport_failure_is_inconclusive(self)` | 41 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_ds_store_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposureTests._finding(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposureTests._run(self, fake, inputs=None)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposureTests.test_confirmed_on_magic_without_decoding(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposureTests.test_200_without_magic_is_not_found(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposureTests.test_404_and_403_are_not_found(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposureTests.test_redirect_and_500_are_inconclusive(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `DsStoreExposureTests.test_missing_base_url_is_error(self)` | 63 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_elasticsearch.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ElasticsearchTests.setUp(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `ElasticsearchTests._run(self, http, inputs=None)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `ElasticsearchTests.test_root_descriptor_confirms(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `ElasticsearchTests.test_root_descriptor_confirms.http(method, url, **kwargs)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `ElasticsearchTests.test_auth_enforced_is_not_found(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `ElasticsearchTests.test_auth_enforced_is_not_found.http(method, url, **kwargs)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ElasticsearchTests.test_missing_cluster_marker_is_not_found(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `ElasticsearchTests.test_missing_cluster_marker_is_not_found.http(method, url, **kwargs)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `ElasticsearchTests.test_transport_failure_is_inconclusive(self)` | 53 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_email_address_disclosure_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `EmailAddressDisclosureScanTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `EmailAddressDisclosureScanTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `EmailAddressDisclosureScanTests.test_confirmed_on_pattern_matches_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `EmailAddressDisclosureScanTests.test_too_few_matches_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `EmailAddressDisclosureScanTests.test_non_html_body_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `EmailAddressDisclosureScanTests.test_status_matrix(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `EmailAddressDisclosureScanTests.test_missing_url_is_error(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `EmailAddressDisclosureScanTests.test_out_of_scope_url_is_error(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_env_file_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `EnvFileExposedTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `EnvFileExposedTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `EnvFileExposedTests.test_confirmed_on_three_keys_and_values_never_leak(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `EnvFileExposedTests.test_html_fallback_is_not_found(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `EnvFileExposedTests.test_two_key_lines_is_not_found(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `EnvFileExposedTests.test_404_is_not_found_and_redirect_inconclusive(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `EnvFileExposedTests.test_500_is_inconclusive(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `EnvFileExposedTests.test_missing_base_url_is_error(self)` | 79 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_etcd_v2_keyspace_anonymous_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `EtcdV2KeyspaceAnonymousReadTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `EtcdV2KeyspaceAnonymousReadTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `EtcdV2KeyspaceAnonymousReadTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `EtcdV2KeyspaceAnonymousReadTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `EtcdV2KeyspaceAnonymousReadTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `EtcdV2KeyspaceAnonymousReadTests.test_html_fallback_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `EtcdV2KeyspaceAnonymousReadTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `EtcdV2KeyspaceAnonymousReadTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `EtcdV2KeyspaceAnonymousReadTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_gemfile_lock_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `GemfileLockExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `GemfileLockExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `GemfileLockExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `GemfileLockExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `GemfileLockExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `GemfileLockExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `GemfileLockExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `GemfileLockExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `GemfileLockExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_git_config_exposed.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigExposedTests._finding(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigExposedTests._run(self, fake, inputs=None)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigExposedTests.test_confirmed_on_two_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigExposedTests.test_soft_404_html_is_not_found(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigExposedTests.test_redirect_is_inconclusive(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigExposedTests.test_forbidden_is_not_found(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigExposedTests.test_server_error_is_inconclusive(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigExposedTests.test_missing_base_url_is_error(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `GitConfigExposedTests.test_out_of_scope_url_is_error(self)` | 79 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_git_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `GitExposureTests._finding(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests._run(self, http, inputs=None)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_config_served_confirms_on_marker(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_config_served_confirms_on_marker.http(method, url, **kwargs)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_404_page_without_marker_is_not_found(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_404_page_without_marker_is_not_found.http(method, url, **kwargs)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_transport_failure_is_inconclusive(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_transport_failure_is_inconclusive.http(method, url, **kwargs)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_missing_url_errors_before_requests(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_missing_url_errors_before_requests.http(method, url, **kwargs)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_out_of_scope_refuses(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `GitExposureTests.test_out_of_scope_refuses.http(method, url, **kwargs)` | 71 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_gitea_home_page_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `GiteaHomePageReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `GiteaHomePageReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `GiteaHomePageReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `GiteaHomePageReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `GiteaHomePageReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `GiteaHomePageReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `GiteaHomePageReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `GiteaHomePageReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `GiteaHomePageReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_google_api_key_pattern_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `GoogleApiKeyPatternScanTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `GoogleApiKeyPatternScanTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `GoogleApiKeyPatternScanTests.test_confirmed_on_pattern_matches_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `GoogleApiKeyPatternScanTests.test_too_few_matches_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `GoogleApiKeyPatternScanTests.test_non_html_body_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `GoogleApiKeyPatternScanTests.test_status_matrix(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `GoogleApiKeyPatternScanTests.test_missing_url_is_error(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `GoogleApiKeyPatternScanTests.test_out_of_scope_url_is_error(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_grafana.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `GrafanaTests._run(self, http, inputs=None)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `GrafanaTests.test_anonymous_home_confirms_without_queries(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `GrafanaTests.test_anonymous_home_confirms_without_queries.http(method, url, **kwargs)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `GrafanaTests.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `GrafanaTests.test_wrong_body_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `GrafanaTests.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_haproxy_stats_page_anonymous_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `HaproxyStatsPageAnonymousAccessTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `HaproxyStatsPageAnonymousAccessTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `HaproxyStatsPageAnonymousAccessTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `HaproxyStatsPageAnonymousAccessTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `HaproxyStatsPageAnonymousAccessTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `HaproxyStatsPageAnonymousAccessTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `HaproxyStatsPageAnonymousAccessTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `HaproxyStatsPageAnonymousAccessTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `HaproxyStatsPageAnonymousAccessTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_harbor_registry_api_anonymous.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `HarborRegistryApiAnonymousTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `HarborRegistryApiAnonymousTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `HarborRegistryApiAnonymousTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `HarborRegistryApiAnonymousTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `HarborRegistryApiAnonymousTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `HarborRegistryApiAnonymousTests.test_html_fallback_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `HarborRegistryApiAnonymousTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `HarborRegistryApiAnonymousTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `HarborRegistryApiAnonymousTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_hpp.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `HppTests._run(self, http, inputs=None)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `HppTests.test_separator_collision_confirms_on_canary_b_only(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `HppTests.test_separator_collision_confirms_on_canary_b_only.http(method, url, **kwargs)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `HppTests.test_no_baseline_reflection_is_not_found(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `HppTests.test_separator_respected_is_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `HppTests.test_separator_respected_is_not_found.http(method, url, **kwargs)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `HppTests.test_bounded_to_two_requests(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `HppTests.test_bounded_to_two_requests.http(method, url, **kwargs)` | 47 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_hsts_weak_policy.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, hdrs)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `HstsWeakPolicyTests._finding(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `HstsWeakPolicyTests._run(self, fake, url='https://example.test/')` | 39 | راجع التنفيذ والـcallers في الملف. |
| `HstsWeakPolicyTests.test_confirmed_on_short_max_age(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `HstsWeakPolicyTests.test_header_without_max_age_is_confirmed(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `HstsWeakPolicyTests.test_absent_header_is_not_found_with_note(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `HstsWeakPolicyTests.test_strong_policy_is_not_found_with_isub_note(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `HstsWeakPolicyTests.test_unavailable_page_is_inconclusive(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `HstsWeakPolicyTests.test_http_input_is_error_without_request(self)` | 72 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_htaccess_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `HtaccessFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `HtaccessFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `HtaccessFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `HtaccessFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `HtaccessFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `HtaccessFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `HtaccessFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `HtaccessFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `HtaccessFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_html_comment_sensitive_marker_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `HtmlCommentSensitiveMarkerScanTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `HtmlCommentSensitiveMarkerScanTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `HtmlCommentSensitiveMarkerScanTests.test_confirmed_on_pattern_matches_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `HtmlCommentSensitiveMarkerScanTests.test_too_few_matches_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `HtmlCommentSensitiveMarkerScanTests.test_non_html_body_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `HtmlCommentSensitiveMarkerScanTests.test_status_matrix(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `HtmlCommentSensitiveMarkerScanTests.test_missing_url_is_error(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `HtmlCommentSensitiveMarkerScanTests.test_out_of_scope_url_is_error(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_htpasswd_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `HtpasswdFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `HtpasswdFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `HtpasswdFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `HtpasswdFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `HtpasswdFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `HtpasswdFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `HtpasswdFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `HtpasswdFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `HtpasswdFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_https_redirect_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, hdrs)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `HttpsRedirectMissingTests._finding(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `HttpsRedirectMissingTests._run(self, fake, url='http://example.test/')` | 37 | راجع التنفيذ والـcallers في الملف. |
| `HttpsRedirectMissingTests.test_confirmed_when_http_serves_without_upgrade(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `HttpsRedirectMissingTests.test_not_found_when_30x_to_https(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `HttpsRedirectMissingTests.test_30x_elsewhere_is_inconclusive(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `HttpsRedirectMissingTests.test_404_on_http_still_confirms_no_upgrade(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `HttpsRedirectMissingTests.test_500_and_429_are_inconclusive(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `HttpsRedirectMissingTests.test_https_input_is_error_without_request(self)` | 66 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_idea_workspace_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `IdeaWorkspaceFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `IdeaWorkspaceFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `IdeaWorkspaceFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `IdeaWorkspaceFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `IdeaWorkspaceFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `IdeaWorkspaceFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `IdeaWorkspaceFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `IdeaWorkspaceFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `IdeaWorkspaceFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_idor_reachability.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests._inputs(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests._run(self, fake, inputs=None)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_confirmed_when_both_resources_2xx(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_not_found_when_second_resource_forbidden(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_not_found_when_second_resource_forbidden.responder(url)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_not_found_when_second_resource_missing(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_not_found_when_second_resource_missing.responder(url)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_dead_baseline_is_inconclusive(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_dead_baseline_is_inconclusive.responder(url)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_second_5xx_is_inconclusive(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_second_5xx_is_inconclusive.responder(url)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_out_of_scope_url_b_is_error_without_requests(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `IdoorReachabilityTests.test_missing_urls_is_error(self)` | 92 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_iis_web_config_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `IisWebConfigExposureTests._finding(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `IisWebConfigExposureTests._run(self, fake, inputs=None)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `IisWebConfigExposureTests.test_confirmed_without_quoting_values(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `IisWebConfigExposureTests.test_200_without_structure_is_not_found(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `IisWebConfigExposureTests.test_404_and_403_are_not_found(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `IisWebConfigExposureTests.test_redirect_and_500_are_inconclusive(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `IisWebConfigExposureTests.test_missing_base_url_is_error(self)` | 66 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_insecure_form_action_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `InsecureFormActionScanTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `InsecureFormActionScanTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `InsecureFormActionScanTests.test_confirmed_on_pattern_matches_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `InsecureFormActionScanTests.test_too_few_matches_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `InsecureFormActionScanTests.test_non_html_body_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `InsecureFormActionScanTests.test_status_matrix(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `InsecureFormActionScanTests.test_missing_url_is_error(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `InsecureFormActionScanTests.test_out_of_scope_url_is_error(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_java_web_inf_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `JavaWebInfExposureTests._finding(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `JavaWebInfExposureTests._run(self, fake, inputs=None)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `JavaWebInfExposureTests.test_confirmed_without_quoting_descriptor_values(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `JavaWebInfExposureTests.test_200_without_structure_is_not_found(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `JavaWebInfExposureTests.test_404_and_403_are_not_found(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `JavaWebInfExposureTests.test_redirect_and_500_are_inconclusive(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `JavaWebInfExposureTests.test_missing_base_url_is_error(self)` | 68 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_jenkins_script.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `JenkinsScriptTests._run(self, http, inputs=None)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `JenkinsScriptTests.test_console_page_confirms_without_evaluation(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `JenkinsScriptTests.test_console_page_confirms_without_evaluation.http(method, url, **kwargs)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `JenkinsScriptTests.test_auth_enforced_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `JenkinsScriptTests.test_fallback_path_used_when_first_absent(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `JenkinsScriptTests.test_fallback_path_used_when_first_absent.http(method, url, **kwargs)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `JenkinsScriptTests.test_transport_failure_is_inconclusive(self)` | 50 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_jolokia_jmx_http_endpoint_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `JolokiaJmxHttpEndpointExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `JolokiaJmxHttpEndpointExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `JolokiaJmxHttpEndpointExposureTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `JolokiaJmxHttpEndpointExposureTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `JolokiaJmxHttpEndpointExposureTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `JolokiaJmxHttpEndpointExposureTests.test_html_fallback_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `JolokiaJmxHttpEndpointExposureTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `JolokiaJmxHttpEndpointExposureTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `JolokiaJmxHttpEndpointExposureTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_jsonp_endpoint.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `_callback_of(url)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests._finding(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests._inputs(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests._run(self, fake)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests.test_confirmed_when_canary_wrapped_in_js_response(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests.test_confirmed_when_canary_wrapped_in_js_response.responder(url)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests.test_reflection_in_non_js_type_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests.test_reflection_in_non_js_type_is_not_found.responder(url)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests.test_no_reflection_is_not_found(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests.test_unavailable_endpoint_is_inconclusive(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `JsonpEndpointTests.test_missing_url_is_error(self)` | 80 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_kibana_app_endpoint_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `KibanaAppEndpointReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `KibanaAppEndpointReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `KibanaAppEndpointReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `KibanaAppEndpointReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `KibanaAppEndpointReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `KibanaAppEndpointReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `KibanaAppEndpointReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `KibanaAppEndpointReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `KibanaAppEndpointReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_kubeconfig_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `KubeconfigFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `KubeconfigFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `KubeconfigFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `KubeconfigFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `KubeconfigFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `KubeconfigFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `KubeconfigFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `KubeconfigFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `KubeconfigFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_mercurial_hgrc_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `MercurialHgrcFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `MercurialHgrcFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `MercurialHgrcFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `MercurialHgrcFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `MercurialHgrcFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `MercurialHgrcFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `MercurialHgrcFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `MercurialHgrcFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `MercurialHgrcFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_methods_allow.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `MethodsAllowTests._run(self, http, inputs=None)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `MethodsAllowTests.test_allow_header_confirms_without_state_change(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `MethodsAllowTests.test_allow_header_confirms_without_state_change.http(method, url, **kwargs)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `MethodsAllowTests.test_405_with_allow_confirms(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `MethodsAllowTests.test_no_allow_header_is_not_found(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `MethodsAllowTests.test_transport_failure_is_inconclusive(self)` | 43 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_mixed_content_inclusion.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `MixedContentInclusionTests._finding(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `MixedContentInclusionTests._run(self, fake, url='https://example.test/shop')` | 43 | راجع التنفيذ والـcallers في الملف. |
| `MixedContentInclusionTests.test_confirmed_on_active_mixed_content(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `MixedContentInclusionTests.test_passive_only_is_not_found_with_note(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `MixedContentInclusionTests.test_clean_page_is_not_found(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `MixedContentInclusionTests.test_unavailable_page_is_inconclusive(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `MixedContentInclusionTests.test_http_input_is_error_without_request(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `MixedContentInclusionTests.test_missing_url_is_error(self)` | 73 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_mongo_express_ui_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `MongoExpressUiReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `MongoExpressUiReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `MongoExpressUiReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `MongoExpressUiReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `MongoExpressUiReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `MongoExpressUiReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `MongoExpressUiReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `MongoExpressUiReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `MongoExpressUiReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_mysql_mycnf_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `MysqlMycnfFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `MysqlMycnfFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `MysqlMycnfFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `MysqlMycnfFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `MysqlMycnfFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `MysqlMycnfFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `MysqlMycnfFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `MysqlMycnfFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `MysqlMycnfFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_netrc_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `NetrcFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `NetrcFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `NetrcFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `NetrcFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `NetrcFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `NetrcFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `NetrcFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `NetrcFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `NetrcFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_nginx_alias.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `NginxAliasTests._run(self, http, inputs=None)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `NginxAliasTests.test_stitched_index_confirms_with_marker_only(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `NginxAliasTests.test_stitched_index_confirms_with_marker_only.http(method, url, **kwargs)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `NginxAliasTests.test_refusal_status_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `NginxAliasTests.test_root_url_alias_rejected_as_error(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `NginxAliasTests.test_scope_refusal_before_request(self)` | 43 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_nginx_stub_status_anonymous_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusAnonymousAccessTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusAnonymousAccessTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusAnonymousAccessTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusAnonymousAccessTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusAnonymousAccessTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusAnonymousAccessTests.test_html_fallback_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusAnonymousAccessTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusAnonymousAccessTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `NginxStubStatusAnonymousAccessTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_npmrc_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `NpmrcFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `NpmrcFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `NpmrcFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `NpmrcFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `NpmrcFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `NpmrcFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `NpmrcFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `NpmrcFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `NpmrcFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_oauth_state.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `OauthStateTests._run(self, http, inputs=None)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `OauthStateTests.test_missing_state_confirms(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `OauthStateTests.test_missing_state_confirms.http(method, url, **kwargs)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `OauthStateTests.test_state_present_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `OauthStateTests.test_inline_render_is_not_found(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `OauthStateTests.test_transport_failure_is_inconclusive(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_original_url_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `OriginalUrlBypassTests._finding(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests._run(self, http, inputs=None)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_first_variant_confirms_and_stops(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_first_variant_confirms_and_stops.http(method, url, headers=None, **kwargs)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_second_variant_confirms(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_second_variant_confirms.http(method, url, headers=None, **kwargs)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_no_variant_lifts_the_refusal(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_no_variant_lifts_the_refusal.http(method, url, headers=None, **kwargs)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_open_baseline_has_nothing_to_bypass(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_open_baseline_has_nothing_to_bypass.http(method, url, headers=None, **kwargs)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_transport_failure_is_inconclusive(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_transport_failure_is_inconclusive.http(method, url, headers=None, **kwargs)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_out_of_scope_refuses(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `OriginalUrlBypassTests.test_out_of_scope_refuses.http(method, url, headers=None, **kwargs)` | 85 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_package_manifest_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `PackageManifestExposureTests._finding(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `PackageManifestExposureTests._run(self, fake, inputs=None)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `PackageManifestExposureTests.test_confirmed_without_quoting_entries(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `PackageManifestExposureTests.test_200_without_manifest_structure_is_not_found(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `PackageManifestExposureTests.test_404_and_403_are_not_found(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `PackageManifestExposureTests.test_redirect_and_500_are_inconclusive(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `PackageManifestExposureTests.test_missing_base_url_is_error(self)` | 67 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_password_autocomplete_attribute_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `PasswordAutocompleteAttributeScanTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PasswordAutocompleteAttributeScanTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `PasswordAutocompleteAttributeScanTests.test_confirmed_on_pattern_matches_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `PasswordAutocompleteAttributeScanTests.test_too_few_matches_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `PasswordAutocompleteAttributeScanTests.test_non_html_body_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `PasswordAutocompleteAttributeScanTests.test_status_matrix(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `PasswordAutocompleteAttributeScanTests.test_missing_url_is_error(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `PasswordAutocompleteAttributeScanTests.test_out_of_scope_url_is_error(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_php_fpm_status_page_anonymous_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `PhpFpmStatusPageAnonymousAccessTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PhpFpmStatusPageAnonymousAccessTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `PhpFpmStatusPageAnonymousAccessTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `PhpFpmStatusPageAnonymousAccessTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `PhpFpmStatusPageAnonymousAccessTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `PhpFpmStatusPageAnonymousAccessTests.test_html_fallback_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `PhpFpmStatusPageAnonymousAccessTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `PhpFpmStatusPageAnonymousAccessTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `PhpFpmStatusPageAnonymousAccessTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_phpinfo.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PhpinfoTests._run(self, http, inputs=None)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoTests.test_version_line_confirms_and_secret_not_quoted(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoTests.test_version_line_confirms_and_secret_not_quoted.http(method, url, **kwargs)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoTests.test_absent_script_is_not_found(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoTests.test_absent_script_is_not_found.http(method, url, **kwargs)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoTests.test_secondary_path_used_when_first_absent(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoTests.test_secondary_path_used_when_first_absent.http(method, url, **kwargs)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoTests.test_scope_refusal_before_request(self)` | 52 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_phpinfo_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoExposureTests._finding(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoExposureTests._run(self, fake, inputs=None)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoExposureTests.test_confirmed_without_quoting_configuration(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoExposureTests.test_200_without_markers_is_not_found(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoExposureTests.test_404_and_403_are_not_found(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoExposureTests.test_redirect_and_500_are_inconclusive(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `PhpinfoExposureTests.test_missing_base_url_is_error(self)` | 68 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_phpmyadmin_login_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `PhpmyadminLoginReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PhpmyadminLoginReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `PhpmyadminLoginReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `PhpmyadminLoginReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `PhpmyadminLoginReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `PhpmyadminLoginReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `PhpmyadminLoginReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `PhpmyadminLoginReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `PhpmyadminLoginReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_plesk_login_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `PleskLoginReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PleskLoginReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `PleskLoginReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `PleskLoginReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `PleskLoginReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `PleskLoginReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `PleskLoginReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `PleskLoginReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `PleskLoginReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_pma_config_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `PmaConfigFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PmaConfigFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `PmaConfigFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `PmaConfigFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `PmaConfigFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `PmaConfigFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `PmaConfigFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `PmaConfigFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `PmaConfigFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_pprof.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PprofTests._run(self, http, inputs=None)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `PprofTests.test_index_confirms_and_profiles_never_fetched(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `PprofTests.test_index_confirms_and_profiles_never_fetched.http(method, url, **kwargs)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `PprofTests.test_auth_enforced_is_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `PprofTests.test_wrong_body_is_not_found(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `PprofTests.test_transport_failure_is_inconclusive(self)` | 44 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_private_ip_disclosure_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `PrivateIpDisclosureScanTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PrivateIpDisclosureScanTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `PrivateIpDisclosureScanTests.test_confirmed_on_pattern_matches_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `PrivateIpDisclosureScanTests.test_too_few_matches_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `PrivateIpDisclosureScanTests.test_non_html_body_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `PrivateIpDisclosureScanTests.test_status_matrix(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `PrivateIpDisclosureScanTests.test_missing_url_is_error(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `PrivateIpDisclosureScanTests.test_out_of_scope_url_is_error(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_prometheus.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PrometheusTests._run(self, http, inputs=None)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusTests.test_family_names_confirms_values_not_quoted(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusTests.test_family_names_confirms_values_not_quoted.http(method, url, **kwargs)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusTests.test_absent_endpoint_is_not_found(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusTests.test_scope_refusal_before_request(self)` | 41 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_prometheus_metrics_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body, hdrs=None)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusMetricsExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusMetricsExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusMetricsExposureTests.test_confirmed_on_exposition_format_without_values(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusMetricsExposureTests.test_200_without_structure_is_not_found(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusMetricsExposureTests.test_404_and_403_are_not_found(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusMetricsExposureTests.test_redirect_and_500_are_inconclusive(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `PrometheusMetricsExposureTests.test_missing_base_url_is_error(self)` | 71 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_rabbitmq.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `RabbitmqTests.setUp(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `RabbitmqTests._run(self, http, inputs=None)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `RabbitmqTests.test_overview_marker_confirms_and_no_queue_quoted(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `RabbitmqTests.test_overview_marker_confirms_and_no_queue_quoted.http(method, url, **kwargs)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `RabbitmqTests.test_auth_enforced_is_not_found(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `RabbitmqTests.test_wrong_body_is_not_found(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `RabbitmqTests.test_transport_failure_is_inconclusive(self)` | 48 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_reverse_tabnabbing_link_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ReverseTabnabbingLinkScanTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `ReverseTabnabbingLinkScanTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ReverseTabnabbingLinkScanTests.test_confirmed_on_pattern_matches_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `ReverseTabnabbingLinkScanTests.test_too_few_matches_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `ReverseTabnabbingLinkScanTests.test_non_html_body_is_not_found(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `ReverseTabnabbingLinkScanTests.test_status_matrix(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `ReverseTabnabbingLinkScanTests.test_missing_url_is_error(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `ReverseTabnabbingLinkScanTests.test_out_of_scope_url_is_error(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_rfd.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `RfdTests._run(self, http, inputs=None)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `RfdTests.test_reflected_json_confirms_without_injection(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `RfdTests.test_reflected_json_confirms_without_injection.http(method, url, **kwargs)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `RfdTests.test_no_reflection_is_not_found(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `RfdTests.test_non_download_media_type_is_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `RfdTests.test_scope_refusal_before_request(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_robots_txt_disallow.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `RobotsTxtDisallowTests._finding(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `RobotsTxtDisallowTests._run(self, fake, inputs=None)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `RobotsTxtDisallowTests.test_confirmed_on_sensitive_disallow_entries(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `RobotsTxtDisallowTests.test_clean_robots_is_not_found(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `RobotsTxtDisallowTests.test_404_is_not_found(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `RobotsTxtDisallowTests.test_redirect_and_500_are_inconclusive(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `RobotsTxtDisallowTests.test_missing_base_url_is_error(self)` | 66 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_s3_listing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `S3ListingTests.setUp(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingTests._run(self, http, inputs=None)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingTests.test_list_bucket_result_confirms_count_only(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingTests.test_list_bucket_result_confirms_count_only.http(method, url, **kwargs)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingTests.test_anonymous_refusal_is_not_found(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingTests.test_missing_root_marker_is_not_found(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `S3ListingTests.test_transport_failure_is_inconclusive(self)` | 49 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_security_headers_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, hdrs)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `SecurityHeadersMissingTests._finding(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `SecurityHeadersMissingTests._run(self, fake, url='http://example.test/')` | 45 | راجع التنفيذ والـcallers في الملف. |
| `SecurityHeadersMissingTests.test_confirmed_when_two_headers_missing(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `SecurityHeadersMissingTests.test_not_found_when_all_present_https(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `SecurityHeadersMissingTests.test_single_gap_is_inconclusive(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `SecurityHeadersMissingTests.test_hsts_only_counted_on_https(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `SecurityHeadersMissingTests.test_frame_ancestors_in_csp_satisfies_frame_check(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `SecurityHeadersMissingTests.test_error_pages_are_inconclusive(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `SecurityHeadersMissingTests.test_missing_url_is_error(self)` | 87 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_server_banner.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ServerBannerTests._run(self, http, inputs=None)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerTests.test_version_token_confirms(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerTests.test_version_token_confirms.http(method, url, **kwargs)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerTests.test_generic_banner_is_not_found(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerTests.test_absent_header_is_not_found(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerTests.test_transport_failure_is_inconclusive(self)` | 39 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_server_banner_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, hdrs, fail=False)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests._finding(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests._run(self, fake)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests.test_confirmed_on_versioned_server_header(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests.test_confirmed_on_x_powered_by(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests.test_unversioned_banner_is_not_found(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests.test_no_banners_is_not_found(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `ServerBannerDisclosureTests.test_transport_failure_is_inconclusive(self)` | 63 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_server_status_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `ServerStatusExposureTests._finding(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `ServerStatusExposureTests._run(self, fake, inputs=None)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `ServerStatusExposureTests.test_confirmed_without_quoting_worker_rows(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `ServerStatusExposureTests.test_200_without_structure_is_not_found(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `ServerStatusExposureTests.test_403_and_404_are_not_found(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `ServerStatusExposureTests.test_redirect_and_500_are_inconclusive(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `ServerStatusExposureTests.test_missing_base_url_is_error(self)` | 68 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_solr_admin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SolrAdminTests.setUp(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `SolrAdminTests._run(self, http, inputs=None)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `SolrAdminTests.test_admin_ui_confirms_without_core_data(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `SolrAdminTests.test_admin_ui_confirms_without_core_data.http(method, url, **kwargs)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `SolrAdminTests.test_auth_enforced_is_not_found(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `SolrAdminTests.test_fallback_admin_path_used(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `SolrAdminTests.test_fallback_admin_path_used.http(method, url, **kwargs)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `SolrAdminTests.test_transport_failure_is_inconclusive(self)` | 56 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_sonarqube_login_page_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `SonarqubeLoginPageReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `SonarqubeLoginPageReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `SonarqubeLoginPageReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `SonarqubeLoginPageReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `SonarqubeLoginPageReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `SonarqubeLoginPageReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `SonarqubeLoginPageReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `SonarqubeLoginPageReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `SonarqubeLoginPageReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_source_map_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `SourceMapExposureTests._finding(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `SourceMapExposureTests._run(self, fake)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `SourceMapExposureTests.test_confirmed_on_full_structure_without_quoting_sources(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `SourceMapExposureTests.test_200_without_structure_is_not_found(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `SourceMapExposureTests.test_404_and_403_are_not_found(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `SourceMapExposureTests.test_redirect_and_500_are_inconclusive(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `SourceMapExposureTests.test_missing_url_is_error(self)` | 64 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_sri_missing.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `SriMissingTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `SriMissingTests._run(self, fake)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `SriMissingTests.test_confirmed_when_external_asset_lacks_integrity(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `SriMissingTests.test_integrity_present_is_not_found(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `SriMissingTests.test_same_origin_only_is_not_found(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `SriMissingTests.test_unavailable_page_is_inconclusive(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `SriMissingTests.test_missing_url_is_error(self)` | 68 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_svn_entries_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `SvnEntriesFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_svn_wc_db_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `SvnWcDbExposureTests._finding(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `SvnWcDbExposureTests._run(self, fake, inputs=None)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `SvnWcDbExposureTests.test_confirmed_on_sqlite_magic_without_content_read(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `SvnWcDbExposureTests.test_200_without_magic_is_not_found(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `SvnWcDbExposureTests.test_404_and_403_are_not_found(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `SvnWcDbExposureTests.test_redirect_and_500_are_inconclusive(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `SvnWcDbExposureTests.test_missing_base_url_is_error(self)` | 67 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_swagger.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SwaggerTests._run(self, http, inputs=None)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `SwaggerTests.test_ui_marker_confirms_with_no_param_appended(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `SwaggerTests.test_ui_marker_confirms_with_no_param_appended.http(method, url, **kwargs)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `SwaggerTests.test_auth_refusal_is_not_found(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `SwaggerTests.test_no_marker_after_fallback_is_not_found(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `SwaggerTests.test_no_marker_after_fallback_is_not_found.http(method, url, **kwargs)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `SwaggerTests.test_scope_refusal_before_request(self)` | 50 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_takeover.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TakeoverTests.setUp(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests._finding(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests._run(self, http, inputs=None)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_provider_marker_with_404_confirms(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_provider_marker_with_404_confirms.http(method, url, **kwargs)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_live_site_is_not_found(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_live_site_is_not_found.http(method, url, **kwargs)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_transport_failure_is_inconclusive(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_transport_failure_is_inconclusive.http(method, url, **kwargs)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_missing_cname_errors_without_requests(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_missing_cname_errors_without_requests.http(method, url, **kwargs)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_out_of_scope_canonical_refuses(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `TakeoverTests.test_out_of_scope_canonical_refuses.http(method, url, **kwargs)` | 77 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_terraform_state_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `TerraformStateFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `TerraformStateFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `TerraformStateFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `TerraformStateFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `TerraformStateFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `TerraformStateFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `TerraformStateFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `TerraformStateFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `TerraformStateFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_tomcat_manager.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TomcatManagerTests._run(self, http, inputs=None)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `TomcatManagerTests.test_manager_page_confirms_without_actions(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `TomcatManagerTests.test_manager_page_confirms_without_actions.http(method, url, **kwargs)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TomcatManagerTests.test_auth_challenge_is_not_found_after_first_path(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `TomcatManagerTests.test_auth_challenge_is_not_found_after_first_path.http(method, url, **kwargs)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `TomcatManagerTests.test_absent_paths_bounded_to_two_requests(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `TomcatManagerTests.test_absent_paths_bounded_to_two_requests.http(method, url, **kwargs)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `TomcatManagerTests.test_transport_failure_is_inconclusive(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `TomcatManagerTests.test_transport_failure_is_inconclusive.http(method, url, **kwargs)` | 54 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_unauth_protected.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `UnauthProtectedTests._finding(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests._run(self, http, inputs=None)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_anonymous_200_with_content_confirms(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_anonymous_200_with_content_confirms.http(method, url, **kwargs)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_403_guard_is_not_found(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_403_guard_is_not_found.http(method, url, **kwargs)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_login_redirect_is_not_found(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_login_redirect_is_not_found.http(method, url, **kwargs)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_login_form_is_not_found(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_login_form_is_not_found.http(method, url, **kwargs)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_404_shape_is_inconclusive(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_404_shape_is_inconclusive.http(method, url, **kwargs)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_transport_failure_is_inconclusive(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_transport_failure_is_inconclusive.http(method, url, **kwargs)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_out_of_scope_refuses(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `UnauthProtectedTests.test_out_of_scope_refuses.http(method, url, **kwargs)` | 75 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_user_enum_reset.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `UserEnumResetTests._finding(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests._run(self, http, inputs=None)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_distinct_wording_confirms(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_distinct_wording_confirms.http(method, url, body=None, **kwargs)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_identical_wording_is_not_found(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_identical_wording_is_not_found.http(method, url, body=None, **kwargs)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_rate_limit_wording_is_not_found_not_error(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_rate_limit_wording_is_not_found_not_error.http(method, url, body=None, **kwargs)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_empty_body_still_compares(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_empty_body_still_compares.http(method, url, body=None, **kwargs)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_transport_failure_is_inconclusive(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_transport_failure_is_inconclusive.http(method, url, body=None, **kwargs)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_missing_credentials_error(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_missing_credentials_error.http(method, url, body=None, **kwargs)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_out_of_scope_refuses(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `UserEnumResetTests.test_out_of_scope_refuses.http(method, url, body=None, **kwargs)` | 86 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_username_enumeration.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests._inputs(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests._run(self, fake)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests._user_of(self, url)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests.test_confirmed_when_errors_differ_after_normalization(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests.test_confirmed_when_errors_differ_after_normalization.responder(url)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests.test_not_found_when_errors_identical(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests.test_username_and_token_differences_normalize_away(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests.test_username_and_token_differences_normalize_away.responder(url)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests.test_unavailable_endpoint_is_inconclusive(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests.test_same_username_is_error(self)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `UsernameEnumerationTests.test_missing_params_is_error(self)` | 95 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_verbose_error_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, code, body)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `VerboseErrorDisclosureTests._finding(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `VerboseErrorDisclosureTests._run(self, fake)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `VerboseErrorDisclosureTests.test_confirmed_on_traceback_without_leaking_source(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `VerboseErrorDisclosureTests.test_marker_matching_is_case_insensitive(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `VerboseErrorDisclosureTests.test_clean_200_is_not_found(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `VerboseErrorDisclosureTests.test_500_without_marker_is_inconclusive(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `VerboseErrorDisclosureTests.test_429_is_inconclusive(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `VerboseErrorDisclosureTests.test_missing_url_is_error(self)` | 76 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_vscode_sftp_file_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `VscodeSftpFileExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `VscodeSftpFileExposureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `VscodeSftpFileExposureTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `VscodeSftpFileExposureTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `VscodeSftpFileExposureTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `VscodeSftpFileExposureTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `VscodeSftpFileExposureTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `VscodeSftpFileExposureTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `VscodeSftpFileExposureTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_weblogic_admin_console_reachable.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `WeblogicAdminConsoleReachableTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `WeblogicAdminConsoleReachableTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `WeblogicAdminConsoleReachableTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `WeblogicAdminConsoleReachableTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `WeblogicAdminConsoleReachableTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `WeblogicAdminConsoleReachableTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `WeblogicAdminConsoleReachableTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `WeblogicAdminConsoleReachableTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `WeblogicAdminConsoleReachableTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_wordpress_readme_version_disclosure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `WordpressReadmeVersionDisclosureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `WordpressReadmeVersionDisclosureTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `WordpressReadmeVersionDisclosureTests.test_confirmed_on_markers_and_single_request(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `WordpressReadmeVersionDisclosureTests.test_no_response_data_in_evidence(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `WordpressReadmeVersionDisclosureTests.test_markerless_200_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `WordpressReadmeVersionDisclosureTests.test_plain_html_without_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `WordpressReadmeVersionDisclosureTests.test_status_matrix(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `WordpressReadmeVersionDisclosureTests.test_missing_base_url_is_error(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `WordpressReadmeVersionDisclosureTests.test_out_of_scope_url_is_error(self)` | 89 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_wordpress_rest_users_exposure.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `WordpressRestUsersExposureTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `WordpressRestUsersExposureTests._run(self, fake, inputs=None)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `WordpressRestUsersExposureTests.test_confirmed_on_user_objects_and_identities_never_leak(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `WordpressRestUsersExposureTests.test_html_fallback_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `WordpressRestUsersExposureTests.test_array_without_slug_fields_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `WordpressRestUsersExposureTests.test_empty_array_is_not_found(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `WordpressRestUsersExposureTests.test_status_matrix(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `WordpressRestUsersExposureTests.test_missing_base_url_is_error(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `WordpressRestUsersExposureTests.test_out_of_scope_url_is_error(self)` | 96 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_wp_config_source_served_check.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `WpConfigSourceServedCheckTests._finding(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `WpConfigSourceServedCheckTests._run(self, fake, inputs=None)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `WpConfigSourceServedCheckTests.test_confirmed_on_markers_and_bounded_requests(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `WpConfigSourceServedCheckTests.test_sensitive_values_never_leak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `WpConfigSourceServedCheckTests.test_soft_404_html_is_not_found(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `WpConfigSourceServedCheckTests.test_partial_markers_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `WpConfigSourceServedCheckTests.test_status_matrix(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `WpConfigSourceServedCheckTests.test_missing_base_url_is_error(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `WpConfigSourceServedCheckTests.test_out_of_scope_url_is_error(self)` | 88 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_xff_bypass.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `XFFBypassTests._finding(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests._run(self, http, inputs=None)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_403_baseline_flips_to_200_under_claim(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_403_baseline_flips_to_200_under_claim.http(method, url, headers=None, **kwargs)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_claim_refused_everywhere_is_not_found(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_claim_refused_everywhere_is_not_found.http(method, url, headers=None, **kwargs)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_open_baseline_has_nothing_to_bypass(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_open_baseline_has_nothing_to_bypass.http(method, url, headers=None, **kwargs)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_transport_failure_is_inconclusive(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_transport_failure_is_inconclusive.http(method, url, headers=None, **kwargs)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_out_of_scope_refuses(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `XFFBypassTests.test_out_of_scope_refuses.http(method, url, headers=None, **kwargs)` | 67 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_xmlrpc_endpoint_enabled.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `XmlrpcEndpointEnabledTests._finding(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `XmlrpcEndpointEnabledTests._run(self, fake, inputs=None)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `XmlrpcEndpointEnabledTests._listing(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `XmlrpcEndpointEnabledTests.test_confirmed_on_method_response_and_single_post(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `XmlrpcEndpointEnabledTests.test_html_fallback_is_not_found(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `XmlrpcEndpointEnabledTests.test_fault_response_is_not_found(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `XmlrpcEndpointEnabledTests.test_status_matrix(self)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `XmlrpcEndpointEnabledTests.test_missing_base_url_is_error(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `XmlrpcEndpointEnabledTests.test_out_of_scope_url_is_error(self)` | 102 | راجع التنفيذ والـcallers في الملف. |

## tests/test_pilot_opencode_xpath_injection.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Fake.__init__(self, responder)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `_Fake.__call__(self, method, url, **kwargs)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_value_of(url)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `XPathInjectionTests._finding(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `XPathInjectionTests._inputs(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `XPathInjectionTests._run(self, fake)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `XPathInjectionTests.test_confirmed_when_quote_elicits_xpath_error_only(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `XPathInjectionTests.test_confirmed_when_quote_elicits_xpath_error_only.responder(url)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `XPathInjectionTests.test_not_found_when_neither_response_signs(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `XPathInjectionTests.test_baseline_already_erroring_is_inconclusive(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `XPathInjectionTests.test_rate_limit_is_inconclusive(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `XPathInjectionTests.test_missing_param_is_error(self)` | 80 | راجع التنفيذ والـcallers في الملف. |

## tests/test_playbook_category_enum.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_yaml_on_disk()` | 34 | راجع التنفيذ والـcallers في الملف. |
| `LibraryLoadsTest.test_no_yaml_file_is_skipped(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `LibraryLoadsTest.test_cors_drafts_load_as_config(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `LibraryLoadsTest.test_cors_is_still_not_a_wstg_category(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `LibraryLoadsTest.test_unknown_category_still_rejected(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `CategoryIsALabelTest.test_category_does_not_change_playbook_evidence(self)` | 72 | راجع التنفيذ والـcallers في الملف. |

## tests/test_policy_suite.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PolicyTests.inputs(self, url, branches=None)` | 10 | راجع التنفيذ والـcallers في الملف. |
| `PolicyTests.run_suite(self, inputs)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `PolicyTests.test_every_branch_vulnerable_and_secure_with_cleanup(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `PolicyTests.test_wildcard_credentials_not_browser_readable(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `PolicyTests.test_policy_intersection_report_only_nonce_and_duplicate_directives(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `PolicyTests.test_confirmation_scope_disposable_and_invalid_branch_refuse(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `PolicyTests.test_cleanup_failure_does_not_claim_complete(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `PolicyTests.test_cleanup_failure_does_not_claim_complete.request(method, *args, **kwargs)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `PolicyTests.test_oast_optin_only_adds_callback_request_not_signature_proof(self)` | 75 | راجع التنفيذ والـcallers في الملف. |

## tests/test_port_aware_collectors.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PortAwareTechTest.setUp(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_httpx_targets_keep_the_port_and_use_gateway(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_httpx_targets_keep_the_port_and_use_gateway.fake_run(cmd, timeout=0)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_prefers_the_project_origin(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_prefers_the_project_origin.Response.read(self, size)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_prefers_the_project_origin.Response.__enter__(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_prefers_the_project_origin.Response.__exit__(self, *args)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_prefers_the_project_origin.fake_open(request, timeout=0)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_keeps_scheme_probing_without_a_base(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_keeps_scheme_probing_without_a_base.Response.read(self, size)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_keeps_scheme_probing_without_a_base.Response.__enter__(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_keeps_scheme_probing_without_a_base.Response.__exit__(self, *args)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_keeps_scheme_probing_without_a_base.fake_open(request, timeout=0)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_does_not_fall_back_to_ports_80_or_443(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareTechTest.test_probe_does_not_fall_back_to_ports_80_or_443.fake_open(request, timeout=0)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareJsTest.setUp(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareJsTest.test_base_for_uses_the_recorded_origin_without_probing(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareJsTest.test_katana_command_carries_proxy_and_disable_redirects(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `PortAwareJsTest.test_katana_command_carries_proxy_and_disable_redirects.fake_run(cmd, timeout=0)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `_FixtureServer.__init__(self, body: str)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `_FixtureServer.__init__.Handler.do_GET(self)` | 174 | راجع التنفيذ والـcallers في الملف. |
| `_FixtureServer.__init__.Handler.log_message(self, *args)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `_FixtureServer.close(self)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.setUp(self)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest._project(self, port)` | 208 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_httpx_targets_keep_the_project_port(self)` | 218 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_httpx_targets_keep_the_project_port.fake_run(cmd, timeout=0)` | 221 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_scope_accepts_bare_host_for_declared_origin(self)` | 238 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_urlopen_uses_declared_origin_for_default_port(self)` | 244 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_live_hosts_keeps_root_host_under_url_scope(self)` | 253 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_live_hosts_keeps_root_host_under_url_scope.fake_via(hosts, workdir, proxy=None, base_url='')` | 257 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_tech_probes_the_project_port(self)` | 269 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_httpx_empty_output_is_not_a_done_scan(self)` | 278 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_python_fallback_uses_the_project_port(self)` | 286 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_python_fallback_uses_the_project_port.fake_fetch(url)` | 289 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_python_fallback_does_not_probe_default_ports(self)` | 299 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_python_fallback_does_not_probe_default_ports.fake_fetch(url)` | 302 | راجع التنفيذ والـcallers في الملف. |
| `RunUsesProjectOriginTest.test_js_analysis_seeds_the_project_port(self)` | 312 | راجع التنفيذ والـcallers في الملف. |
| `HttpxProfileTest.profile_cmd(self, proxy='http://127.0.0.1:9000', drop=())` | 324 | راجع التنفيذ والـcallers في الملف. |
| `HttpxProfileTest.test_acceptance_and_loopback_gateway_admit_the_bounded_command(self)` | 332 | راجع التنفيذ والـcallers في الملف. |
| `HttpxProfileTest.test_without_acceptance_the_transport_still_admits(self)` | 336 | راجع التنفيذ والـcallers في الملف. |
| `HttpxProfileTest.test_non_loopback_proxy_is_not_a_metered_transport(self)` | 341 | راجع التنفيذ والـcallers في الملف. |
| `HttpxProfileTest.test_missing_transport_or_tech_flag_is_blocked(self)` | 348 | راجع التنفيذ والـcallers في الملف. |

## tests/test_port_target_scope.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ParseTargetTests.test_url_with_port_keeps_it_for_the_scope_line(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ParseTargetTests.test_host_port_defaults_to_http(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `ParseTargetTests.test_url_without_port_keeps_the_path_as_a_seed(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `ParseTargetTests.test_bare_domain_is_unchanged(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ParseTargetTests.test_https_port_keeps_its_scheme(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `ProjectScopeTests.setUp(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `ProjectScopeTests.test_port_lands_in_the_scope_file_and_in_the_seeds(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `ProjectScopeTests.test_session_host_with_port_is_an_authority_not_ipv6(self)` | 70 | A session is bound to host:port; seed_urls must not bracket it. |
| `ProjectScopeTests.test_root_target_stays_a_bare_host(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `ProjectScopeTests.test_a_target_without_a_port_writes_the_bare_host(self)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `ProjectScopeTests.test_same_project_can_be_reopened_with_the_port_url(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `ProjectScopeTests.test_the_recorded_origin_is_stored_as_base_url(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `ProjectScopeTests.test_a_target_without_a_port_records_no_base_url(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `ProjectScopeTests.test_a_context_path_becomes_a_crawl_seed_not_a_scope_narrowing(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `DiscoveryVersusAuthorizationTests.test_the_bare_host_is_a_discovery_candidate(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `DiscoveryVersusAuthorizationTests.test_a_full_url_on_the_port_is_authorized(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `DiscoveryVersusAuthorizationTests.test_the_default_port_url_is_still_refused(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `DiscoveryVersusAuthorizationTests.test_a_bare_host_is_not_an_authorization(self)` | 135 | راجع التنفيذ والـcallers في الملف. |
| `ParamDiscoveryBaseTests.setUp(self)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `ParamDiscoveryBaseTests.test_the_recorded_port_is_used_and_no_scheme_is_guessed(self)` | 150 | راجع التنفيذ والـcallers في الملف. |

## tests/test_post_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PostProbeTest.setUp(self)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `PostProbeTest.test_no_allowlist_means_no_request(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `PostProbeTest.test_allowlisted_form_is_posted_once_with_marker(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `PostProbeTest.test_allowlisted_form_is_posted_once_with_marker.fake(url, data, cookie)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `PostProbeTest.test_unlisted_action_is_not_posted(self)` | 53 | راجع التنفيذ والـcallers في الملف. |

## tests/test_price_stored_header.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_total(value: str)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__init__(self, handler, host='example.test')` | 33 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__enter__(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__enter__.fake_http(method, url, **kw)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `_Patched.__exit__(self, *exc)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest._run(self, handler=None)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest._run.default(method, url, kw)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_a_server_total_that_follows_the_client_price_confirms(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_the_original_price_is_kept_for_the_baseline_post(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_an_ignored_price_field_is_not_found(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_an_ignored_price_field_is_not_found.handler(method, url, kw)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_a_page_without_the_two_fields_is_inconclusive(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_a_page_without_the_two_fields_is_inconclusive.handler(method, url, kw)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_a_cross_service_action_is_refused_before_any_post(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_a_cross_service_action_is_refused_before_any_post.handler(method, url, kw)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_a_login_gate_is_inconclusive(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `PriceTamperAcceptedTest.test_a_login_gate_is_inconclusive.handler(method, url, kw)` | 124 | راجع التنفيذ والـcallers في الملف. |
| `StoredHeaderMarkupTest._run(self, stored: bool)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `StoredHeaderMarkupTest._run.handler(method, url, kw)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `StoredHeaderMarkupTest.test_the_marker_reappearing_on_a_normal_fresh_get_confirms(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `StoredHeaderMarkupTest.test_a_fresh_get_without_the_marker_is_not_proof_of_storage(self)` | 160 | راجع التنفيذ والـcallers في الملف. |
| `StoredHeaderMarkupTest.test_a_credential_header_is_refused_before_any_request(self)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `StoredMarkupReadUrlTest.test_the_consuming_page_is_read_after_the_post(self)` | 176 | راجع التنفيذ والـcallers في الملف. |
| `StoredMarkupReadUrlTest.test_the_consuming_page_is_read_after_the_post.handler(method, url, kw)` | 186 | راجع التنفيذ والـcallers في الملف. |
| `AutoChecksMappingOverrideTest.test_an_explicit_mapping_input_reaches_run_check(self)` | 211 | راجع التنفيذ والـcallers في الملف. |
| `AutoChecksMappingOverrideTest.test_an_explicit_mapping_input_reaches_run_check.fake_run_check(project, match_id, playbook_id, finding, inputs, approved_by, session='')` | 216 | راجع التنفيذ والـcallers في الملف. |

## tests/test_prioritization.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `PriorityTests.setUp(self)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.choices(self, **changes)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.alert(self, project='fixture')` | 26 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.test_pinned_ssvc_table_known_rows_unknown_and_context(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.test_kev_epss_do_not_confirm_inapplicable_cve(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.test_stale_missing_dates_failure_and_source_versions(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.test_feed_sync_metadata_records_public_identifiers_only(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.test_graph_cycle_unknown_confidence_outscope_and_hard_caps(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.test_graph_cycle_unknown_confidence_outscope_and_hard_caps.edge(left, right, evidence)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.test_review_project_isolation_and_web_no_network(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `PriorityTests.test_review_is_append_only_and_changed_fingerprint_requires_fresh_context(self)` | 125 | راجع التنفيذ والـcallers في الملف. |

## tests/test_probe_capabilities.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Handler.log_message(self, *args)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_Handler._reply(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ProbeTests.setUpClass(cls)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `ProbeTests.tearDownClass(cls)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `ProbeTests.test_custom_headers_and_delete(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `ProbeTests.test_blocked_header_is_refused(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `ProbeTests.test_large_and_base64_bodies(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `ProbeTests.test_concurrent_burst(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `ProbeTests.test_permit_refusal_is_reported_per_slot(self)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `WsTests.test_socketio_frames(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `WsTests.test_bad_messages(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `ZipTests.test_stored_zip_preserves_traversal_name_and_crc(self)` | 112 | راجع التنفيذ والـcallers في الملف. |

## tests/test_project_index_row.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ProjectIndexRowTests.setUp(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `ProjectIndexRowTests.tearDown(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `ProjectIndexRowTests.test_an_empty_project_reports_zeros_and_no_scan(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `ProjectIndexRowTests.test_the_newest_scan_is_the_one_shown(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `WalOncePerFileTests.setUp(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `WalOncePerFileTests.tearDown(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `WalOncePerFileTests.test_the_pragma_is_asserted_once_per_file(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `WalOncePerFileTests.test_a_failure_is_retried_by_the_next_connection(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `WalOncePerFileTests.test_each_file_is_attempted_on_its_own(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `ProjectSummariesTests.setUp(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `ProjectSummariesTests.tearDown(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `ProjectSummariesTests.test_the_index_opens_one_connection_per_project(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `ProjectSummariesTests.test_the_index_opens_one_connection_per_project.counting(path)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `ProjectSummariesTests.test_an_unreadable_project_is_skipped_not_fatal(self)` | 107 | راجع التنفيذ والـcallers في الملف. |

## tests/test_project_settings.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `SettingsTest.setUp(self)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `SettingsTest.tearDown(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `SettingsTest.test_roundtrip_list(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `SettingsTest.test_corrupt_file_reads_as_empty(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `SettingsTest.test_env_still_wins_for_one_off_runs(self)` | 35 | راجع التنفيذ والـcallers في الملف. |

## tests/test_quote_error_signal.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_error(code, body=b'')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.setUp(self)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.tearDown(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_500_returns_status_and_body(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_clean_200_keeps_the_real_status(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_the_probe_carries_the_quote(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_500_is_a_signal(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_sql_error_text_is_a_signal(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_a_clean_page_is_not_a_signal(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_a_400_rejection_is_not_a_signal(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_a_same_host_redirect_is_followed_to_the_real_answer(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_a_redirect_that_drops_the_port_is_the_same_host(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_a_cross_host_redirect_is_not_followed(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `QuoteProbeTests.test_hidden_get_field_is_a_quote_target(self)` | 106 | `category` is `<input type=hidden>` on ginandjuice.shop and is the |
| `QuoteProbeTests.test_post_form_fields_are_not_quote_targets(self)` | 128 | A quote probe is a GET; testing a POST body is the check's job, |
| `QuoteProbeTests.test_the_probe_uses_the_form_action(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `QuoteMeasureTests.setUp(self)` | 149 | راجع التنفيذ والـcallers في الملف. |
| `QuoteMeasureTests.tearDown(self)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `QuoteMeasureTests.test_a_500_is_a_hard_signal(self)` | 162 | راجع التنفيذ والـcallers في الملف. |
| `QuoteMeasureTests.test_a_400_is_a_rejection_not_a_signal(self)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `QuoteMeasureTests.test_the_same_parameter_is_measured_once(self)` | 176 | راجع التنفيذ والـcallers في الملف. |
| `QuoteMeasureTests.test_a_post_field_is_never_probed(self)` | 187 | راجع التنفيذ والـcallers في الملف. |
| `QuoteMeasureTests.test_the_label_quotes_the_status_it_saw(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `QuoteMeasureTests.test_a_clean_probe_is_labelled_type_based(self)` | 202 | راجع التنفيذ والـcallers في الملف. |

## tests/test_quote_reject_gate.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_http_error(code)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.setUp(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.tearDown(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests._probe(self, result)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_400_is_a_rejection(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_422_is_a_rejection(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_500_is_not_a_rejection(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_403_is_not_a_rejection(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_quote_probe_carries_the_bound_session(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_a_normal_answer_is_not_a_rejection(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_transport_failure_is_inconclusive(self)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_post_candidates_are_never_probed(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_a_body_carrying_candidate_is_never_probed(self)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_the_measurement_keeps_the_existing_query(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `QuoteGateTests.test_kill_switch_stops_the_request(self)` | 121 | راجع التنفيذ والـcallers في الملف. |

## tests/test_race.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `RaceTests.inputs(self, url, n=5)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_actual_parallel_invariant_positive_and_controls(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_refuses_auth_ambiguous_excess_and_insufficient_budget_before_network(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_reservations_are_atomic_one_use_and_respect_circuit(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_ten_concurrency_stays_below_thirty_and_job_replay_is_not_execution(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_web_preview_second_confirmation_and_audit(self)` | 90 | راجع التنفيذ والـcallers في الملف. |

## tests/test_reconcile_log_message.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ReconcileLogMessageTest.setUp(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLogMessageTest.tearDown(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLogMessageTest._row(self, owner_pid, heartbeat)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLogMessageTest._run_once(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLogMessageTest.test_live_pid_says_thread_stopped_not_pid_gone(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLogMessageTest.test_dead_pid_still_says_gone(self)` | 57 | راجع التنفيذ والـcallers في الملف. |

## tests/test_reconcile_loop.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ReconcileLoopTests.setUp(self)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests.tearDown(self)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests.test_loop_calls_reconcile_more_than_once(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests.test_loop_survives_a_failing_pass(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests.test_loop_survives_a_failing_pass.boom(stale_after=120.0)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests.test_loop_closes_a_dead_scan_without_a_restart(self)` | 51 | A row owned by a dead pid with an old heartbeat is closed in-process. |
| `ReconcileLoopTests.test_ensure_runs_once_per_process(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests._dead_row(self, tmp, owner_pid, heartbeat)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests._wait_status(self, db_path, scan_id, want, seconds=3.0)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests.test_closes_a_scan_whose_thread_died_inside_a_live_process(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests.test_leaves_a_fresh_scan_in_a_live_process_alone(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileLoopTests._mkdtemp()` | 145 | راجع التنفيذ والـcallers في الملف. |

## tests/test_reflected_json_verdict.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Stub.__init__(self, responder)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__.fake_http(method, url, **kw)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__exit__(self, *exc)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `_value(url)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `_json_echo(method, url, kw)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `_json_entity(method, url, kw)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `_plain_entity(method, url, kw)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `_json_broken(method, url, kw)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `_run(responder, inputs)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `_escapes_quotes_only(method, url, kw)` | 84 | Escape payloads that carry a quote or a slash, like WebGoat does. |
| `_escapes_everything(method, url, kw)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `EscapedJsonVerdictTests.setUp(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `EscapedJsonVerdictTests.test_escaped_json_that_parses_back_is_inconclusive(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `EscapedJsonVerdictTests.test_entity_encoded_json_value_is_not_found(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `EscapedJsonVerdictTests.test_text_plain_escaping_is_not_found(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `EscapedJsonVerdictTests.test_a_json_content_type_without_a_document_is_inconclusive(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `EscapedJsonVerdictTests.test_an_escaped_payload_retries_with_a_bare_variant(self)` | 126 | Escaping this payload is not proof the sink is safe. |
| `EscapedJsonVerdictTests.test_a_target_that_escapes_everything_stays_not_found(self)` | 136 | راجع التنفيذ والـcallers في الملف. |
| `JsonSinkCookieTests.test_the_json_sink_check_sends_the_operator_cookie(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `JsonSinkCookieTests.test_the_json_sink_check_sends_the_operator_cookie.responder(method, url, kw)` | 145 | راجع التنفيذ والـcallers في الملف. |

## tests/test_reflected_script_cookie.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Stub.__init__(self, responder)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__.fake_http(method, url, **kw)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__exit__(self, *exc)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_echo(method, url, kw)` | 46 | Reflect the q value into an HTML body, like a search page. |
| `_run(inputs)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `OperatorCookieTests.test_the_operator_cookie_is_sent_on_every_request(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `OperatorCookieTests.test_the_bound_session_is_still_used_without_an_operator_cookie(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `OperatorCookieTests.test_no_session_is_reported_as_none(self)` | 79 | راجع التنفيذ والـcallers في الملف. |

## tests/test_reflection_xxe_detectors.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Stub.__init__(self, responder, host='example.test')` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__.fake_http(method, url, **kw)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__exit__(self, *exc)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedMarkerTest._run(self, responder, **inputs)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedMarkerTest.test_raw_marker_confirms(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedMarkerTest.test_raw_marker_confirms.responder(method, url, kw)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedMarkerTest.test_encoded_marker_is_not_found(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedMarkerTest.test_encoded_marker_is_not_found.responder(method, url, kw)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedMarkerTest.test_absent_marker_is_not_found(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedMarkerTest.test_gate_is_inconclusive(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedMarkerTest.test_header_source_confirms(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `ReflectedMarkerTest.test_header_source_confirms.responder(method, url, kw)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `XxeFileReadTest._run(self, responder)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `XxeFileReadTest.test_entity_resolving_to_the_file_confirms(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `XxeFileReadTest.test_entity_resolving_to_the_file_confirms.responder(method, url, kw)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `XxeFileReadTest.test_dirty_control_invalidates(self)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `XxeFileReadTest.test_no_resolution_is_not_found(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `XxeFileReadTest.test_parser_error_is_inconclusive(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `XxeFileReadTest.test_gate_refusal_is_inconclusive(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `RegistrationTest.test_registered(self)` | 137 | راجع التنفيذ والـcallers في الملف. |

## tests/test_regressions.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ProjectCase.setUp(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `ProjectCase.tearDown(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_cidr(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_ipv6(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_wildcard_exact(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_frozen_scope(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_missing_context_refuses_network(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_project_path(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_single_host_plan(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_estimate_dependencies(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_endpoint_merges_sources(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_concurrent_endpoint_insert(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_same_endpoint_one_finding_per_scan(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_merge_preserves_distinct_paths(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_diff_ports(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_diff_reorder(self)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_scan_context_not_max_id(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_tls13_not_weak(self)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_jwt_public_endpoint(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_generic_page_not_bucket(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_version_range(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_nvd_failure_not_empty_success(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_nvd_pagination(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_collectors_actually_overlap(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_collectors_actually_overlap.collector(name)` | 147 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_collectors_actually_overlap.collector.run(project, workdir)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_two_directory_engines_overlap_and_dedupe(self)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_two_directory_engines_overlap_and_dedupe.external(engine, *args)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_failed_collector_is_partial(self)` | 177 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_failed_collector_is_partial.fail(*args)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.setUp(self)` | 184 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_cross_origin_post_blocked(self)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_dns_rebinding_host_blocked(self)` | 192 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_remote_token(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_preview_exact_scope(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_fuzzer_states_separate(self)` | 205 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_page_renders(self)` | 211 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_restart_needs_confirmation(self)` | 216 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_restart_refuses_running_jobs_unless_forced(self)` | 222 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_restart_schedules_then_pages(self)` | 231 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_restart_surfaces_inflight_clash(self)` | 237 | راجع التنفيذ والـcallers في الملف. |
| `LiveTemplateTests._source(self)` | 251 | راجع التنفيذ والـcallers في الملف. |
| `LiveTemplateTests.test_raw_text_helper_stays_deleted(self)` | 255 | راجع التنفيذ والـcallers في الملف. |
| `LiveTemplateTests.test_tab_cells_escape_every_value(self)` | 260 | راجع التنفيذ والـcallers في الملف. |
| `ReadableErrorTests.test_a_raw_tls_alert_falls_back_to_the_exception_name(self)` | 279 | راجع التنفيذ والـcallers في الملف. |
| `ReadableErrorTests.test_an_ordinary_message_is_kept(self)` | 284 | راجع التنفيذ والـcallers في الملف. |
| `ReadableErrorTests.test_control_characters_become_spaces(self)` | 289 | راجع التنفيذ والـcallers في الملف. |
| `WalConcurrencyTests.test_the_project_database_is_in_wal_mode(self)` | 298 | راجع التنفيذ والـcallers في الملف. |
| `WalConcurrencyTests.test_a_reader_succeeds_while_a_writer_holds_the_database(self)` | 307 | راجع التنفيذ والـcallers في الملف. |

## tests/test_request_model.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `RequestSpecTests.test_query_carrier_preserves_other_parameters(self)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpecTests.test_form_post_replaces_only_the_tested_value(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpecTests.test_json_post_reads_and_replaces_a_top_level_value(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpecTests.test_json_body_is_detected_without_explicit_content_type(self)` | 53 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpecTests.test_raw_request_keeps_cookie_off_the_request_line(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpecTests.test_authorization_header_reaches_the_request_but_not_evidence(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpecTests.test_connection_headers_cannot_override_host(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpecTests.test_header_newline_is_rejected(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `RequestSpecTests.test_get_with_body_is_rejected(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `PrefillJsonTests.test_json_request_body_prefills_method_content_type_and_data(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `PrefillJsonTests.test_form_post_prefill_still_builds_urlencoded_names(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `AutoJsonInputTests.test_json_finding_produces_complete_auto_check_inputs(self)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapRequestFileTests.test_json_request_file_has_json_content_type_and_body(self)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapRequestFileTests.test_auth_header_rides_the_request_file(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapRequestFileTests.test_header_values_are_included_in_secret_masking(self)` | 204 | راجع التنفيذ والـcallers في الملف. |

## tests/test_restart.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_reset_pending()` | 23 | راجع التنفيذ والـcallers في الملف. |
| `RelaunchCommandTests.test_module_launch_maps_to_dash_m(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `RelaunchCommandTests.test_relative_script_launch_maps_to_dash_m(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `RelaunchCommandTests.test_uvicorn_console_script_maps_to_dash_m_uvicorn(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `RelaunchCommandTests.test_python_m_uvicorn_main_maps_to_dash_m_uvicorn(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `RelaunchCommandTests.test_unknown_launch_reexecutes_verbatim(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `RelaunchCommandTests.test_empty_argv_defaults_to_app_web(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `RespawnCommandTests.test_points_at_worker_module_with_config_path(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `PerformRestartTests.setUp(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `PerformRestartTests.tearDown(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `PerformRestartTests.test_stages_config_spawns_worker_then_hard_exits(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `PerformRestartTests.test_staging_failure_keeps_server_alive_and_clears_pending(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `PerformRestartTests.test_spawn_failure_keeps_server_alive_and_clears_pending(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `RequestRestartTests.setUp(self)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `RequestRestartTests.tearDown(self)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `RequestRestartTests.test_single_flight(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `RequestRestartTests.test_single_flight.fake(*args, **kwargs)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `ActiveJobsTests.test_lists_running_scan_and_fuzz_job(self)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `ActiveJobsTests.test_finished_jobs_are_not_listed(self)` | 180 | راجع التنفيذ والـcallers في الملف. |
| `ActiveJobsTests.test_unreadable_database_is_surfaced_not_ignored(self)` | 197 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests._write_cfg(self, tmp, **overrides)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_launches_relaunch_command_and_removes_config(self)` | 218 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_negative_delay_floored_to_zero(self)` | 231 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_missing_config_argument_prints_usage(self)` | 240 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_unreadable_config_fails_without_spawning(self)` | 243 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_relaunch_failure_keeps_config_for_debugging(self)` | 255 | راجع التنفيذ والـcallers في الملف. |

## tests/test_retest_report.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_stub(verdict, summary='stub summary', evidence='stub evidence')` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_stub.fn(finding, inputs, project)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `RetestCase.setUp(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `RetestCase._run(self, verdict, inputs=None, evidence='stub evidence', finding_id=None)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `RetestCase._rows(rep)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `RetestCase._passed_then_close(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_open_claim_and_history_append_only(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_failed_retest_reopens_and_never_closes(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_error_and_inconclusive_never_close(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_close_requires_baseline_and_control_note(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_claim_after_closure_requires_reopen(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_reopen_needs_a_note(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_login_page_never_closes(self)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_login_marker_without_supplied_session_is_ordinary_evidence(self)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_plan_requires_same_service_and_playbook(self)` | 149 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_service_source_change_during_retest_is_recorded(self)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_retest_bypasses_suggestion_dedup(self)` | 191 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_one_run_per_plan_no_double_stats(self)` | 198 | راجع التنفيذ والـcallers في الملف. |
| `LifecycleTests.test_retest_evidence_is_redacted(self)` | 212 | راجع التنفيذ والـcallers في الملف. |
| `ReportTests._report(self)` | 222 | راجع التنفيذ والـcallers في الملف. |
| `ReportTests.test_report_merges_state_assessment_and_retest_diff(self)` | 225 | راجع التنفيذ والـcallers في الملف. |
| `ReportTests.test_markdown_retest_diff_and_evidence_link(self)` | 242 | راجع التنفيذ والـcallers في الملف. |
| `ReportTests.test_csv_formula_injection_guard(self)` | 250 | راجع التنفيذ والـcallers في الملف. |
| `ReportTests.test_csv_and_jira_redact_secrets(self)` | 268 | راجع التنفيذ والـcallers في الملف. |
| `ReportTests.test_jira_export_local_formula_safe_and_honest_priority(self)` | 279 | راجع التنفيذ والـcallers في الملف. |
| `ReportTests.test_exports_regenerate_identically(self)` | 297 | راجع التنفيذ والـcallers في الملف. |
| `RetestWebTests._client(self)` | 308 | راجع التنفيذ والـcallers في الملف. |
| `RetestWebTests.test_finding_page_shows_lifecycle(self)` | 313 | راجع التنفيذ والـcallers في الملف. |
| `RetestWebTests.test_web_claim_run_close_flow_and_csv(self)` | 320 | راجع التنفيذ والـcallers في الملف. |
| `RetestWebTests.test_web_close_refuses_without_control(self)` | 352 | راجع التنفيذ والـcallers في الملف. |
| `RetestWebTests.test_web_assessment_saves_and_page_shows_it(self)` | 363 | راجع التنفيذ والـcallers في الملف. |
| `RetestWebTests.test_web_assessment_rejects_fake_score(self)` | 378 | راجع التنفيذ والـcallers في الملف. |

## tests/test_robots_evidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `finding(fid: int, directives, path='/robots.txt')` | 28 | راجع التنفيذ والـcallers في الملف. |
| `DirectiveParsingTests.test_disallow_and_allow_are_collected(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `DirectiveParsingTests.test_a_file_with_no_directives_yields_nothing(self)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `DirectiveParsingTests.test_comments_and_blank_lines_are_ignored(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `DirectiveParsingTests.test_a_non_robots_url_yields_nothing(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `DirectiveParsingTests.test_the_list_is_capped(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `RobotsEvidenceTests.setUpClass(cls)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `RobotsEvidenceTests.tokens(self, directives)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `RobotsEvidenceTests.test_a_sensitive_path_emits_a_token(self)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `RobotsEvidenceTests.test_an_ordinary_path_emits_nothing(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `RobotsEvidenceTests.test_no_directives_emit_nothing(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `RobotsEvidenceTests.suggested(self, directives)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `RobotsEvidenceTests.test_the_draft_fires_on_a_sensitive_disallow(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `RobotsEvidenceTests.test_the_draft_stays_quiet_on_an_empty_robots(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `RobotsEvidenceTests.test_the_draft_stays_quiet_on_ordinary_paths(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `CacheEvidenceTests.setUpClass(cls)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `CacheEvidenceTests.finding(self, fid, headers)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `CacheEvidenceTests.test_a_cache_hit_is_evidence(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `CacheEvidenceTests.test_a_private_response_without_a_cache_is_not(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `CacheEvidenceTests.test_a_public_policy_alone_is_not_enough(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `CacheEvidenceTests.suggested(self, headers)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `CacheEvidenceTests.test_the_draft_does_not_fire_without_a_hit(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `CacheEvidenceTests.test_the_draft_fires_when_a_cache_served_the_page(self)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `AspNetVersionEvidenceTests.test_the_header_is_recorded_with_its_source(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `AspNetVersionEvidenceTests.test_the_mvc_header_is_recorded_separately(self)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `AspNetVersionEvidenceTests.test_no_header_produces_no_finding(self)` | 167 | راجع التنفيذ والـcallers في الملف. |
| `ParamDiscoveryDeadlineTests.test_the_deadline_is_checked_inside_the_path_loop(self)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `ParamDiscoveryDeadlineTests.test_the_deadline_is_checked_inside_the_path_loop.fake_arjun(url, workdir, tag, timeout=600)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `ParamDiscoveryDeadlineTests.test_the_same_scenario_probes_when_the_deadline_allows_it(self)` | 206 | راجع التنفيذ والـcallers في الملف. |
| `ParamDiscoveryDeadlineTests.test_the_same_scenario_probes_when_the_deadline_allows_it.fake_arjun(url, workdir, tag, timeout=600)` | 219 | راجع التنفيذ والـcallers في الملف. |
| `ParamDiscoveryDeadlineTests.test_the_arjun_timeout_is_bounded_by_what_is_left(self)` | 229 | راجع التنفيذ والـcallers في الملف. |
| `ParamDiscoveryDeadlineTests.test_the_arjun_timeout_is_bounded_by_what_is_left.fake_run(cmd, timeout=None)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `WebConfigEvidenceTests.setUpClass(cls)` | 249 | راجع التنفيذ والـcallers في الملف. |
| `WebConfigEvidenceTests.finding(self, fid, status, formats=(), path='/web.config', content_type='text/html')` | 252 | راجع التنفيذ والـcallers في الملف. |
| `WebConfigEvidenceTests.suggested(self, status, formats=(), content_type='text/html')` | 265 | راجع التنفيذ والـcallers في الملف. |
| `WebConfigEvidenceTests.test_a_404_is_not_an_exposure(self)` | 271 | راجع التنفيذ والـcallers في الملف. |
| `WebConfigEvidenceTests.test_a_200_without_the_web_config_grammar_is_not_an_exposure(self)` | 274 | راجع التنفيذ والـcallers في الملف. |
| `WebConfigEvidenceTests.test_a_served_web_config_is_an_exposure(self)` | 278 | راجع التنفيذ والـcallers في الملف. |
| `TechRefusalTests.test_a_refusal_surfaces_instead_of_a_silent_zero(self)` | 294 | راجع التنفيذ والـcallers في الملف. |
| `CaptureErrorSummaryTests.test_the_reason_is_aggregated_not_discarded(self)` | 310 | راجع التنفيذ والـcallers في الملف. |
| `CaptureErrorSummaryTests.test_a_clean_run_has_no_error_section(self)` | 327 | راجع التنفيذ والـcallers في الملف. |
| `CaptureExactlyOnceTests._endpoint(self)` | 344 | راجع التنفيذ والـcallers في الملف. |
| `CaptureExactlyOnceTests.test_a_second_scan_does_not_re_reserve_it(self)` | 360 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTtlTests._age_capture(self, endpoint_id: int, seconds_ago: float)` | 387 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTtlTests._capture(self, scan_id)` | 400 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTtlTests.test_an_expired_capture_is_taken_again(self)` | 413 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTtlTests.test_a_pending_capture_is_never_re_reserved(self)` | 433 | راجع التنفيذ والـcallers في الملف. |
| `CaptureTtlTests.test_a_zero_ttl_refreshes_a_finished_capture(self)` | 446 | راجع التنفيذ والـcallers في الملف. |
| `CaptureProtocolErrorTests.test_a_bad_status_line_becomes_an_error_row(self)` | 467 | راجع التنفيذ والـcallers في الملف. |
| `ParamMinerFailureTests.test_a_refused_probe_is_reported_not_counted_as_absence(self)` | 489 | راجع التنفيذ والـcallers في الملف. |
| `ParamMinerFailureTests.test_a_reflected_marker_is_still_confirmed(self)` | 501 | راجع التنفيذ والـcallers في الملف. |
| `ParamMinerFailureTests.test_a_reflected_marker_is_still_confirmed.fake_get(url)` | 507 | راجع التنفيذ والـcallers في الملف. |

## tests/test_round3_batch.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `finding(fid: int, host: str, path: str, *, formats=(), headers=None)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.setUpClass(cls)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.test_every_round3_draft_declares_exactly_one_format(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.test_kubernetes_list_draft_does_not_claim_the_discovery_envelope(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.test_gcs_listing_draft_does_not_claim_s3_listing(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.test_explicit_claim_is_authoritative_over_inference(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.test_every_round3_draft_fires_on_its_own_format(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.test_required_format_does_not_match_a_neighbouring_format(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.test_required_format_does_not_fire_on_path_alone(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.test_firebase_draft_does_not_fire_on_generic_settings_path(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `ExplicitBodyFormats.test_firebase_draft_still_fires_on_the_format(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `ChainCorpus.setUpClass(cls)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `ChainCorpus.test_corpus_loads_without_errors(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `ChainCorpus.test_ids_are_unique(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `ChainCorpus.test_every_spec_is_draft_and_never_auto(self)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `ChainCorpus.test_every_spec_has_a_dependency_not_just_two_findings(self)` | 140 | راجع التنفيذ والـcallers في الملف. |

## tests/test_runner_stdin_and_xst_scope.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ShellStdinTest.test_run_gives_the_child_devnull_when_no_input_is_supplied(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ShellStdinTest.test_run_gives_the_child_devnull_when_no_input_is_supplied.fake_run(cmd, **kwargs)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `ShellStdinTest.test_explicit_input_text_is_still_delivered(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `ShellStdinTest.test_explicit_input_text_is_still_delivered.fake_run(cmd, **kwargs)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `XstPortTest.test_the_origin_url_keeps_its_port(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `XstPortTest.test_the_origin_url_keeps_its_port.fake_http(method, url, **kwargs)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `XstPortTest.test_the_input_spec_declares_the_optional_url(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `TraversalDepthTest.test_payloads_climb_deep_enough_for_a_nested_lab_path(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `TraversalDepthTest.test_the_encoded_and_obfuscated_forms_are_kept(self)` | 93 | راجع التنفيذ والـcallers في الملف. |

## tests/test_scan_liveness_status.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `LivenessSummaryTest.setUp(self)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `LivenessSummaryTest.tearDown(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `LivenessSummaryTest.test_fresh_beat_is_not_stalled(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `LivenessSummaryTest.test_old_beat_is_stalled_while_running(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `LivenessSummaryTest.test_finished_scan_is_never_stalled(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `HeartbeatLoggingTest.test_failure_warns_once_per_streak(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `HeartbeatLoggingTest.test_failure_warns_once_per_streak.Collect.emit(self, record)` | 59 | راجع التنفيذ والـcallers في الملف. |

## tests/test_scan_owner_reconcile.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ReconcileOwnershipTests.setUp(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests._running(self, owner=os.getpid(), heartbeat_age=None, started_age=None, keep_owner=False)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests._status(self, scan_id)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests._reconcile(self, **kw)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests.test_live_owner_with_a_fresh_heartbeat_is_left(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests.test_live_owner_with_a_stale_heartbeat_is_closed(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests.test_dead_owner_with_stale_heartbeat_is_closed(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests.test_dead_owner_with_fresh_heartbeat_is_left_for_the_next_pass(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests.test_legacy_row_without_owner_uses_its_age(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests.test_closed_scan_is_not_reopened_or_double_counted(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `ReconcileOwnershipTests.test_stale_after_is_honoured(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `OwnershipRecordTests.test_create_scan_records_this_process_and_a_beat(self)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `OwnershipRecordTests.test_heartbeat_thread_keeps_ticking(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `OwnershipRecordTests.test_pre_ownership_database_is_migrated(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `LegacySchemaMigrationTests.test_owner_columns_survive_the_shared_once_per_process_cache(self)` | 155 | A pre-ownership DB must still be migrated after init_project_db. |

## tests/test_scan_session.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Response.__init__(self, body=b'ok')` | 19 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__enter__(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__exit__(self, *exc)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_Response.read(self, amount=-1)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `RunContextTests.test_context_carries_session_name_or_none(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `CookieBindingTests.test_fetch_text_sends_cookie_only_to_bound_host(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `CookieBindingTests.test_fetch_text_sends_cookie_only_to_bound_host.fake(url, *args, **kwargs)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `CookieBindingTests.test_https_only_session_never_sent_over_cleartext(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `CookieBindingTests.test_https_only_session_never_sent_over_cleartext.fake(url, *args, **kwargs)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `CookieBindingTests.test_deleted_session_fails_loudly(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests._fixture(self, seen)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests._fixture.collector(project, workdir)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests.test_scan_binds_session_and_persists_it(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests.test_scan_without_session_stays_anonymous(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests.test_unknown_session_refused_before_collectors(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests.test_unknown_session_refused_before_collectors.collector(*args, **kwargs)` | 129 | راجع التنفيذ والـcallers في الملف. |

## tests/test_scope_policy.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `URLScopeTests.test_path_scheme_port_and_denies(self)` | 9 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_ambiguous_paths_and_invalid_policy_fail_closed(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_atomic_write_keeps_existing_policy_on_bad_line(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_snapshot_and_bad_runtime_policy(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_legacy_bare_hosts_and_cidr_preserve_behavior(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_environment_proxy_is_not_used_for_target_traffic(self)` | 62 | HTTP_PROXY in the operator's shell must not receive target traffic. |
| `URLScopeTests.test_environment_proxy_is_not_used_for_target_traffic.Opener.open(self, *args, **kwargs)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_environment_proxy_is_not_used_for_target_traffic.spy(*handlers)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_redirect_into_denied_path_is_not_sent(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_redirect_into_denied_path_is_not_sent.Handler.do_GET(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_redirect_into_denied_path_is_not_sent.Handler.log_message(self, *args)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.export(self, rows)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_hackerone_eligibility_is_not_bounty_and_exclusions_win(self)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_missing_eligibility_and_instructions_require_review(self)` | 146 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_unknown_type_aborts_whole_import_and_never_writes(self)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_csv_explicit_mapping_and_malformed_rows(self)` | 166 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_confirmation_and_stale_preview_refused(self)` | 177 | راجع التنفيذ والـcallers في الملف. |
| `ScopeUITests.test_preview_then_confirmation_and_stale_digest(self)` | 188 | راجع التنفيذ والـcallers في الملف. |

## tests/test_seclists_detection.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TestSecListsDetection.test_inventory_and_resolve(self)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `TestSecListsDetection.test_missing_root_is_empty(self)` | 31 | راجع التنفيذ والـcallers في الملف. |

## tests/test_second_order_write.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Flow.__init__(self, sink_body='<p>nothing here</p>', post_code=302)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `_Flow.__call__(self, method, url, **kw)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.setUp(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests._run(self, flow, **over)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_one_write_is_followed_by_a_raw_hit_on_a_different_sink(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_the_observed_email_type_shapes_the_canary(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_the_observed_email_type_shapes_the_canary.email_form(method, url, **kw)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_an_accepted_write_with_no_sink_hit_is_inconclusive(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_a_rejected_write_never_scans_sinks(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_an_application_failure_envelope_never_scans_sinks(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_an_application_failure_envelope_never_scans_sinks.failed(method, url, **kw)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_a_mutation_gate_refusal_is_an_error(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_a_mutation_gate_refusal_is_an_error.gated(method, url, **kw)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_confirm_is_mandatory(self)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_a_credential_or_token_field_is_refused(self)` | 155 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_an_auth_question_field_is_refused_before_any_request(self)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_progress_and_non_content_fields_are_refused(self)` | 171 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_a_validation_action_is_refused_before_the_form_get(self)` | 179 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_an_auth_form_action_is_refused_before_the_post(self)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_an_auth_form_action_is_refused_before_the_post.auth_form(method, url, **kw)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_an_explicit_sink_on_another_service_is_refused_after_the_write(self)` | 202 | راجع التنفيذ والـcallers في الملف. |
| `SecondOrderWriteTests.test_auto_checks_cannot_invent_the_required_mode(self)` | 208 | راجع التنفيذ والـcallers في الملف. |

## tests/test_services.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ServiceIdentityTests.setUp(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_service_query_method_identity_and_sources(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_crawler_preserves_services_and_merges_identical_sources(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_relationship_attribution_and_diff_service_isolation(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_unique_event_preserves_overall_and_service_prior(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_known_service_never_uses_other_service_tech(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_legacy_snapshot_never_suppresses_known_service(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.setUp(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.tearDown(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.finding(self, fid, url)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.test_backup_idempotence_and_unresolved_history(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.test_conflicting_services_split_without_duplicating_stats(self)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.test_migration_failure_rolls_back_schema_and_data(self)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.test_migration_failure_rolls_back_schema_and_data.fail(con)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredUrlTests._project_with_base(self, base, root)` | 184 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredUrlTests.test_a_port_survives_the_rewrite(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredUrlTests.test_a_url_for_another_host_is_left_alone(self)` | 201 | راجع التنفيذ والـcallers في الملف. |

## tests/test_session_ipv6.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `NormalizeHostTests.test_every_spelling_collapses_to_one_identity(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `NormalizeHostTests.test_a_port_is_carried_in_brackets(self)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `NormalizeHostTests.test_a_bare_literal_with_a_port_is_still_ambiguous(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `NormalizeHostTests.test_invalid_literals_are_refused(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `Ipv6SessionTests.test_a_cookie_session_binds_to_an_ipv6_origin(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `Ipv6SessionTests.test_bearer_headers_reach_the_browser_layer(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `Ipv6SessionTests.test_the_default_port_is_canonical(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `Ipv6SessionTests.test_https_only_still_denies_cleartext_on_ipv6(self)` | 63 | راجع التنفيذ والـcallers في الملف. |

## tests/test_signal_overrides.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `reset_playbook()` | 17 | راجع التنفيذ والـcallers في الملف. |
| `finding(kind: str, path: str, raw: dict | None=None)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `PasswordResetSignalTests.test_reset_endpoint_forces_suggestion_and_is_marked(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `PasswordResetSignalTests.test_non_reset_endpoint_gets_no_override(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `PasswordResetSignalTests.test_override_never_bypasses_suppression(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `PasswordResetSignalTests.test_other_playbook_ids_are_not_targeted(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `FuzzSignalTests.test_class_plus_content_signature_overrides(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `FuzzSignalTests.test_class_without_anomaly_does_not_override(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `FuzzSignalTests.test_baseline_delta_and_server_error_are_anomalies(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `FuzzSignalTests.test_class_mapping_stays_in_sync_with_runner(self)` | 90 | راجع التنفيذ والـcallers في الملف. |

## tests/test_silent_failures.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `BudgetStoreErrorTests.test_malformed_store_names_the_file_and_the_way_out(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `BudgetStoreErrorTests.test_locked_store_is_left_to_the_retry_loop(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerScopeSignalTests.test_scope_refusal_is_not_an_empty_crawl(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `CrawlerScopeSignalTests.test_transport_failure_is_still_per_url(self)` | 57 | راجع التنفيذ والـcallers في الملف. |

## tests/test_ssrf_xxe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_exchange(method, url)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_FakeHTTP.__init__(self, probe_body='hello', probe_error=None, metadata_body='ok', callback_body='ok')` | 30 | راجع التنفيذ والـcallers في الملف. |
| `_FakeHTTP.__call__(self, method, url, **kwargs)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_FakeHTTP.hit_metadata(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `_FakeHTTP.xml_bodies(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.setUp(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests._finding(self, scan_id='auto')` | 70 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests._inputs(self, **kw)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests._run(self, fake, inputs, finding=None)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_no_signal_is_not_found_and_metadata_stays_default_deny(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_canary_reflection_signal_is_inconclusive_and_flags_oast(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_probe_transport_failure_after_clean_baseline_is_signal(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_metadata_marker_confirms_only_after_explicit_opt_in(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_oob_confirm_without_session_is_an_error(self)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_oob_confirms_only_on_a_correlated_event(self)` | 123 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_oob_without_event_is_not_found_and_suggests_repolling(self)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_oob_poll_failure_is_inconclusive_not_a_guess(self)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_oob_needs_a_scan_bound_match(self)` | 160 | راجع التنفيذ والـcallers في الملف. |
| `SSRFProbeTests.test_out_of_scope_url_is_refused(self)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `XXEProbeTests._finding(self)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `XXEProbeTests._run(self, fake, inputs)` | 187 | راجع التنفيذ والـcallers في الملف. |
| `XXEProbeTests.test_double_gate_is_mandatory(self)` | 192 | راجع التنفيذ والـcallers في الملف. |
| `XXEProbeTests.test_confirms_on_event_and_sends_marker_dtd_only(self)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `XXEProbeTests.test_confirms_on_event_and_sends_marker_dtd_only.spy_http(method, url, **kwargs)` | 207 | راجع التنفيذ والـcallers في الملف. |
| `XXEProbeTests.test_no_event_is_not_found(self)` | 231 | راجع التنفيذ والـcallers في الملف. |
| `SSRFXXEWiringTests.test_registry_and_input_specs(self)` | 247 | راجع التنفيذ والـcallers في الملف. |
| `SSRFXXEWiringTests.test_whitelist_accepts_the_new_carriers(self)` | 253 | راجع التنفيذ والـcallers في الملف. |
| `SSRFXXEWiringTests.test_playbooks_ship_in_the_library(self)` | 270 | راجع التنفيذ والـcallers في الملف. |
| `SSRFXXEWiringTests.test_approve_form_renders_the_new_gates(self)` | 276 | راجع التنفيذ والـcallers في الملف. |
| `SsrfTransportFailureTests.setUp(self)` | 312 | راجع التنفيذ والـcallers في الملف. |
| `SsrfTransportFailureTests._run(self, fake)` | 316 | راجع التنفيذ والـcallers في الملف. |
| `SsrfTransportFailureTests.test_a_transport_failure_claims_nothing_about_the_target(self)` | 327 | راجع التنفيذ والـcallers في الملف. |
| `SsrfTransportFailureTests.test_a_reflection_signal_keeps_its_own_explanation(self)` | 334 | راجع التنفيذ والـcallers في الملف. |

## tests/test_ssti_verdict.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_FakeHTTP.__init__(self, baseline: str, probe_bodies: dict[str, str] | None=None, default_probe: str='echoed')` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_FakeHTTP.__call__(self, method, url, **kwargs)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `SstiVerdictTests._run(self, fake)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `SstiVerdictTests.test_a_page_that_already_contains_49_is_not_ssti(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `SstiVerdictTests.test_a_page_with_49_that_echoes_each_probe_is_not_ssti(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `SstiVerdictTests.test_real_evaluation_is_still_confirmed(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `SstiVerdictTests.test_one_extra_marker_over_the_baseline_confirms(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `SstiVerdictTests.test_an_unreflected_marker_short_circuits(self)` | 81 | راجع التنفيذ والـcallers في الملف. |

## tests/test_step8_completion.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `VerdictControlsTests.test_fixed_allowed_origin_with_credentials_is_not_null_origin_acceptance(self)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_fixed_allowed_origin_with_credentials_is_not_null_origin_acceptance.request(method, url, **kwargs)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_failed_cors_probes_cannot_be_negative_evidence(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_failed_cors_probes_cannot_be_negative_evidence.request(method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_cors_signal_excerpt_comes_from_the_confirming_exchange(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_cors_signal_excerpt_comes_from_the_confirming_exchange.request(method, url, **kwargs)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.replay(self, mode, **extra)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.replay.request(method, url, **kwargs)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_public_resource_and_login_200_cannot_confirm_session_access(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_identical_cookies_and_missing_canary_refused_before_network(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_cookie_components_and_replay_markers_are_redacted(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_refused_login_cannot_confirm_fixation_from_set_cookie(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `VerdictControlsTests.test_cookie_name_case_does_not_break_url_fixation_probe(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `RemoteGuardTests.call(self, guard, headers, kind='http', scheme='https', method='GET')` | 94 | راجع التنفيذ والـcallers في الملف. |
| `RemoteGuardTests.call.send(message)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `RemoteGuardTests.call.receive()` | 98 | راجع التنفيذ والـcallers في الملف. |
| `RemoteGuardTests.app(self)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `RemoteGuardTests.app.response(scope, receive, send)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `RemoteGuardTests.test_https_cookie_is_secure_derived_and_unicode_basic_supported(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `RemoteGuardTests.test_ws_strict_origin_and_cross_scheme_and_rotation(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `RemoteGuardTests.test_non_ascii_ws_cookie_is_rejected_without_crashing(self)` | 135 | راجع التنفيذ والـcallers في الملف. |
| `RemoteGuardTests.test_empty_expired_counter_entries_do_not_crash_eviction(self)` | 140 | راجع التنفيذ والـcallers في الملف. |

## tests/test_step8_operations.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `OperationsTests.test_doctor_uses_verbatim_probe_not_generic_help(self)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `OperationsTests.test_doctor_uses_verbatim_probe_not_generic_help.run(argv, **kwargs)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `OperationsTests.test_configured_smuggler_root_and_path_priority_and_hint(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `OperationsTests.test_missing_smuggler_hint_uses_configured_location(self)` | 42 | راجع التنفيذ والـcallers في الملف. |

## tests/test_subprocess_hygiene.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_calls(node: ast.AST)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `_dotted(func: ast.AST)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `_kwarg(call: ast.Call, name: str)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `violations(source: str, filename: str='<test>')` | 54 | Every rule break in one module's source, as readable strings. |
| `SubprocessHygieneTests.test_no_unbounded_subprocess_in_the_suite(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `SubprocessHygieneTests.test_the_rule_actually_catches_the_reported_pattern(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `SubprocessHygieneTests.test_the_rule_catches_an_engine_left_to_the_host(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `SubprocessHygieneTests.test_a_pinned_engine_is_accepted(self)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `ShellClampTests.test_no_shell_out_can_run_unbounded(self)` | 132 | راجع التنفيذ والـcallers في الملف. |

## tests/test_suggestion_canonical.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_finding(path, *, host='shop.test', param='search')` | 19 | راجع التنفيذ والـcallers في الملف. |
| `CanonicalEndpointKeyTests.test_trailing_slash_is_the_same_route(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `CanonicalEndpointKeyTests.test_query_variants_are_the_same_route(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `CanonicalEndpointKeyTests.test_case_and_host_normalize(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `CanonicalEndpointKeyTests.test_different_params_are_different_slots(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `CanonicalEndpointKeyTests.test_root_path_is_not_emptied(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `CanonicalEndpointKeyTests.test_missing_raw_json_does_not_raise(self)` | 55 | راجع التنفيذ والـcallers في الملف. |

## tests/test_suggestion_dedupe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_match(match_id, *, path='/x.php', param='name', playbook='dalfox-xss-probe', host='example.test', status='suggested')` | 19 | راجع التنفيذ والـcallers في الملف. |
| `SuggestionSlotTests.test_same_route_and_param_is_one_slot(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `SuggestionSlotTests.test_parameter_and_playbook_split_the_slot(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `SuggestionSlotTests.test_fold_keeps_the_newest_and_maps_the_rest(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `SuggestionSlotTests.test_decided_row_anchors_its_slot(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `SuggestionSlotTests.test_approved_and_executed_both_anchor(self)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `SuggestionSlotTests.test_rejected_row_does_not_anchor(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `CollapseTests.setUp(self)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `CollapseTests.tearDown(self)` | 78 | راجع التنفيذ والـcallers في الملف. |
| `CollapseTests._match_id(self, path='/xss.php', param='name', playbook='dalfox-xss-probe')` | 81 | راجع التنفيذ والـcallers في الملف. |
| `CollapseTests.test_collapse_rejects_only_the_older_duplicate(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `CollapseTests.test_collapse_maps_stale_rows_onto_an_executed_slot(self)` | 106 | راجع التنفيذ والـcallers في الملف. |
| `CollapseTests.test_decided_match_is_never_rewritten(self)` | 121 | راجع التنفيذ والـcallers في الملف. |

## tests/test_suggestion_noise.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pb(indicator, context=None, *, pid='t-draft', tier='draft', **over)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `_finding(value, *, kind='active_web_access_log_exposure', path='/support/logs/access.log')` | 32 | راجع التنفيذ والـcallers في الملف. |
| `DraftIdentityTests.test_a_draft_matching_only_generic_words_is_refused(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `DraftIdentityTests.test_a_draft_naming_what_the_finding_shows_is_kept(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `DraftIdentityTests.test_a_draft_with_no_identity_at_all_is_refused(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `DraftIdentityTests.test_a_tested_playbook_keeps_its_behaviour(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `RecoveryTests.test_a_covered_refusal_is_withdrawn_and_noted(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `RecoveryTests.test_an_unrelated_partial_is_kept(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `DefaultPlanTests.test_unmeterable_collectors_are_not_in_the_default_plan(self)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `DefaultPlanTests.test_wafw00f_is_admitted_by_transport_not_by_its_name(self)` | 91 | راجع التنفيذ والـcallers في الملف. |

## tests/test_target_budget.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_project(tmp: Path)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `TargetBudgetTests.test_save_get_and_cap(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `TargetBudgetTests.test_hosts_include_root_and_drop_cidr(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `TargetBudgetTests.test_auto_fuzz_keeps_explicit_port(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `TargetBudgetTests.test_reset_adaptive_clears_cooldown(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `AutoCheckInputTests.test_sqlmap_inputs_come_from_raw_json(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `AutoCheckInputTests.test_stored_session_cookie_is_host_port_bound(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `AutoCheckInputTests.test_unknown_allowlist_id_is_dropped(self)` | 92 | راجع التنفيذ والـcallers في الملف. |

## tests/test_target_map.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TargetMapTests.setUp(self)` | 14 | راجع التنفيذ والـcallers في الملف. |
| `TargetMapTests.tearDown(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `TargetMapTests.test_hierarchy_form_edge_and_finding(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `TargetMapTests.test_websocket_is_path_derived_without_fake_events(self)` | 66 | راجع التنفيذ والـcallers في الملف. |

## tests/test_tech_confidence.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TechConfidenceCase._service(self, url='http://shop.example.test:8080', hostname='shop.example.test')` | 21 | راجع التنفيذ والـcallers في الملف. |
| `TechConfidenceCase._tech(self, hid, svc, name, source, version=None)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `TechConfidenceCase._finding(self, hostname='shop.example.test', service_id=None)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `TechScoringTests.test_scores_weak_qualitative_and_two_engines(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `TechScoringTests.test_single_qualitative_indicator_is_point_seven(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `TechScoringTests.test_same_engine_repeats_are_not_independence(self)` | 64 | راجع التنفيذ والـcallers في الملف. |
| `TechScoringTests.test_unknown_source_counts_as_weak(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_two_services_one_host_get_only_their_family_pins(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_known_postgresql_blocks_mssql_probes(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_single_qualitative_is_below_threshold(self)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_unknown_service_stays_generic(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_conflict_falls_back_to_generic(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_weak_stray_does_not_block_pin(self)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_unregistered_playbook_is_generic_noop(self)` | 162 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_resolution_and_profile_are_read_only(self)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_prior_tier_never_becomes_confidence(self)` | 185 | راجع التنفيذ والـcallers في الملف. |
| `ProbeFamilyTests.test_applies_to_stays_fail_closed_while_generic_allowed(self)` | 203 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapProbeWiringTests._run_check(self, finding, url)` | 220 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapProbeWiringTests._run_check.fake_run(cmd, timeout=None, **kwargs)` | 223 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapProbeWiringTests.test_confident_mysql_pins_dbms_and_records_family(self)` | 235 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapProbeWiringTests.test_unknown_service_keeps_bounded_generic(self)` | 249 | راجع التنفيذ والـcallers في الملف. |
| `SqlmapProbeWiringTests.test_conflict_keeps_generic_and_notes_it(self)` | 256 | راجع التنفيذ والـcallers في الملف. |

## tests/test_tech_product_scope.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_tech(value: str, fid: int=1)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `TechProductTable.test_coyote_is_tomcat(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `TechProductTable.test_versioned_apache_is_httpd(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `TechProductTable.test_apache_http_server_is_httpd(self)` | 46 | راجع التنفيذ والـcallers في الملف. |
| `TechProductTable.test_named_products(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `TechProductTable.test_vendor_alone_names_no_product(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope.setUpClass(cls)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope._ids(self, value: str)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope.test_coyote_banner_does_not_guess_other_products(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope.test_plain_apache_banner_is_generic_only(self)` | 81 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope.test_httpd_banner_keeps_httpd_drafts(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope.test_struts_banner_keeps_struts_draft_only(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope.test_superset_banner_keeps_superset_draft_only(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope.test_product_specific_draft_cannot_use_vendor_token(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope.test_generic_banner_draft_is_not_product_scoped(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `TechProductScope.test_guard_only_applies_to_tech_findings(self)` | 127 | راجع التنفيذ والـcallers في الملف. |

## tests/test_tls_policy.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TruthyTests.test_only_true_and_yes_words_enable(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `InsecureDefaultHttpsTests.setUp(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `InsecureDefaultHttpsTests.tearDown(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `InsecureDefaultHttpsTests.test_disabled_is_a_noop(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `InsecureDefaultHttpsTests.test_restores_after_the_block(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `InsecureDefaultHttpsTests.test_exception_still_restores(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `InsecureDefaultHttpsTests.test_nested_blocks_restore_only_at_the_last_exit(self)` | 51 | راجع التنفيذ والـcallers في الملف. |

## tests/test_transport_profiles.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TransportProfileTests.test_hakrawler_loopback_env_passes_the_transport_half(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_hakrawler_foreign_env_is_not_a_metered_transport(self)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_hakrawler_without_env_is_blocked(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_hakrawler_unbounded_shape_is_blocked(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_httpx_profile_shape_passes_with_acceptance(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_httpx_profile_shape_is_transport_admitted(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_httpx_without_gateway_is_blocked(self)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_httpx_foreign_gateway_is_blocked(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_live_hosts_passes_the_gateway_into_httpx(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_live_hosts_passes_the_gateway_into_httpx.fake_run(cmd, **kw)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_live_hosts_without_gateway_sends_no_proxy(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `TransportProfileTests.test_live_hosts_without_gateway_sends_no_proxy.fake_run(cmd, **kw)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `MeteredDetectionTransportTests.test_sqlmap_is_admitted_by_its_loopback_gateway(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `MeteredDetectionTransportTests.test_sqlmap_depth_is_a_range_not_one_hardcoded_shape(self)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `MeteredDetectionTransportTests.test_ffuf_is_admitted_by_its_loopback_gateway(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `MeteredDetectionTransportTests.test_the_shell_injects_the_declared_gateway_without_a_tool_branch(self)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `MeteredDetectionTransportTests.test_the_shell_injects_the_declared_gateway_without_a_tool_branch.fake_run(argv, **kwargs)` | 136 | راجع التنفيذ والـcallers في الملف. |

## tests/test_unauth_access.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Response.__init__(self, status: int, payload, ctype: str='application/json')` | 23 | راجع التنفيذ والـcallers في الملف. |
| `_Response.read(self, *_args)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_Response.geturl(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__enter__(self)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_Response.__exit__(self, *_args)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_Fixture.__init__(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `_Fixture.__call__(self, req, timeout=10)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.setUp(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.tearDown(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests._run(self, routes, values=None)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.test_exposed_object_is_a_candidate_and_protected_is_not(self)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.test_template_is_filled_from_a_stored_identifier(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.test_query_identifier_is_checked(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.test_html_fallback_without_the_identifier_is_not_evidence(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.test_empty_json_is_not_evidence(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.test_vin_in_the_path_is_an_identifier(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.test_vin_placeholder_rejects_non_vin_values(self)` | 153 | راجع التنفيذ والـcallers في الملف. |
| `UnauthAccessTests.test_route_without_an_identifier_sends_nothing(self)` | 163 | راجع التنفيذ والـcallers في الملف. |

## tests/test_upload_logout_detectors.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_Stub.__init__(self, responder, host='example.test')` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__enter__.fake_http(method, url, **kw)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_Stub.__exit__(self, *exc)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest._run(self, responder, **inputs)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_confirmed_only_when_the_marker_is_served_back(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_confirmed_only_when_the_marker_is_served_back.responder2(method, url, kw)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_redirect_is_inconclusive_not_a_verdict(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_marker_absent_is_not_found(self)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_refused_gate_is_inconclusive(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_refused_gate_is_inconclusive.responder(method, url, kw)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_upload_only_sends_a_text_canary(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_upload_only_sends_a_text_canary.responder(method, url, kw)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_extra_form_fields_are_sent_but_the_file_stays_txt(self)` | 91 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_extra_form_fields_are_sent_but_the_file_stays_txt.responder(method, url, kw)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_unsafe_extra_field_name_is_refused(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `UploadCanaryTest.test_missing_url_is_error(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest._run(self, responder, **inputs)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_confirmed_when_old_cookie_survives_logout(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_confirmed_when_old_cookie_survives_logout.responder(method, url, kw)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_gated_replay_is_not_found(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_gated_replay_is_not_found.responder(method, url, kw)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_empty_baseline_is_inconclusive(self)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_empty_baseline_is_inconclusive.responder(method, url, kw)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_missing_cookie_is_inconclusive(self)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_missing_cookie_is_inconclusive.responder(method, url, kw)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_unverified_relogin_never_overwrites_the_session(self)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_unverified_relogin_never_overwrites_the_session.responder(method, url, kw)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_relogin_restores_the_session_after_logout(self)` | 201 | راجع التنفيذ والـcallers في الملف. |
| `LogoutInvalidationTest.test_relogin_restores_the_session_after_logout.responder(method, url, kw)` | 204 | راجع التنفيذ والـcallers في الملف. |

## tests/test_wayback_origin.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `WaybackOriginTest.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `WaybackOriginTest.tearDown(self)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `WaybackOriginTest.test_only_the_declared_scheme_host_and_port_are_kept(self)` | 20 | راجع التنفيذ والـcallers في الملف. |
| `WaybackOriginTest.test_without_declared_origin_the_legacy_filter_is_unchanged(self)` | 27 | راجع التنفيذ والـcallers في الملف. |

## tests/test_web_startup.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ProjectSummaryRobustnessTest.test_one_unreadable_project_does_not_500_the_list(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `InterruptedScanReconcileTest._age(self, db_path: Path, scan_id: int, *, pid: int, seconds_ago: float)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `InterruptedScanReconcileTest.test_a_dead_owner_with_an_old_heartbeat_is_closed(self)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `InterruptedScanReconcileTest.test_a_live_owner_with_a_fresh_heartbeat_is_never_closed(self)` | 95 | راجع التنفيذ والـcallers في الملف. |
| `InterruptedScanReconcileTest.test_a_dead_owner_that_ticked_just_now_is_left_alone(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `InterruptedScanReconcileTest.test_finished_scans_are_left_alone(self)` | 130 | راجع التنفيذ والـcallers في الملف. |

## tests/test_write_guard.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ProbeWriteTest.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `ProbeWriteTest.tearDown(self)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `ProbeWriteTest.test_writable_database_passes(self)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `ProbeWriteTest.test_readonly_wal_is_repaired_or_refused(self)` | 29 | راجع التنفيذ والـcallers في الملف. |

## tests/test_xpath_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `XPathProbeTests.setUp(self)` | 11 | راجع التنفيذ والـcallers في الملف. |
| `XPathProbeTests._run(self, baseline, quoted, code_a=200, code_b=200)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `XPathProbeTests._run.fake_http(method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `XPathProbeTests.test_quote_only_signal_is_confirmed(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `XPathProbeTests.test_clean_pair_is_not_found(self)` | 37 | راجع التنفيذ والـcallers في الملف. |
| `XPathProbeTests.test_baseline_error_cannot_be_attributed_to_the_quote(self)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `XPathProbeTests.test_unexplained_5xx_is_not_confirmed(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `XPathProbeTests.test_registry_and_input_spec_are_wired(self)` | 53 | راجع التنفيذ والـcallers في الملف. |

## tests/test_xxe_file_read.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_call(responses, **overrides)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `FileReadDifferentialTests.test_a_stable_difference_is_confirmed(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `FileReadDifferentialTests.test_identical_answers_are_not_a_finding(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `FileReadDifferentialTests.test_one_fixed_rejection_is_explained_as_a_filter(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `FileReadDifferentialTests.test_an_unstable_body_is_inconclusive(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `FileReadDifferentialTests.test_missing_template_never_guesses_one(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `FileReadDifferentialTests.test_empty_path_is_refused(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `FileReadDifferentialTests.test_two_runs_are_the_minimum(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `FileReadDifferentialTests.test_a_refused_mutation_is_inconclusive(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `PayloadShapeTests._sent(self, responses)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `PayloadShapeTests._sent.fake(method, url, **kwargs)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `PayloadShapeTests.test_the_doctype_name_comes_from_the_template_root(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `PayloadShapeTests.test_the_two_arms_use_the_same_entity_name(self)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `PayloadShapeTests.test_the_missing_arm_is_a_path_that_cannot_exist(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `PayloadShapeTests.test_the_existing_arm_is_the_default_non_sensitive_file(self)` | 108 | راجع التنفيذ والـcallers في الملف. |

