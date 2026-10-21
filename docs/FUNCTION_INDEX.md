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

## app/adapters.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `snapshot_path()` | 176 | راجع التنفيذ والـcallers في الملف. |
| `_empty_entry()` | 181 | راجع التنفيذ والـcallers في الملف. |
| `_load()` | 186 | راجع التنفيذ والـcallers في الملف. |
| `_save(data: dict)` | 207 | راجع التنفيذ والـcallers في الملف. |
| `_now()` | 214 | راجع التنفيذ والـcallers في الملف. |
| `_platform()` | 218 | راجع التنفيذ والـcallers في الملف. |
| `_digest(text: str)` | 222 | راجع التنفيذ والـcallers في الملف. |
| `marker_digest(name: str)` | 226 | A-30: digest of one tool's pinned verdict-marker literals. |
| `marker_pin_status(name: str)` | 232 | A-30: 'no-snapshot' \| 'unpinned' \| 'pinned' \| 'markers-changed'. |
| `_version(text: str)` | 245 | راجع التنفيذ والـcallers في الملف. |
| `is_introspection(cmd)` | 250 | راجع التنفيذ والـcallers في الملف. |
| `blocked_by_contract(cmd)` | 254 | Return the disabled adapter stem if cmd must not spawn, else None. |
| `probe(contract: Contract, timeout: int=15)` | 264 | Run the contract's bounded help probe. Local only, no target traffic. |
| `_verify_one(contract: Contract, force: bool=False)` | 298 | راجع التنفيذ والـcallers في الملف. |
| `verify(names, force: bool=False)` | 348 | Probe + snapshot-compare without policy side effects (no disabling). |
| `ensure(names, force: bool=False)` | 359 | verify() + drift policy: unsafe verdicts disable the adapter explicitly. |
| `ensure_collectors(collector_names)` | 385 | Pre-scan preflight: probe every unique executable the selected set uses. |
| `approve(name: str)` | 395 | Promote the observed snapshot to approved (explicit operator review). |
| `record_live_acceptance(names, evidence: str)` | 415 | Record REAL live verification. Deliberately explicit: nothing sets this |
| `live_verified(name: str)` | 431 | A-42 admission half: does this tool carry an operator live-acceptance note? |
| `report()` | 448 | راجع التنفيذ والـcallers في الملف. |
| `live_claim()` | 467 | Honest one-liner: never claims adapters were tested live without a note. |
| `disabled_names()` | 477 | راجع التنفيذ والـcallers في الملف. |
| `contract_disabled(names)` | 482 | Pure lookup (no probing): which of these adapters are disabled NOW? |
| `reset()` | 496 | Clear memory only; persisted disable decisions survive restart simulation. |
| `disabled_path()` | 504 | Installation-local state, alongside help snapshots; never a Git artifact. |
| `_known_stems()` | 509 | راجع التنفيذ والـcallers في الملف. |
| `_persisted_disabled(strict: bool=False)` | 514 | راجع التنفيذ والـcallers في الملف. |
| `_persist_disable(stem: str, disabled: bool, reason: str='')` | 537 | Transactional across processes; enabling requires readable committed state. |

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
| `fetch_well_known(project, host: str, label: str='well-known')` | 325 | Fetch the fixed .well-known set; endpoint-bearing JSON becomes operations. |
| `record(project, result: dict, scan_id: int | None=None)` | 383 | Persist operations: concrete paths become endpoints, templates stay findings. |
| `list_operations(project, limit: int=200)` | 424 | راجع التنفيذ والـcallers في الملف. |

## app/authcrawl.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_login_like(url: str)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `crawl(project, session_name: str, *, max_pages: int=MAX_AUTH_PAGES, max_depth: int=MAX_AUTH_DEPTH, on_item=None)` | 45 | Crawl one host while authenticated as ``session_name``. |
| `run_pair(project, name_a: str, name_b: str, *, max_pages: int=MAX_AUTH_PAGES, max_depth: int=MAX_AUTH_DEPTH, on_item=None)` | 154 | Crawl the same host as two sessions; the diff becomes matrix candidates. |
| `record_run(project, run: dict, scan_id: int | None=None, finish: bool=True)` | 179 | Persist crawled endpoints and diff candidates under one scan row. |

## app/authz.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `mutate_known_id(url, mutation)` | 13 | One explicitly selected query parameter; never enumerate unknown IDs. |
| `plan(project, inputs)` | 65 | Validate the complete matrix before any network activity. |
| `execute(finding, inputs, project)` | 163 | راجع التنفيذ والـcallers في الملف. |

## app/budget.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `store_path()` | 23 | راجع التنفيذ والـcallers في الملف. |
| `identity(url, headers=None)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `process_alive(pid)` | 41 | Unknown/access denied is alive; never reclaim an unproven live permit. |
| `Budget.__init__(self, path=None, clock=time.time, sleep=time.sleep)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `Budget.connect(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `Budget.transaction(self)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `Budget.state(self, con, host, now)` | 99 | راجع التنفيذ والـcallers في الملف. |
| `Budget.save(self, con, host, state)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `Budget.event(self, con, host, kind, details)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `Budget.try_acquire(self, host, source, context=None)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `Budget.acquire(self, host, source, context=None, max_wait=125)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `Budget.group_capacity(self, host, count)` | 162 | Read configured group limits; preview never changes a host budget. |
| `Budget.reserve_group(self, host, sources, context=None, max_wait=10)` | 170 | Atomically charge and reserve ALL permits, never a partial group. |
| `Budget.claim_reserved(self, token, host, source)` | 203 | One-use transport claim, bound to owner, host and request profile. |
| `Budget.cancel_reservations(self, tokens)` | 220 | Release unsent slots, without refunding tokens or inventing responses. |
| `Budget.finish(self, token, status=None, headers=None, body=b'', error=False)` | 230 | راجع التنفيذ والـcallers في الملف. |
| `Budget.configure(self, host, rate=2, burst=2, inflight=2)` | 291 | راجع التنفيذ والـcallers في الملف. |
| `Budget.snapshot(self)` | 313 | راجع التنفيذ والـcallers في الملف. |
| `detect_signal(status, body=b'', previous_status=None)` | 328 | راجع التنفيذ والـcallers في الملف. |

## app/budget_http.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `BudgetTransport.do_open(self, connection, req, **kwargs)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `handlers(context=None)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `provider_urlopen(url, *args, **kwargs)` | 79 | Separate per-provider quota; redirects cannot escape the named provider. |

## app/budget_io.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `unsupported(label)` | 9 | راجع التنفيذ والـcallers في الملف. |
| `dns_call(function, *args, resolver=None, **kwargs)` | 16 | Resolve through nameserver transports that charge every UDP/TCP query. |
| `dns_call.Nameserver.query(self, *query_args, **query_kwargs)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `tcp_connection(address, timeout)` | 68 | One TCP/TLS probe connection, held for its whole lifetime (not HTTP). |

## app/chat.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `run_conversation(question: str, project: str='', *, allow_control: bool=False, allow_propose: bool=False, writeup: str='', source: str='operator chat message', session_id: str='', request_id: str='')` | 90 | Run a bounded tool loop; history and action authority come from server-side UI context. |
| `run_conversation.finish(answer, error=False)` | 120 | راجع التنفيذ والـcallers في الملف. |

## app/checks.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `needs_second_confirmation(playbook_id: str)` | 87 | Flag-driven (schema field on the playbook file), legacy set as fallback. |
| `CheckResult.audit_line(self, playbook_id: str, approved_by: str)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `_now()` | 149 | راجع التنفيذ والـcallers في الملف. |
| `_redact(text: str, secrets: list[str])` | 153 | A-14: mask every operand secret in the encodings evidence can carry. |
| `_input_secrets(inputs: dict)` | 181 | Scrub operand credentials, cookie components and protected canaries. |
| `_cap_with_note(text: str, note: str='')` | 193 | EVIDENCE_CAP prose cap that preserves a trailing artifact pointer. |
| `_response_excerpt(status: int, headers: dict[str, str], body: str)` | 201 | Bounded, credential-masked HTTP response summary for CheckResult. |
| `_persist_tool_artifact(project: Project, tool_name: str, text: str, secrets: list[str] | None=None)` | 207 | Persist the FULL output of one tool run; project-relative POSIX path. |
| `_NoRedirect.redirect_request(self, req, fp, code, msg, headers, newurl)` | 239 | راجع التنفيذ والـcallers في الملف. |
| `_http(method: str, url: str, headers: dict[str, str] | None=None, body: bytes | None=None, timeout: int=REQ_TIMEOUT, follow_redirects: bool=True, capture: list[HTTPExchange] | None=None)` | 243 | One raw HTTP request. Returns (status, lowercased headers, body head). |
| `_http.ScopedRedirect.redirect_request(self, req, fp, code, msg, headers, newurl)` | 269 | راجع التنفيذ والـcallers في الملف. |
| `_http._record(status: int, resp_headers: dict[str, str], raw: str)` | 283 | راجع التنفيذ والـcallers في الملف. |
| `_base_url(host: str)` | 307 | Prefer https, fall back to http. None if host is unreachable. |
| `_tls_info(host: str, port: int=443)` | 319 | Pure-stdlib TLS handshake facts. Raises OSError/ssl.SSLError on fail. |
| `_detection_tls_context()` | 345 | One-purpose TLS context for the weak-SSL DETECTION probe only. |
| `_https_ports(project: Project, host: str)` | 370 | HTTPS ports live_hosts/port_scan actually saw (never just 443). |
| `check_http_methods_xst(finding: dict, inputs: dict, project: Project)` | 403 | راجع التنفيذ والـcallers في الملف. |
| `check_http_methods_xst.tie(result: CheckResult)` | 421 | راجع التنفيذ والـcallers في الملف. |
| `check_heartbleed_weak_ssl(finding: dict, inputs: dict, project: Project)` | 445 | راجع التنفيذ والـcallers في الملف. |
| `check_shellshock_cgi(finding: dict, inputs: dict, project: Project)` | 492 | راجع التنفيذ والـcallers في الملف. |
| `check_shellshock_cgi.tie(result: CheckResult)` | 517 | راجع التنفيذ والـcallers في الملف. |
| `_b64url_json(segment: str)` | 540 | راجع التنفيذ والـcallers في الملف. |
| `_b64url(obj: dict)` | 547 | راجع التنفيذ والـcallers في الملف. |
| `check_jwt_alg_none(finding: dict, inputs: dict, project: Project)` | 552 | A-6: anonymous and invalid-signature controls before unsigned twins. |
| `check_jwt_alg_none.request(label, bearer=None)` | 570 | راجع التنفيذ والـcallers في الملف. |
| `check_jwt_alg_none.result(verdict, summary, sample=None)` | 579 | راجع التنفيذ والـcallers في الملف. |
| `check_otp_rate_limit(finding: dict, inputs: dict, project: Project)` | 615 | راجع التنفيذ والـcallers في الملف. |
| `check_timing_user_enum(finding: dict, inputs: dict, project: Project)` | 681 | راجع التنفيذ والـcallers في الملف. |
| `check_oauth_redirect(finding: dict, inputs: dict, project: Project)` | 777 | راجع التنفيذ والـcallers في الملف. |
| `check_oauth_redirect._location_facts(loc: str)` | 805 | (hostname, marker path?, real code= param?) for a Location header. |
| `check_session_fixation(finding: dict, inputs: dict, project: Project)` | 874 | راجع التنفيذ والـcallers في الملف. |
| `_parse_cookies(header_value: str)` | 979 | راجع التنفيذ والـcallers في الملف. |
| `_tag_attrs(tag: str)` | 1011 | راجع التنفيذ والـcallers في الملف. |
| `fetch_form_state(url: str, project: Project, timeout: int=15)` | 1019 | GET a form page → (cookies, hidden_fields). |
| `_cookie_header(jar: dict[str, str])` | 1062 | راجع التنفيذ والـcallers في الملف. |
| `_merge_set_cookie(jar: dict[str, str], headers: dict[str, str])` | 1068 | Fold a response's Set-Cookie into the jar (names kept, values capped). |
| `check_password_spray(finding: dict, inputs: dict, project: Project)` | 1076 | Credential spray with Hard Rule 3 enforced in code, not just UI. |
| `_looks_authenticated(code: int, headers: dict, body: str)` | 1173 | Heuristic, documented as such: granted looks different from denied. |
| `_checked_host(url: str, project: Project, finding_host: str)` | 1205 | Scope-gate a check URL. Returns the hostname or raises CheckResult-shaped errors. |
| `_run_detection_tool(finding: dict, project: Project, url: str, cmd: list[str], timeout: int, tool_name: str, install_hint: str, decide, cmd_alt: list[str] | None=None, alt_note: str='', secrets: list[str] | None=None)` | 1214 | Shared shell-out spine for the loud INPVAL checks. |
| `_run_detection_tool.stamp(result: CheckResult, artifact: str, note: str='')` | 1242 | Attach the artifact pointer + enforce the prose cap. |
| `_shell_blocked(res)` | 1302 | Crisp message when the gate refused before the tool ever ran (A-42). |
| `_tool_flag_drift(returncode: int, output: str)` | 1319 | CLI flag-rejection fingerprints across common parsers. |
| `_operator_cookie(inputs: dict, flag: str='--cookie')` | 1337 | Operator-supplied session cookie for the loud INPVAL tool checks. |
| `_in_house_cookie_header(inputs: dict, cookie_args: list[str], jar: dict)` | 1380 | Cookie header for the in-house probes (values only ride the wire). |
| `_probe_get(url: str, param: str, payload: str, cookie_header: str, exchanges: list)` | 1393 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe(finding: dict, project: Project, url: str, param: str, cookie_header: str, cookie_note: str, reason: str)` | 1402 | Bounded SQLi controls: preserve original value, repeat positives (<=6 GETs). |
| `_sqli_in_house_probe.semantic(body, payload)` | 1413 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.semantic.Text.__init__(self)` | 1416 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.semantic.Text.handle_starttag(self, tag, attrs)` | 1418 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.semantic.Text.handle_endtag(self, tag)` | 1421 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.semantic.Text.handle_data(self, data)` | 1424 | راجع التنفيذ والـcallers في الملف. |
| `_sqli_in_house_probe.result(verdict: str, summary: str, sent: int)` | 1444 | راجع التنفيذ والـcallers في الملف. |
| `_xss_in_house_probe(finding: dict, project: Project, url: str, param: str, cookie_header: str, cookie_note: str, reason: str)` | 1492 | 3-request reflection probe (dalfox unavailable/blocked path). |
| `_external_tool_unavailable(result: CheckResult)` | 1551 | راجع التنفيذ والـcallers في الملف. |
| `_sqlmap_request_file(url: str, cookie_header: str='')` | 1557 | A-11: write the raw request to a temp file for `sqlmap -r`. |
| `check_sqlmap_injection(finding: dict, inputs: dict, project: Project)` | 1581 | sqlmap detection-only (level 1, risk 1) against one operator URL+param. |
| `check_sqlmap_injection._decide(technique_note: str)` | 1633 | راجع التنفيذ والـcallers في الملف. |
| `check_sqlmap_injection._decide.decide(out: str, host: str, timeout: int)` | 1634 | راجع التنفيذ والـcallers في الملف. |
| `check_dalfox_xss(finding: dict, inputs: dict, project: Project)` | 1695 | dalfox reflected/DOM XSS detection against one operator URL+param. |
| `check_dalfox_xss.decide(out: str, host: str, timeout: int)` | 1734 | راجع التنفيذ والـcallers في الملف. |
| `check_ssti_probe(finding: dict, inputs: dict, project: Project)` | 1772 | Polyglot SSTI detection with a FIXED 4-payload set (pure Python, no binary). |
| `check_ssti_probe.send(payload: str)` | 1799 | راجع التنفيذ والـcallers في الملف. |
| `check_commix_injection(finding: dict, inputs: dict, project: Project)` | 1847 | commix detection mode (timing/OOB confirmation only, never a shell). |
| `check_commix_injection.decide(out: str, host: str, timeout: int)` | 1891 | راجع التنفيذ والـcallers في الملف. |
| `check_smuggling_probe(finding: dict, inputs: dict, project: Project)` | 1922 | smuggler.py CL.TE/TE.CL detection probes (high-FP class: confirm twice). |
| `check_smuggling_probe.decide(out: str, host: str, timeout: int)` | 1935 | راجع التنفيذ والـcallers في الملف. |
| `_smuggler_install_hint()` | 1957 | راجع التنفيذ والـcallers في الملف. |
| `_smuggler_entry()` | 1963 | Locate smuggler.py without hardcoding one operator's home layout. |
| `_oast_scan_context(project: Project, finding: dict, url: str)` | 2004 | (scan_id, service_id) for oast.new_probe from a scan-bound finding. |
| `_oast_wait_for_event(project: Project, session_id: str, token: str)` | 2019 | Bounded poll of one OAST session; -> (event_row_for_token, poll_failed). |
| `_with_param(url: str, param: str, value: str)` | 2042 | Replace one query parameter's value (append when absent). |
| `check_ssrf_probe(finding: dict, inputs: dict, project: Project)` | 2055 | راجع التنفيذ والـcallers في الملف. |
| `check_ssrf_probe.replace_param(value: str)` | 2072 | راجع التنفيذ والـcallers في الملف. |
| `check_ssrf_probe.tie(result: CheckResult)` | 2077 | راجع التنفيذ والـcallers في الملف. |
| `check_xxe_probe(finding: dict, inputs: dict, project: Project)` | 2202 | راجع التنفيذ والـcallers في الملف. |
| `check_xxe_probe.tie(result: CheckResult)` | 2255 | راجع التنفيذ والـcallers في الملف. |
| `check_lfi_traversal_probe(finding: dict, inputs: dict, project: Project)` | 2296 | راجع التنفيذ والـcallers في الملف. |
| `_graphql_type_names(body: str)` | 2372 | Schema type names when the body is a real introspection answer. |
| `check_graphql_introspection(finding: dict, inputs: dict, project: Project)` | 2388 | راجع التنفيذ والـcallers في الملف. |
| `check_open_redirect(finding: dict, inputs: dict, project: Project)` | 2451 | Bounded (<=3 requests) open-redirect probe on one chosen parameter. |
| `check_open_redirect._location_host(loc: str)` | 2483 | راجع التنفيذ والـcallers في الملف. |
| `check_cors_live_probe(finding: dict, inputs: dict, project: Project)` | 2539 | Observe origin/credential policy; protected data access needs its own proof. |
| `check_cors_live_probe.result(verdict, summary, exchange=None)` | 2551 | راجع التنفيذ والـcallers في الملف. |
| `_cookie_issue(namelist: list[str], https: bool)` | 2596 | (hard issues, soft notes) from Set-Cookie header text(s), names only. |
| `check_transport_hygiene(finding: dict, inputs: dict, project: Project)` | 2617 | Cookie attributes + CSP + HSTS on one live URL (<=2 requests). |
| `_has_token(body: str, headers: dict[str, str], token: str)` | 2726 | راجع التنفيذ والـcallers في الملف. |
| `_cache_signal(headers: dict[str, str])` | 2730 | (observed shared-cache HIT, human-readable evidence). |
| `check_cache_poisoning_probe(finding: dict, inputs: dict, project: Project)` | 2754 | Detection of unkeyed-header cache poisoning (4 GETs). |
| `check_cache_poisoning_probe.result(verdict, summary, exchange=None)` | 2797 | راجع التنفيذ والـcallers في الملف. |
| `check_upload_probe(finding: dict, inputs: dict, project: Project)` | 2889 | راجع التنفيذ والـcallers في الملف. |
| `check_iis_shortname(finding: dict, inputs: dict, project: Project)` | 3034 | راجع التنفيذ والـcallers في الملف. |
| `check_price_tamper_reflect(finding: dict, inputs: dict, project: Project)` | 3088 | A-37: bounded (2 requests) price-parameter reflect/compare probe. |
| `check_price_tamper_reflect._json_total(body: str)` | 3142 | راجع التنفيذ والـcallers في الملف. |
| `_validated_cookie_header(raw: str)` | 3202 | راجع التنفيذ والـcallers في الملف. |
| `check_session_invalidation(finding: dict, inputs: dict, project: Project)` | 3209 | Replay an old own-account session against a private canary and controls. |
| `check_session_invalidation.result(verdict, summary)` | 3232 | راجع التنفيذ والـcallers في الملف. |
| `needs_input(playbook_id: str)` | 3585 | راجع التنفيذ والـcallers في الملف. |
| `is_automated(playbook_id: str)` | 3589 | راجع التنفيذ والـcallers في الملف. |
| `prefill_fields(finding: dict, fields: list[InputField])` | 3593 | A-26: derive approve-form defaults from the finding's own raw_json. |
| `_validate_inputs(playbook_id: str, inputs: dict)` | 3641 | Returns an error string, or None when inputs are acceptable. |
| `run_check(project: Project, match_id: int, playbook_id: str, finding: dict, inputs: dict, approved_by: str)` | 3674 | Central runner: scope first, approve, execute, audit. Never raises. |
| `_audit(project: Project, match_id: int, playbook_id: str, approved_by: str, result: CheckResult, secrets: list[str], executed: bool=True)` | 3780 | Write the audit trail. executed=False = blocked BEFORE anything ran |
| `record_manual_verdict(project: Project, match_id: int, playbook_id: str, verdict: Verdict, note: str, approved_by: str)` | 3802 | For checks with no automation (or assisted ones the operator ran by |

## app/cli.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `build_parser()` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_print_dry_run(preview: dict)` | 55 | راجع التنفيذ والـcallers في الملف. |
| `_apply_nuclei_opts(project, args)` | 73 | Persist explicit --nuclei-dast/--no-... toggles to project_meta. |
| `_print_suggestions(project, scan_id: int)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `main(argv: list[str] | None=None)` | 124 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/__init__.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/collectors/_jsparse.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_attr_re(tag: str, attr: str)` | 26 | راجع التنفيذ والـcallers في الملف. |
| `_attr_val(m: 're.Match')` | 40 | راجع التنفيذ والـcallers في الملف. |
| `_clean(raw: str)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `extract_refs(text: str, page_url: str, is_js: bool)` | 67 | All outbound http(s) references in an HTML page or a JS file. |
| `extract_refs.add(kind: str, raw: str)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `extract_secrets(text: str)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `host_of(url: str)` | 189 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/_shell.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ShellResult.__post_init__(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_bounded_profile(cmd)` | 53 | True when cmd is the pinned bounded detection shape for its binary. |
| `budget_blocked(cmd)` | 71 | No installed binary is evidence that its requests share our bucket. |
| `which(tool: str)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `run(cmd: list[str], timeout: int=180, cwd: Path | None=None, env: dict[str, str] | None=None, input_text: str | None=None)` | 96 | Run cmd, capturing output. Missing binary -> structured result, no raise. |
| `run_streaming(cmd: list[str], on_line: Callable[[str], None] | None=None, timeout: int=180, cwd: Path | None=None)` | 149 | Same contract as run(), but calls on_line(line) as each stdout line |
| `run_streaming._pump_stdout()` | 186 | راجع التنفيذ والـcallers في الملف. |
| `run_streaming._pump_stderr()` | 198 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/broken_links_check.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_resolves(host: str)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `_cname_of(host: str)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `_linked_from(db_path: Path, hostname: str)` | 58 | Where was this hostname referenced? source + evidence snippet. |
| `_already_flagged(db_path: Path, hostname: str)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 88 | راجع التنفيذ والـcallers في الملف. |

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

## app/collectors/crawler.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pair(url, project)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_external(engine, host, project, workdir)` | 37 | Require installed-tool scope/redirect flags; never silently use unsafe defaults. |
| `_fetch_text(url)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `_python(host, project)` | 92 | Breadth-first crawl including sitemap locs; depth 2, pages 40, 5 req/s. |
| `merge_results(results)` | 131 | Map (host,URL) to all discovery sources; retain legacy path-only input, before persistence or UI events. |
| `run(project: Project, workdir: Path, on_item=None)` | 140 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/dns_enum.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_via_dnsx(hosts: list[str], workdir: Path)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `_via_python(hosts: list[str])` | 47 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 66 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/dns_recon.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_prior_a_records(db_path: Path)` | 31 | Hostname -> A IPs from dns_enum's persisted findings (kind=dns_record). |
| `_nameservers(root: str)` | 58 | NS hostnames for root: dnsx -ns first, dnspython fallback. |
| `_try_axfr(ns_host: str, zone: str)` | 78 | Zone names from one nameserver, or None (refused/unreachable/error). |
| `check_axfr(project: Project, root: str)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `asn_info(ip: str)` | 115 | ASN/org/prefix for one IP: asnmap first, else free BGPView JSON API. |
| `ptr_sweep(ip: str, cap: int=PTR_CAP_PER_RANGE)` | 146 | /24 PTR sweep around one seen IP (bounded). Returns [(ip, ptr)]. |
| `ptr_sweep.one(addr: str)` | 158 | راجع التنفيذ والـcallers في الملف. |
| `_rrsets(host: str, rdtype: str)` | 172 | dnsx flag per type if present, else dnspython. [] on any failure. |
| `_is_related(ptr: str, root: str, host: str)` | 193 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 199 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/favicon_cms.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `favicon_hash(content: bytes)` | 65 | Shodan-style hash. Raises ImportError without mmh3, ValueError if empty. |
| `_get(url: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `detect_cms(body: str, code: int, probe_200s: list[str])` | 88 | Pure signature match (unit-testable). Returns [(product, version?)]. |
| `run(project: Project, workdir: Path)` | 104 | راجع التنفيذ والـcallers في الملف. |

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
| `_base_for(host: str)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `_alive_targets(project: Project)` | 60 | Probe alive hosts first; when liveness is still unknown (e.g. this |
| `run(project: Project, workdir: Path)` | 74 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/js_analysis.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_is_noise(hostname: str)` | 87 | راجع التنفيذ والـcallers في الملف. |
| `_same_root(candidate: str, root: str)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `_fetch(url: str)` | 97 | Returns (final_url, lowercased headers, body head ≤ MAX_BYTES). |
| `_base_for(host: str, cache: dict[str, str | None])` | 110 | راجع التنفيذ والـcallers في الملف. |
| `_katana_supported()` | 125 | Flags the installed katana actually supports, or None if absent. |
| `_via_katana(project: Project, root: str, bases: list[tuple[str, str]])` | 139 | katana -jc -kf -fx discovery per host; None when the tier is unavailable. |
| `_sourcemap_url(js_body: str, js_url: str)` | 185 | Matching .map URL from the trailer comment, else the sibling guess. |
| `_sourcemap_paths(map_body: str, map_url: str)` | 204 | Original (host, path) pairs from a source-map's `sources` array. |
| `_safe_relative(source: str)` | 236 | Traversal-safe relative store path for a reconstructed source, or None. |
| `reconstruct_sources(workdir: Path, host: str, map_url: str, map_body: str)` | 260 | Write a map's sourcesContent into the project store as evidence. |
| `run(project: Project, workdir: Path)` | 332 | راجع التنفيذ والـcallers في الملف. |
| `run.host_id(hostname: str)` | 348 | راجع التنفيذ والـcallers في الملف. |
| `run.emit_endpoint(target_host: str, url: str, via: str)` | 361 | Phase 14.1: same-root JS references are ALSO endpoint discovery. |
| `run.record(source_host: str, ref: _jsparse.Ref)` | 391 | راجع التنفيذ والـcallers في الملف. |
| `run.handle_response(source_host: str, url: str, headers: dict, body: str)` | 419 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/live_hosts.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_cache_headers(headers)` | 31 | Case-insensitive subset of CACHE_SIGNAL_HEADERS with non-empty values. |
| `has_cache_signal(raw_json)` | 45 | True when this live_host row recorded a cache-related response header. |
| `_via_httpx(hosts: list[str], workdir: Path)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `_fetch(url: str)` | 119 | Returns (status, server_header, title, cache_headers). |
| `_via_python(hosts: list[str])` | 136 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 173 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/mail_hygiene.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_txt_all(name: str)` | 43 | All TXT strings for name (dnspython). [] on absent records; transient errors fail the collector. |
| `grade_spf(records: list[str])` | 67 | (verdict, detail). verdict in {missing, weak, strong}. |
| `grade_dmarc(records: list[str])` | 81 | (verdict, detail). verdict in {missing, gap, healthy}. |
| `run(project: Project, workdir: Path)` | 95 | راجع التنفيذ والـcallers في الملف. |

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
| `_param_names()` | 44 | راجع التنفيذ والـcallers في الملف. |
| `_get(url: str)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `_arjun(url: str, workdir: Path, tag: str)` | 68 | Returns confirmed param names, None if arjun unusable here. |
| `_arjun.walk(node)` | 85 | راجع التنفيذ والـcallers في الملف. |
| `_miner(base: str, path: str, names: list[str], budget: list[int], lock: threading.Lock)` | 100 | Reflection miner, 16-way parallel. budget[0] caps probes for THIS host. |
| `_miner.one(name: str)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `run.base_for(host: str)` | 156 | راجع التنفيذ والـcallers في الملف. |

## app/collectors/port_scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_full_range()` | 42 | راجع التنفيذ والـcallers في الملف. |
| `_vuln_scripts()` | 47 | راجع التنفيذ والـcallers في الملف. |
| `_targets(project: Project)` | 52 | Alive hosts first (a dead host's filtered ports just burn timeouts). |
| `_naabu(hosts: list[str], workdir: Path)` | 71 | Returns {host: [ports]} or None if naabu is missing. |
| `_nmap_versions(host: str, ports: list[int])` | 100 | nmap -sV over known-open ports. Returns [(port, service, version, script_evidence)]. |
| `_stdlib_scan(host: str)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `_stdlib_scan.probe(port: int)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `run(project: Project, workdir: Path)` | 158 | راجع التنفيذ والـcallers في الملف. |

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
| `_via_httpx_td(hosts: list[str], workdir: Path)` | 47 | httpx -td technology detection. None = binary missing (caller keeps |
| `_probe(host: str)` | 95 | Returns (headers dict, body head). Raises OSError/ValueError on fail. |
| `run(project: Project, workdir: Path)` | 115 | راجع التنفيذ والـcallers في الملف. |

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
| `split_url(url: str)` | 37 | Absolute URL -> (host, path) or None when unusable. |
| `_via_waymore(host: str, workdir: Path)` | 51 | Wayback+OTX+CommonCrawl. None = missing/failed (fall through). |
| `_via_waybackurls(host: str)` | 71 | راجع التنفيذ والـcallers في الملف. |
| `_via_cdx(host: str)` | 81 | Direct CDX API (stdlib). [] on any failure — the always-works tier. |
| `run(project: Project, workdir: Path)` | 102 | راجع التنفيذ والـcallers في الملف. |

## app/config.py

| الدالة / method | السطر | الوصف |
|---|---:|---|

## app/db.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ensure_scan_checkpoints_started(db_path: Path)` | 183 | Guarded ALTER for pre-Phase-10 project DBs (same pattern as the |
| `now_iso()` | 202 | راجع التنفيذ والـcallers في الملف. |
| `get_conn(db_path: Path)` | 206 | راجع التنفيذ والـcallers في الملف. |
| `init_project_db(db_path: Path)` | 212 | راجع التنفيذ والـcallers في الملف. |
| `set_meta(db_path: Path, key: str, value: str)` | 226 | راجع التنفيذ والـcallers في الملف. |
| `create_scan(db_path: Path)` | 239 | راجع التنفيذ والـcallers في الملف. |
| `finish_scan(db_path: Path, scan_id: int, status: str)` | 251 | راجع التنفيذ والـcallers في الملف. |
| `upsert_host(db_path: Path, hostname: str, parent_domain: str, scan_id: int, is_root: bool=False, status: str | None=None)` | 263 | راجع التنفيذ والـcallers في الملف. |
| `set_host_status(db_path: Path, hostname: str, status: str, scan_id: int)` | 305 | راجع التنفيذ والـcallers في الملف. |
| `list_hostnames(db_path: Path)` | 317 | راجع التنفيذ والـcallers في الملف. |
| `add_endpoint(db_path: Path, host_id: int, path: str, scan_id: int, source: str | None=None, method: str | None=None, url: str | None=None, service_id: int | None=None)` | 331 | راجع التنفيذ والـcallers في الملف. |
| `add_tech(db_path: Path, host_id: int, software_name: str, version: str | None, source: str | None, service_id: int | None=None)` | 338 | راجع التنفيذ والـcallers في الملف. |
| `add_finding(db_path: Path, scan_id: int, host_id: int, endpoint_id: int | None, category: str, kind: str, value: str, raw_json: str | None, service_id: int | None=None)` | 359 | راجع التنفيذ والـcallers في الملف. |
| `count_table(db_path: Path, table: str)` | 418 | راجع التنفيذ والـcallers في الملف. |
| `tech_rows_for_test(db_path: Path)` | 432 | Small helper used by manual verification, not by scans. |
| `get_scan_findings(db_path: Path, scan_id: int)` | 445 | All findings of one scan, with hostname + endpoint path joined in. |
| `add_match(db_path: Path, finding_id: int, playbook_id: str, status: str, result: str | None=None, approved_by: str | None=None)` | 462 | راجع التنفيذ والـcallers في الملف. |
| `get_suggestions_for_scan(db_path: Path, scan_id: int)` | 487 | Suggested matches of one scan, for CLI/terminal display (Phase 2). |
| `get_meta(db_path: Path, key: str)` | 507 | راجع التنفيذ والـcallers في الملف. |
| `list_scans(db_path: Path, limit: int=50)` | 518 | راجع التنفيذ والـcallers في الملف. |
| `get_scan(db_path: Path, scan_id: int)` | 530 | راجع التنفيذ والـcallers في الملف. |
| `get_finding(db_path: Path, finding_id: int)` | 542 | راجع التنفيذ والـcallers في الملف. |
| `query_findings(db_path: Path, category: str | None=None, kind: str | None=None, scan_id: int | None=None, q: str | None=None, limit: int=500)` | 558 | راجع التنفيذ والـcallers في الملف. |
| `list_endpoints_for_host(db_path: Path, hostname: str)` | 594 | راجع التنفيذ والـcallers في الملف. |
| `list_endpoints_for_scan(db_path: Path, scan_id: int)` | 608 | Endpoints first seen in one scan (for the live-scan tabs). |
| `list_matches(db_path: Path, status: str | None=None)` | 623 | راجع التنفيذ والـcallers في الملف. |
| `get_match(db_path: Path, match_id: int)` | 644 | راجع التنفيذ والـcallers في الملف. |
| `set_match_approved(db_path: Path, match_id: int, approved_by: str)` | 664 | راجع التنفيذ والـcallers في الملف. |
| `set_match_rejected(db_path: Path, match_id: int, approved_by: str)` | 677 | راجع التنفيذ والـcallers في الملف. |
| `set_match_executed(db_path: Path, match_id: int, result: str)` | 690 | راجع التنفيذ والـcallers في الملف. |
| `approved_playbook_kinds(db_path: Path)` | 702 | A-23 force-list: (playbook_id, finding kind) pairs this project has |
| `append_match_note(db_path: Path, match_id: int, note: str)` | 718 | Append to result WITHOUT changing status — for blocked (never-ran) checks. |
| `_ensure_skill_tables(db_path: Path)` | 736 | New tables (IF NOT EXISTS via SCHEMA on init) + guarded ALTER for the |
| `bump_playbook_stat(db_path: Path, playbook_id: str, tech_key: str, field: str)` | 773 | Increment one counter (only on real transitions — never on render). |
| `get_playbook_stats(db_path: Path, playbook_id: str)` | 793 | tech_key -> {suggested, executed, confirmed, rejected} for one playbook. |
| `get_all_playbook_stats(db_path: Path)` | 806 | One query for the matcher: (playbook_id, tech_key) -> counts. |
| `add_playbook_experience(db_path: Path, playbook_id: str, tech: str, marker: str)` | 822 | Fingerprint from a CONFIRMED check (marker already redacted + capped). |
| `set_match_tech_snapshot(db_path: Path, match_id: int, snapshot: str, service_id=None)` | 845 | راجع التنفيذ والـcallers في الملف. |
| `prior_executions(db_path: Path, hostname: str, playbook_id: str, service_id=None)` | 856 | Executed rows for one host×playbook (verdict lives in the audit text). |
| `match_exists(db_path: Path, finding_id: int, playbook_id: str)` | 872 | True when a match row already exists (keeps suggested++ idempotent). |
| `_ensure_fuzz_columns(db_path: Path)` | 902 | Guarded ALTERs for pre-Phase-12 fuzz tables (same pattern as |
| `_ensure_presets(db_path: Path)` | 938 | راجع التنفيذ والـcallers في الملف. |
| `create_preset(db_path: Path, name: str, target_template: str, mode: str, lists1: list[str], lists2: list[str] | None, rate: int, recursion_depth: int=2, content_check: str | None=None, options: dict | None=None)` | 947 | راجع التنفيذ والـcallers في الملف. |
| `list_presets(db_path: Path)` | 990 | راجع التنفيذ والـcallers في الملف. |
| `get_preset(db_path: Path, preset_id: int)` | 1000 | راجع التنفيذ والـcallers في الملف. |
| `delete_preset(db_path: Path, preset_id: int)` | 1011 | راجع التنفيذ والـcallers في الملف. |
| `tech_for_host(db_path: Path, hostname: str)` | 1022 | Tech rows of one host — checks cross-reference these (e.g. OpenSSL). |
| `current_scan_id(db_path: Path)` | 1039 | راجع التنفيذ والـcallers في الملف. |
| `list_endpoints(db_path: Path, limit: int=300)` | 1052 | راجع التنفيذ والـcallers في الملف. |
| `upsert_unconfirmed_host(db_path: Path, hostname: str, scan_id: int | None)` | 1066 | Hard Rule 6: off-domain references become 'unknown' hosts, never silent. |
| `add_relationship(db_path: Path, source_host_id: int, target_host_id: int | None, kind: str, evidence: str | None, scan_id: int | None, source_service_id: int | None=None, target_service_id: int | None=None)` | 1089 | Persist a service-attributed edge without guessing legacy identities. |
| `list_relationships(db_path: Path)` | 1121 | راجع التنفيذ والـcallers في الملف. |
| `host_finding_summary(db_path: Path)` | 1138 | One row per host: status + finding count per WSTG category (for graph). |
| `create_fuzz_job(db_path: Path, target: str, mode: str, keyword1: str, keyword2: str | None, lists_1: list[str], lists_2: list[str] | None, rate: int, approved_by: str, recursion_depth: int=2, content_check: str | None=None, options: dict | None=None)` | 1163 | راجع التنفيذ والـcallers في الملف. |
| `get_fuzz_job(db_path: Path, job_id: int)` | 1192 | راجع التنفيذ والـcallers في الملف. |
| `list_fuzz_jobs(db_path: Path, limit: int=50)` | 1202 | راجع التنفيذ والـcallers في الملف. |
| `finish_fuzz_job(db_path: Path, job_id: int, status: str, engine: str, hits: int, suggestions: int)` | 1211 | راجع التنفيذ والـcallers في الملف. |
| `mark_checkpoint_done(db_path: Path, scan_id: int, collector_name: str)` | 1227 | راجع التنفيذ والـcallers في الملف. |
| `checkpoint_done(db_path: Path, scan_id: int)` | 1242 | راجع التنفيذ والـcallers في الملف. |
| `mark_checkpoint_started(db_path: Path, scan_id: int, collector_name: str)` | 1253 | Record started_at when a tier is submitted. Refreshes the timestamp on |
| `collector_duration_estimate(db_path: Path, collector_name: str)` | 1283 | Average seconds for one collector over the SAME project's last 5 |
| `mark_checkpoint_result(db_path: Path, scan_id: int, collector_name: str, status: str)` | 1308 | Record done/partial/failed without claiming incomplete collectors succeeded. |
| `ensure_lifecycle_schema(db_path: Path)` | 1320 | Idempotent CREATE for project DBs made before 17.10 (once per path). |
| `finding_detail_row(db_path: Path, finding_id: int)` | 1334 | One finding with its host/endpoint context (finding detail page). |
| `matches_for_finding(db_path: Path, finding_id: int)` | 1353 | راجع التنفيذ والـcallers في الملف. |
| `add_lifecycle_row(db_path: Path, finding_id: int, state: str, actor: str, note: str, evidence_ref: str | None)` | 1366 | Append one lifecycle event. Never updates or deletes prior rows. |
| `list_lifecycle(db_path: Path, finding_id: int)` | 1384 | راجع التنفيذ والـcallers في الملف. |
| `latest_lifecycle_states(db_path: Path)` | 1398 | {finding_id: newest state} — findings without history stay 'open'. |
| `add_retest(db_path: Path, finding_id: int, playbook_id: str, service_id: int | None, service_url: str | None, inputs_json: str, operator: str)` | 1413 | راجع التنفيذ والـcallers في الملف. |
| `get_retest(db_path: Path, retest_id: int)` | 1432 | راجع التنفيذ والـcallers في الملف. |
| `list_retests(db_path: Path, finding_id: int | None=None, limit: int=500)` | 1443 | راجع التنفيذ والـcallers في الملف. |
| `claim_retest_running(db_path: Path, retest_id: int)` | 1460 | planned -> running under one immediate transaction. False when the row |
| `finish_retest(db_path: Path, retest_id: int, status: str, result_json: str, service_url: str | None)` | 1476 | راجع التنفيذ والـcallers في الملف. |
| `save_assessment(db_path: Path, finding_id: int, fields: dict, updated_by: str)` | 1490 | Operator-authored report fields. Score is text (validated by caller). |
| `get_assessment(db_path: Path, finding_id: int)` | 1517 | راجع التنفيذ والـcallers في الملف. |
| `service_source(db_path: Path, service_id: int)` | 1529 | Resolved source of one service (scheme://host:port), None when the |
| `list_assessments(db_path: Path)` | 1546 | راجع التنفيذ والـcallers في الملف. |

## app/desync.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `plan(project, inputs)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `execute(project, inputs)` | 39 | راجع التنفيذ والـcallers في الملف. |

## app/detection_probes.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_c()` | 20 | راجع التنفيذ والـcallers في الملف. |
| `FormPage.__init__(self, body)` | 27 | راجع التنفيذ والـcallers في الملف. |
| `FormPage.handle_starttag(self, tag, attrs)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `FormPage.handle_endtag(self, tag)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `cookie_headers(inputs)` | 47 | راجع التنفيذ والـcallers في الملف. |
| `unavailable(code, headers, body)` | 54 | A login/error/redirect response cannot prove a protected module negative. |
| `result(finding, verdict, summary, exchanges, evidence='')` | 60 | راجع التنفيذ والـcallers في الملف. |
| `get_page(finding, inputs, project, exchanges)` | 68 | راجع التنفيذ والـcallers في الملف. |
| `command_marker(finding, inputs, project, cookie, reason)` | 80 | Three requests: control + two split echo markers, no shell/session/file. |
| `command_marker.send(value)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `check_lfi_canary(finding, inputs, project)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `check_stored_markup(finding, inputs, project)` | 142 | راجع التنفيذ والـcallers في الملف. |
| `check_weak_session(finding, inputs, project)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `check_login_throttle(finding, inputs, project)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `check_role_page(finding, inputs, project)` | 246 | راجع التنفيذ والـcallers في الملف. |
| `check_encoding_oracle(finding, inputs, project)` | 270 | راجع التنفيذ والـcallers في الملف. |

## app/diff.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_key(f: dict)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `diff_findings(previous: list[dict], latest: list[dict])` | 51 | Pure comparison. Returns {"new": [...], "changed": [...], "gone": [...]}, |
| `diff_scans(db_path: Path, scan_a: int, scan_b: int, record: bool=True)` | 67 | Diff two scans of one project; optionally log rows to scan_diffs. |
| `last_two_scans(db_path: Path)` | 99 | راجع التنفيذ والـcallers في الملف. |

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
| `_valid_proxy(proxy: str)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `parse_headers(text: str)` | 85 | Parse "Name: value" lines. Raises ValueError on malformed lines. |
| `_filter_ints(text: str)` | 105 | راجع التنفيذ والـcallers في الملف. |
| `_form_options(method: str, post_data: str, headers_text: str, proxy: str, filter_sizes: str, filter_words: str, calibrate_flag)` | 117 | Validate dashboard form fields into start_job()/preset options. |
| `_job_options(job: dict)` | 138 | Validated options for one job row; legacy rows get defaults. |
| `ffuf_available()` | 165 | راجع التنفيذ والـcallers في الملف. |
| `_now()` | 170 | راجع التنفيذ والـcallers في الملف. |
| `target_host(target_url: str)` | 174 | راجع التنفيذ والـcallers في الملف. |
| `RateLimiter.__init__(self, rate: float)` | 187 | راجع التنفيذ والـcallers في الملف. |
| `RateLimiter.wait(self)` | 192 | راجع التنفيذ والـcallers في الملف. |
| `_probe_one(url: str, timeout: int=15, method: str='GET', data: bytes | None=None, headers: dict | None=None, proxy: str='')` | 201 | One request. Returns (status, body_len, word_count); (-1, 0, 0) on failure. |
| `_python_fuzz(target: str, keyword: str, words: list[str], rate: float, job_dir: Path, on_event: ProgressFn | None, options: dict | None=None)` | 222 | Single-position fallback prober (ffuf missing). Returns hit dicts. |
| `_python_fuzz.probe(word: str)` | 242 | راجع التنفيذ والـcallers في الملف. |
| `_python_fuzz.one(word: str)` | 262 | راجع التنفيذ والـcallers في الملف. |
| `_audit_cmd(job_dir: Path, cmd: list[str])` | 293 | Audit the ffuf command with secret-bearing values masked. |
| `_flag_rejected(text: str)` | 324 | True when a tool rejected an unknown flag — Go binaries say either |
| `_ffuf_cmd(target: str, pairs: list[tuple[Path, str]], rate: float, job_dir: Path, recursion_depth: int, options: dict, full: bool=True, legacy: bool=False)` | 332 | Build the ffuf command. full=False drops the version-sensitive |
| `_ffuf_fuzz(target: str, pairs: list[tuple[Path, str]], rate: float, job_dir: Path, on_event: ProgressFn | None, recursion_depth: int=DEFAULT_RECURSION_DEPTH, options: dict | None=None)` | 366 | ffuf run. pairs = [(merged_wordlist, KEYWORD)]. Returns hit dicts. |
| `_lfi_filter(hits: list[dict], job_dir: Path, rate: int=DEFAULT_RATE, headers: dict | None=None)` | 451 | Keep only hits whose response body carries a traversal signature. |
| `_job_dir(project, job_id: int)` | 503 | راجع التنفيذ والـcallers في الملف. |
| `_audit(job_dir: Path, line: str)` | 509 | راجع التنفيذ والـcallers في الملف. |
| `start_job(project, target_url: str, mode: str, lists_1: list[str], lists_2: list[str] | None, rate: int, approved_by: str, recursion_depth: int=DEFAULT_RECURSION_DEPTH, content_check: str | None=None, method: str='GET', post_data: str='', headers: dict | None=None, proxy: str='', calibrate: bool=True, filter_sizes: list[int] | None=None, filter_words: list[int] | None=None)` | 514 | Reserve + prepare a job (fast). Raises on scope refusal / bad input. |
| `_run_job(project, job_id: int, on_event: ProgressFn | None=None)` | 614 | Execute a prepared job to completion. Never raises (records failed). |
| `_hit_payload_class(payload: str, classes: set[str])` | 714 | A-18: which vuln class a fuzz payload belongs to (bounded shapes; |
| `_record_hits(project, job: dict, hits: list[dict], engine: str)` | 733 | Persist hits as findings + run the playbook engine over them. |
| `_auto_bases(project)` | 844 | Reachable base URLs for AUTO jobs: alive hosts first, https preferred. |
| `run_auto_fuzz(project, approved_by: str, mode: str='full', preset_ids: list[int] | None=None, rate: int=DEFAULT_RATE, on_event: ProgressFn | None=None)` | 873 | Fuzz phase that runs itself after recon. Never raises. |
| `run_lfi_sweep(project, approved_by: str, rate: int=DEFAULT_RATE, on_event: ProgressFn | None=None)` | 963 | Built-in "LFI sweep" Saved Mode: one single-position job per |
| `run_lfi_sweep.base_for(host: str)` | 985 | راجع التنفيذ والـcallers في الملف. |
| `run_job(project, job_id: int, on_event=None)` | 1034 | Use parent scan identity or a dedicated scan for standalone fuzzing. |

## app/fuzzer/words.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `list_wordlists()` | 23 | {class: [{name, path, lines}]} — unreadable files are skipped, not fatal. |
| `resolve(names: list[str])` | 44 | Validate operator-chosen names (must stay inside wordlists/). |
| `merge(paths: list[Path], dest: Path, cap: int=200000)` | 60 | Merge + dedupe (sort -u equivalent) into dest. Returns word count. |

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
| `_extract_offline(text: str, path: Path)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `_extract_llm(text: str, path: Path)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `main(argv: list[str] | None=None)` | 124 | راجع التنفيذ والـcallers في الملف. |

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
| `main(argv: list[str] | None=None)` | 383 | راجع التنفيذ والـcallers في الملف. |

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

## app/llm.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `is_configured()` | 41 | راجع التنفيذ والـcallers في الملف. |
| `describe()` | 45 | Safe-to-display config summary (key never exposed). |
| `chat(messages: list[dict], temperature: float=0.2, max_tokens: int=2000, timeout: int=120)` | 53 | One OpenAI-compatible chat call. Returns the assistant text. |
| `chat_with_tools(messages: list[dict], tools: list[dict] | None, temperature: float=0.2, max_tokens: int=2000, timeout: int=120)` | 64 | Chat call with optional OpenAI-style function tools. |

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

## app/playbook_engine.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `Playbook._kebab(cls, v: str)` | 164 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._wstg(cls, v: str)` | 171 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._steps_capped(cls, v: Optional[list[str]])` | 178 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._refs_http(cls, v: list[str])` | 191 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._declared_keywords(cls, v: list[str])` | 205 | Operator-declared tokens: lowercase, 1-40 chars, token charset. |
| `Playbook._exclude_capped(cls, v: list[str])` | 226 | راجع التنفيذ والـcallers في الملف. |
| `Playbook._body_present(self)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `keywords_of(text: str | None)` | 252 | راجع التنفيذ والـcallers في الملف. |
| `_main_tokens(finding: dict)` | 266 | Token set of the finding's MAIN fields (never raw_json). |
| `_host_tech_names(tech: list | str | None)` | 278 | Tokenize host tech_stack software names with the matcher tokenizer. |
| `_applies(playbook: Playbook, kind: str, tech)` | 290 | 16.1 hard filter. True = may fire; False = score 0, no suggestion. |
| `_excluded(playbook: Playbook, main_tokens: set[str])` | 317 | 16.1 negative triggers. Returns the killing entry or None. |
| `_suppressed(playbook: Playbook, finding: dict)` | 331 | راجع التنفيذ والـcallers في الملف. |
| `_suppressed_tok(playbook: Playbook, kind: str, tech, main_tokens: set[str])` | 337 | Suppression with precomputed tokens (16.4 token cache path). |
| `tech_key(kind: str, tech_names)` | 350 | Stats bucket for one finding: <kind>::<first-software-or-unknown>. |
| `tech_signature(tech_names)` | 364 | Lowercase sorted 'name version' tokens for dedup snapshots (≤500). |
| `host_tech_names(db_path: Path, hostname: str)` | 379 | Software names for one host (for stats keys + snapshots). |
| `tech_snapshot_for(db_path: Path, hostname: str)` | 389 | Dedup snapshot: full name+version rows (never names-only — the |
| `success_prior(confirmed: int, executed: int)` | 399 | Beta-mean prior. Small-sample sensitivity is EXPECTED (documented in |
| `effective_tier(yaml_tier: str, overall: dict | None)` | 405 | max(YAML floor, stats-derived tier) — pure computation, zero writes. |
| `record_suggested(db_path: Path, playbook_id: str, kind: str, tech_names)` | 418 | suggested++ on overall + tech-specific rows (called per suggestion). |
| `record_executed(db_path: Path, playbook_id: str, kind: str, tech_names, verdict: str, redacted_evidence: str, service_id=None, event_id=None)` | 429 | A unique event changes overall exactly once; service stats are a dimension. |
| `record_rejected(db_path: Path, playbook_id: str, kind: str, tech_names)` | 442 | rejected++ on overall + tech-specific rows (called per rejection). |
| `_deduped(project: Project, hostname: str, playbook_id: str, service_id=None)` | 453 | True when a prior CONFIRMED/NOT_FOUND execution covers current tech. |
| `exclude_prompt_for(project: Project, match: dict)` | 478 | Pattern proposal when (playbook × tech/kind) was rejected 3x, else None. |
| `match_score(playbook: Playbook, finding: dict)` | 496 | راجع التنفيذ والـcallers في الملف. |
| `_score_with(playbook: Playbook, kind: str, tech, ind_kws: list[str], ctx_kws: list[str], main_tokens: set[str], json_tokens: set[str])` | 511 | Score with precomputed keywords + token sets (16.4: match_all |
| `_score_with.weight(kws: list[str], field_weight: float)` | 521 | راجع التنفيذ والـcallers في الملف. |
| `_load_one(path: Path)` | 537 | Returns (playbook, None) on success or (None, error message). |
| `load_playbooks(playbooks_dir: Path | None=None)` | 562 | Hot-reload: read every *.yaml fresh. Invalid files are skipped + warned. |
| `_library_dirs(base: Path | None=None)` | 570 | Library dirs in load order. Explicit base = that dir only (tests); |
| `load_playbooks_with_errors(playbooks_dir: Path | None=None)` | 578 | Like load_playbooks, but also returns [(filename, error)] for bad files |
| `host_tech_map(db_path: Path, hostnames)` | 606 | hostname(lower) -> [software names] for applies_to filtering. |
| `service_tech_map(db_path, findings)` | 625 | راجع التنفيذ والـcallers في الملف. |
| `_raw_obj(finding: dict)` | 633 | راجع التنفيذ والـcallers في الملف. |
| `_password_reset_path(finding: dict, raw: dict)` | 641 | Structural password-reset endpoint shape (forgot/reset + password). |
| `_fuzz_anomaly(raw: dict)` | 650 | One measurable response anomaly, or None. No timing data exists in the |
| `signal_override(playbook_id: str, finding: dict)` | 673 | Return the matching override-rule name, or None. |
| `match_all(playbooks: list[Playbook], findings: list[dict], tech_map: dict[str, list[str]] | None=None, stats: dict[tuple[str, str], dict] | None=None, boosts: dict[str, tuple[float, str]] | None=None, forced: set[tuple[str, str]] | None=None)` | 701 | Match with optional per-host tech (applies_to) and priors (16.2). |
| `_stat_row(stats: dict[tuple[str, str], dict] | None, playbook_id: str, kind: str, tech: list[str] | None, service_id=None)` | 796 | Most specific stat row with any signal (executions or dismissals). |
| `_prior_for(stats: dict[tuple[str, str], dict] | None, playbook_id: str, kind: str, tech: list[str] | None, service_id=None)` | 816 | (prior, note). Tech-specific row wins, else overall, else neutral. |
| `_dismiss_factor(stats: dict[tuple[str, str], dict] | None, playbook_id: str, kind: str, tech: list[str] | None, service_id=None)` | 835 | A-29: operator dismissals downweight ORDERING only (never the score, |
| `exploit_ordering_boost(project_name: str, software_names, watchlist_path: Path | None=None)` | 852 | A-28: KEV / EPSS ordering-only boost, bounded by EXPLOIT_BOOST_MAX. |
| `_suggestion_endpoint_key(finding: dict)` | 884 | GLM 5.4 canonical key: (scheme, host, lower(path-without-query), param). |
| `match_and_record(project: Project, scan_id: int, playbooks_dir: Path | None=None)` | 907 | Load (hot), match this scan's findings, record status='suggested' rows. |
| `find_playbook_file(playbook_id: str)` | 987 | Locate the YAML file behind an id across both library dirs. |
| `append_exclude_pattern(playbook_id: str, pattern: str)` | 1005 | 16.2 negative memory: THE ONLY runtime YAML-write path in Udjat. |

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

## app/runtime.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ProjectLock.__init__(self, directory)` | 17 | راجع التنفيذ والـcallers في الملف. |
| `ProjectLock.__enter__(self)` | 23 | راجع التنفيذ والـcallers في الملف. |
| `ProjectLock.__exit__(self, *args)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `project_lock(path)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `run_context(project, scan_id=None, scope_lines=None, session=None)` | 74 | Bind the run; ``session`` names an operator session for authenticated |
| `mark_outcome(status, reason)` | 86 | راجع التنفيذ والـcallers في الملف. |

## app/scan.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_all_deps()` | 206 | راجع التنفيذ والـcallers في الملف. |
| `plan_tiers(collector_names: list[str], include_subdomains: bool=True)` | 212 | Topological batches (Kahn's algorithm) over the dependency graph. |
| `estimate_scan(db_path=None, collector_names: list[str] | None=None)` | 248 | Per-collector seconds (history else seed), tier ETAs (slowest per tier), |
| `dry_run(target_input: str='', project=None, collector_names: list[str] | None=None, profile: str='balanced')` | 275 | Osmedeus-style preview: resolve scope, tier plan, binaries, ETA. |
| `parse_target_input(raw: str)` | 359 | Understand one operator input: domain, URL, IP, or CIDR. |
| `_check_domain(host: str)` | 455 | راجع التنفيذ والـcallers في الملف. |
| `_emit(on_progress: ProgressFn | None, name: str, state: str, info: dict | None=None)` | 469 | راجع التنفيذ والـcallers في الملف. |
| `sanitize_name(target: str)` | 479 | راجع التنفيذ والـcallers في الملف. |
| `parent_domain_of(hostname: str, root: str)` | 490 | راجع التنفيذ والـcallers في الملف. |
| `ensure_project(target: str, name: str | None=None)` | 498 | راجع التنفيذ والـcallers في الملف. |
| `_persist(project: Project, scan_id: int, findings: list[Finding])` | 531 | راجع التنفيذ والـcallers في الملف. |
| `_bridge_redirect_params(project, scan_id: int, playbook_engine)` | 570 | A-20: discovered redirect-shaped parameters reach open-redirect-probe. |
| `_bridge_cors_and_hygiene(project, scan_id: int, playbook_engine)` | 608 | A-21: CORS findings reach cors-live-probe; every live_host gets one |
| `_bridge_upload_paths(project, scan_id: int, playbook_engine)` | 654 | A-22: endpoint findings whose path looks like an upload surface get |
| `_run_scan(project: Project, collector_names: list[str] | None=None, workdir: Path | None=None, on_progress: ProgressFn | None=None, scan_id: int | None=None, max_workers: int=4, include_subdomains: bool=True)` | 689 | راجع التنفيذ والـcallers في الملف. |
| `_run_scan._one(cname: str)` | 775 | راجع التنفيذ والـcallers في الملف. |
| `run_scan(project, collector_names=None, workdir=None, on_progress=None, scan_id=None, max_workers=4, include_subdomains=True, scope_lines=None, session=None)` | 883 | Serialize each project across callers; independent collectors run concurrently. |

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
| `is_in_scope(target: str, scope_lines: list[str])` | 203 | راجع التنفيذ والـcallers في الملف. |
| `check_or_raise(target: str, project_dir: Path)` | 212 | راجع التنفيذ والـcallers في الملف. |
| `host_is_candidate(host, lines)` | 220 | Discovery filter only: never use this helper to authorize a request. |
| `seed_urls(host, project_dir)` | 234 | Return concrete allowed crawl starts, preserving path/port restrictions. |
| `urlopen(url, *args, **kwargs)` | 256 | Validate the destination before the first request and each redirect. |
| `urlopen.ScopedRedirect.redirect_request(self, req, fp, code, msg, headers, newurl)` | 270 | راجع التنفيذ والـcallers في الملف. |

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
| `identity(url)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `connect(path)` | 25 | راجع التنفيذ والـcallers في الملف. |
| `_service(con, host_id, url)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `ensure_service(path, host_id, url)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `_urls(value, raw)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `migrate(path)` | 65 | Backup before mutation; schema/data changes roll back together on failure. |
| `_migrate(con)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `add_endpoint(path, host_id, endpoint, scan_id, source=None, method=None, url=None, service_id=None)` | 193 | راجع التنفيذ والـcallers في الملف. |
| `tech_for_service(path, service_id)` | 230 | راجع التنفيذ والـcallers في الملف. |
| `snapshot(path, service_id)` | 235 | راجع التنفيذ والـcallers في الملف. |
| `record_execution(path, event_id, playbook_id, service_id, tech_key, verdict)` | 241 | One unique event updates overall once, never by summing dimension rows. |
| `provenance_url(value, raw, hostname)` | 265 | راجع التنفيذ والـcallers في الملف. |

## app/sessions.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_store_path(project)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `_load(project)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `_save(project, data: dict)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `normalize_host(host: str)` | 58 | Accept a bare host or host:port; reject schemes, paths and spaces. |
| `canonical_host(host: str)` | 74 | Comparison form: lowercase with default ports 443/80 stripped. |
| `parse_cookies(text: str)` | 87 | Parse ``a=1; b=2`` into validated ``["a=1", "b=2"]`` pairs. |
| `cookie_header(pairs: list[str])` | 112 | راجع التنفيذ والـcallers في الملف. |
| `save_session(project, name: str, role: str, host: str, cookies_text: str, notes: str='', https_only: bool=False)` | 116 | Create or update a session; returns the redacted representation. |
| `get_session(project, name: str)` | 144 | Internal accessor — includes cookie values for the transport only. |
| `delete_session(project, name: str)` | 153 | راجع التنفيذ والـcallers في الملف. |
| `_redact(session: dict)` | 161 | راجع التنفيذ والـcallers في الملف. |
| `list_sessions(project)` | 172 | Redacted listing for UI/evidence — never includes cookie values. |
| `jar_for(project, name: str, host: str, scheme: str='')` | 178 | Cookie header for this session *only when* host matches its binding. |
| `redact_text(text: str)` | 208 | Mask credential-looking material before it is stored or shown. |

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

## app/tools.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_project_db(project: str)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `list_projects()` | 38 | List all projects with target, scan count, finding count, last scan. |
| `get_project_summary(project: str)` | 64 | One-project overview: counts, hosts by status, tech stack, recent scans. |
| `query_findings(project: str, category: Optional[str]=None, kind: Optional[str]=None, scan_id: Optional[int]=None, q: Optional[str]=None, limit: int=50)` | 90 | Search a project's findings. Filter by WSTG category, kind, scan, text. |
| `query_playbooks(query: Optional[str]=None, category: Optional[str]=None)` | 103 | Search the operator's playbook library by text and/or WSTG category. |
| `get_graph(project: str)` | 131 | Attack-surface graph: hosts (status + worst category) and relationships. |
| `search_exploits(software: str, version: Optional[str]=None)` | 153 | Known exploits/CVEs for a software name. Offline-first, read-only. |
| `get_watchlist_summary()` | 200 | Global watchlist: tracked fingerprint count + unacknowledged alerts. |
| `get_diff(project: str, scan_a: Optional[int]=None, scan_b: Optional[int]=None)` | 215 | NEW / CHANGED / GONE findings between two scans (defaults: last two). |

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
| `_import_page(request: Request, templates: Jinja2Templates, llm_info: dict, error: str, raw: str, source_note: str, standby: str='')` | 52 | راجع التنفيذ والـcallers في الملف. |
| `_vals_from_playbook(pb)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `_vals_from_playbook.g(key: str)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `_vals_from_playbook.sub(key: str)` | 77 | راجع التنفيذ والـcallers في الملف. |
| `_vals_from_playbook.lines(key: str)` | 90 | راجع التنفيذ والـcallers في الملف. |
| `_auto_try_requested(form)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `_playbook_dict_from_form(form, force_id: str | None=None)` | 124 | راجع التنفيذ والـcallers في الملف. |
| `_playbook_dict_from_form.s(key: str)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `_playbook_dict_from_form.splitlines(key: str)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `_playbook_dict_from_form.splitcsv(key: str)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `_project_lock(name: str)` | 176 | راجع التنفيذ والـcallers في الملف. |
| `_known_project_name(name: str)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `get_project_or_404(name: str)` | 187 | راجع التنفيذ والـcallers في الملف. |
| `project_summaries()` | 207 | راجع التنفيذ والـcallers في الملف. |
| `_prune_live_states(states: dict)` | 238 | Retain at most 100 completed jobs; never evict running jobs. Caller holds lock. |
| `_record_event(name: str, scan_id: int, collector: str, state: str, info: dict | None=None)` | 245 | راجع التنفيذ والـcallers في الملف. |
| `_run_scan_bg(name: str, scan_id: int, collectors: list[str], fuzz: dict | None=None, workers: int=4, options: dict | None=None)` | 270 | Thread body: serialize per project, run, mark state. Never raises out. |
| `_run_scan_fuzz(name: str, scan_id: int, project: Project, fuzz: dict)` | 325 | Automatic fuzz phase after recon (operator chose it on the scan form). |
| `_run_scan_fuzz._on_event(ev: dict)` | 329 | راجع التنفيذ والـcallers في الملف. |
| `_scan_snapshot(project: Project, scan_id: int)` | 356 | راجع التنفيذ والـcallers في الملف. |
| `_scan_eta(project: Project, scan_id: int, st: dict)` | 375 | Recomputed every tick: total + remaining from checkpoints + history. |
| `_playbook_map()` | 411 | راجع التنفيذ والـcallers في الملف. |
| `_redact_render_value(value)` | 420 | A-10: the ONE output boundary — raw URLs stay in the DB as the audit |
| `_redacted_rows(rows, fields=('value', 'raw_json', 'url'))` | 428 | Redact listed string columns of dict rows for JSON output surfaces. |
| `_stash_matrix_cookies(project_name: str, match_id: int, inputs: dict)` | 449 | راجع التنفيذ والـcallers في الملف. |
| `_restore_matrix_cookies(project_name: str, match_id: int, inputs: dict)` | 462 | راجع التنفيذ والـcallers في الملف. |
| `_session_cookie_options(project, host: str)` | 473 | A-27: sessions whose host binding matches, redacted (no cookie values). |
| `_finding_scheme(match)` | 494 | راجع التنفيذ والـcallers في الملف. |
| `create_app()` | 507 | راجع التنفيذ والـcallers في الملف. |
| `create_app.index()` | 523 | راجع التنفيذ والـcallers في الملف. |
| `create_app.projects(request: Request)` | 529 | راجع التنفيذ والـcallers في الملف. |
| `create_app.create_project(name: str=Form(''), target: str=Form(''))` | 534 | راجع التنفيذ والـcallers في الملف. |
| `create_app.project_detail(request: Request, name: str)` | 545 | راجع التنفيذ والـcallers في الملف. |
| `create_app.scope_import_form(request: Request, name: str)` | 563 | راجع التنفيذ والـcallers في الملف. |
| `create_app.scope_import_submit(request: Request, name: str)` | 570 | راجع التنفيذ والـcallers في الملف. |
| `create_app.set_project_schedule(name: str, schedule: str=Form(''))` | 601 | راجع التنفيذ والـcallers في الملف. |
| `create_app.start_form(request: Request)` | 614 | راجع التنفيذ والـcallers في الملف. |
| `create_app.start_parse(request: Request, target: str=Form(''), name: str=Form(''))` | 621 | راجع التنفيذ والـcallers في الملف. |
| `create_app.new_scan_form(request: Request, name: str, target: str='', input: str='')` | 644 | راجع التنفيذ والـcallers في الملف. |
| `create_app.start_scan_with_fuzz(request: Request, name: str)` | 691 | راجع التنفيذ والـcallers في الملف. |
| `create_app.scan_preview(request: Request, name: str)` | 768 | Dry-run panel: scope, tier plan, binaries, ETA. Writes nothing. |
| `create_app.live_view(request: Request, name: str, scan_id: int)` | 812 | راجع التنفيذ والـcallers في الملف. |
| `create_app.scan_status(name: str, scan_id: int)` | 823 | راجع التنفيذ والـcallers في الملف. |
| `create_app.scan_findings(name: str, scan_id: int)` | 831 | This scan's findings + endpoints, for the live-view tabs below. |
| `create_app.scan_ws(websocket: WebSocket, name: str, scan_id: int)` | 843 | راجع التنفيذ والـcallers في الملف. |
| `create_app.screenshots_page(request: Request, name: str)` | 866 | راجع التنفيذ والـcallers في الملف. |
| `create_app.screenshot_file(name: str, fname: str)` | 877 | راجع التنفيذ والـcallers في الملف. |
| `create_app.graph_view(request: Request, name: str)` | 897 | راجع التنفيذ والـcallers في الملف. |
| `create_app.graph_data(name: str)` | 905 | راجع التنفيذ والـcallers في الملف. |
| `create_app.findings(request: Request, name: str, category: str='', kind: str='', scan_id: str='', q: str='')` | 922 | راجع التنفيذ والـcallers في الملف. |
| `create_app._finding_page_context(project, finding: dict, message: str='')` | 948 | راجع التنفيذ والـcallers في الملف. |
| `create_app.finding_detail(request: Request, name: str, finding_id: int)` | 985 | راجع التنفيذ والـcallers في الملف. |
| `create_app.finding_lifecycle(request: Request, name: str, finding_id: int)` | 995 | راجع التنفيذ والـcallers في الملف. |
| `create_app.suggestions(request: Request, name: str, show: str='suggested')` | 1071 | راجع التنفيذ والـcallers في الملف. |
| `create_app.exclude_save(name: str, match_id: int, pattern: str=Form(''))` | 1095 | 16.2 negative memory: operator-approved exclude pattern → YAML. |
| `create_app.reject_match(name: str, match_id: int, approved_by: str=Form('operator'))` | 1120 | راجع التنفيذ والـcallers في الملف. |
| `create_app.approve_form(request: Request, name: str, match_id: int)` | 1141 | راجع التنفيذ والـcallers في الملف. |
| `create_app.approve_run(request: Request, name: str, match_id: int)` | 1166 | راجع التنفيذ والـcallers في الملف. |
| `create_app.manual_verdict(request: Request, name: str, match_id: int)` | 1253 | راجع التنفيذ والـcallers في الملف. |
| `create_app.oast_page(request: Request, name: str)` | 1280 | راجع التنفيذ والـcallers في الملف. |
| `create_app.oast_action(request: Request, name: str)` | 1295 | راجع التنفيذ والـcallers في الملف. |
| `create_app.sessions_page(request: Request, name: str)` | 1329 | راجع التنفيذ والـcallers في الملف. |
| `create_app.sessions_action(request: Request, name: str)` | 1341 | راجع التنفيذ والـcallers في الملف. |
| `create_app.sessions_action._crawl()` | 1362 | راجع التنفيذ والـcallers في الملف. |
| `create_app.api_specs_page(request: Request, name: str)` | 1420 | راجع التنفيذ والـcallers في الملف. |
| `create_app.api_specs_action(request: Request, name: str)` | 1429 | راجع التنفيذ والـcallers في الملف. |
| `create_app.api_specs_action._run(fn)` | 1435 | راجع التنفيذ والـcallers في الملف. |
| `create_app.advanced_page(request: Request, name: str)` | 1481 | راجع التنفيذ والـcallers في الملف. |
| `create_app.advanced_action(request: Request, name: str)` | 1489 | راجع التنفيذ والـcallers في الملف. |
| `create_app.evidence_page(request: Request, name: str, q: str='')` | 1516 | راجع التنفيذ والـcallers في الملف. |
| `create_app.evidence_detail(request: Request, name: str, identifier: int)` | 1530 | راجع التنفيذ والـcallers في الملف. |
| `create_app.evidence_action(request: Request, name: str)` | 1542 | راجع التنفيذ والـcallers في الملف. |
| `create_app.priorities_page(request: Request, name: str)` | 1563 | راجع التنفيذ والـcallers في الملف. |
| `create_app.priorities_action(request: Request, name: str)` | 1571 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_page(request: Request, show: str='unack')` | 1588 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_sync()` | 1607 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_sync._bg()` | 1615 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_sync._bg._progress(cur: int, total: int, label: str)` | 1618 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_status()` | 1647 | راجع التنفيذ والـcallers في الملف. |
| `create_app.watchlist_ack(alert_id: int)` | 1652 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_page(request: Request, name: str)` | 1662 | راجع التنفيذ والـcallers في الملف. |
| `create_app.preset_create(request: Request, name: str)` | 1676 | راجع التنفيذ والـcallers في الملف. |
| `create_app.preset_delete(name: str, preset_id: int)` | 1731 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_start(request: Request, name: str)` | 1738 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_start._bg()` | 1788 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_start._bg._on_event(ev: dict)` | 1795 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzzer_lfi_sweep(request: Request, name: str)` | 1822 | Built-in "LFI sweep" Saved Mode: one job per parameterized endpoint |
| `create_app.fuzzer_lfi_sweep._bg()` | 1835 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzz_job_page(request: Request, name: str, job_id: int)` | 1845 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzz_job_status(name: str, job_id: int)` | 1856 | راجع التنفيذ والـcallers في الملف. |
| `create_app.fuzz_job_ws(websocket: WebSocket, name: str, job_id: int)` | 1870 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_library(request: Request, q: str='', category: str='', tier: str='')` | 1900 | راجع التنفيذ والـcallers في الملف. |
| `create_app.import_form(request: Request)` | 1933 | راجع التنفيذ والـcallers في الملف. |
| `create_app.import_run(request: Request)` | 1942 | راجع التنفيذ والـcallers في الملف. |
| `create_app.import_offline_run(request: Request)` | 2008 | 16.3 offline parse: same three inputs, zero model calls. |
| `create_app.save_raw(request: Request)` | 2063 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_draft_save(request: Request)` | 2092 | Save a reviewed draft as a NEW playbook file. |
| `create_app.playbook_draft_save._form_error(message: str)` | 2102 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_view(request: Request, playbook_id: str, notice: str='')` | 2121 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_reject(request: Request, playbook_id: str)` | 2139 | The ONE confirmed reject control (A7 + M-3): drafts dir only. |
| `create_app.playbook_edit_form(request: Request, playbook_id: str)` | 2169 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_edit_save(request: Request, playbook_id: str)` | 2183 | راجع التنفيذ والـcallers في الملف. |
| `create_app.playbook_edit_save._form_error(message: str)` | 2196 | راجع التنفيذ والـcallers في الملف. |
| `create_app.diff_view(request: Request, name: str, a: str='', b: str='')` | 2216 | راجع التنفيذ والـcallers في الملف. |
| `create_app.report_view(request: Request, name: str)` | 2239 | راجع التنفيذ والـcallers في الملف. |
| `create_app.report_markdown(name: str)` | 2249 | راجع التنفيذ والـcallers في الملف. |
| `create_app.report_csv(name: str)` | 2259 | راجع التنفيذ والـcallers في الملف. |
| `create_app.report_jira_csv(name: str)` | 2271 | Jira-compatible import file, generated locally — no Jira API call. |
| `create_app.chat_form(request: Request, project: str='', session_id: str='')` | 2287 | راجع التنفيذ والـcallers في الملف. |
| `create_app.ai_actions(name: str)` | 2304 | راجع التنفيذ والـcallers في الملف. |
| `create_app.chat_run(request: Request)` | 2309 | راجع التنفيذ والـcallers في الملف. |
| `create_app.chat_run.render(answer='', trace=None, error='', standby='')` | 2322 | راجع التنفيذ والـcallers في الملف. |
| `create_app.encoder_form(request: Request)` | 2366 | راجع التنفيذ والـcallers في الملف. |
| `create_app.encoder_run(request: Request)` | 2374 | راجع التنفيذ والـcallers في الملف. |
| `create_app.encode_api(request: Request)` | 2392 | راجع التنفيذ والـcallers في الملف. |
| `create_app.system_budgets()` | 2415 | راجع التنفيذ والـcallers في الملف. |
| `create_app.configure_budget(request: Request)` | 2420 | راجع التنفيذ والـcallers في الملف. |
| `create_app.system_page(request: Request)` | 2431 | راجع التنفيذ والـcallers في الملف. |
| `create_app.system_restart(request: Request)` | 2440 | راجع التنفيذ والـcallers في الملف. |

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
| `facts(playbooks, fixtures, packs)` | 254 | راجع التنفيذ والـcallers في الملف. |
| `render()` | 295 | راجع التنفيذ والـcallers في الملف. |
| `_without_pin(text: str)` | 370 | راجع التنفيذ والـcallers في الملف. |
| `main()` | 375 | راجع التنفيذ والـcallers في الملف. |

## scripts/check.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `main()` | 7 | راجع التنفيذ والـcallers في الملف. |

## scripts/update_docs.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `generate()` | 9 | راجع التنفيذ والـcallers في الملف. |
| `generate.walk(node, prefix='')` | 26 | راجع التنفيذ والـcallers في الملف. |
| `main()` | 61 | راجع التنفيذ والـcallers في الملف. |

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
| `_missing(tool='sqlmap')` | 24 | راجع التنفيذ والـcallers في الملف. |
| `_value(url)` | 29 | راجع التنفيذ والـcallers في الملف. |
| `_ok(body, code=200)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `_SqliHTTP.__init__(self, fail=False)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `_SqliHTTP.__call__(self, method, url, **kwargs)` | 43 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests._finding(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests._run(self, fake, inputs=None)` | 65 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_quote_error_signature_confirms_and_stops(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_boolean_pair_confirms(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_boolean_pair_confirms.fake_call(method, url, **kwargs)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_clean_target_is_not_found(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_clean_target_is_not_found.fake(method, url, **kwargs)` | 102 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_transport_failure_is_inconclusive(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_cookie_rides_the_wire_only(self)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `SqliInHouseTests.test_tool_negative_path_untouched(self)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `_XssHTTP.__init__(self, encode=False, fail=False, drop_reflection=False)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `_XssHTTP.__call__(self, method, url, **kwargs)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests._finding(self)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests._run(self, fake, inputs=None)` | 173 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests.test_verbatim_markup_reflection_confirms_and_stops(self)` | 181 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests.test_encoded_reflection_is_not_found(self)` | 192 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests.test_marker_not_reflected_is_not_found_after_one_request(self)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `XssInHouseTests.test_transport_failure_is_inconclusive(self)` | 206 | راجع التنفيذ والـcallers في الملف. |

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
| `_HygieneHTTP.__init__(self, set_cookie=None, csp=None, hsts=False, redirect_to=None, fail=False)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `_HygieneHTTP.__call__(self, method, url, **kwargs)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests._finding(self)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests._run(self, fake, inputs=None)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_weak_cookie_attributes_confirm_without_values(self)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_missing_enforced_csp_confirms(self)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_secure_cookies_and_strict_csp_without_hsts_is_noted(self)` | 175 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_fully_hygienic_https_page_is_not_found(self)` | 183 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_login_redirect_does_not_attribute_login_hygiene_to_target(self)` | 190 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_http_cookie_without_secure_not_flagged_alone(self)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_blank_url_auto_base_and_unreachable_error(self)` | 205 | راجع التنفيذ والـcallers في الملف. |
| `TransportHygieneTests.test_transport_failure_is_inconclusive_and_registry(self)` | 220 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests._seed(self)` | 233 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests._seed_no_cache(self)` | 249 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests._matches(self)` | 259 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_cors_hygiene_and_cache_reach_their_playbooks(self)` | 262 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_one_suggestion_per_host_and_rerun_is_stable(self)` | 270 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_no_cache_header_skips_the_cache_suggestion_only(self)` | 280 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_cache_header_in_httpx_header_map_also_counts(self)` | 286 | راجع التنفيذ والـcallers في الملف. |
| `CorsHygieneBridgeTests.test_has_cache_signal_rejects_missing_or_odd_shapes(self)` | 297 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostCacheHeaderTests.test_python_probe_captures_only_cache_relevant_headers(self)` | 309 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostCacheHeaderTests.test_python_probe_captures_only_cache_relevant_headers.Response.__enter__(self)` | 317 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostCacheHeaderTests.test_python_probe_captures_only_cache_relevant_headers.Response.__exit__(self, *exc)` | 320 | راجع التنفيذ والـcallers في الملف. |
| `LiveHostCacheHeaderTests.test_python_probe_captures_only_cache_relevant_headers.Response.read(self, amount=-1)` | 323 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a22_upload.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_UploadHTTP.__init__(self, post_code=201, location='/uploads/', body_kind='location', fetch_code=200, content_type='text/html', fetch_fail=False, no_candidate=False)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `_UploadHTTP.__call__(self, method, url, **kwargs)` | 35 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests._finding(self)` | 59 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests._run(self, fake, inputs=None)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_stored_html_upload_confirms_in_two_requests(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_json_body_candidate_is_used(self)` | 82 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_wrong_content_type_is_not_found(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_access_denied_upload_is_inconclusive_after_one_request(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_accepted_without_candidate_is_inconclusive(self)` | 101 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_operator_fetch_url_override(self)` | 108 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_fetch_back_failure_is_inconclusive(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_confirm_is_mandatory(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_scope_registry_and_whitelist(self)` | 128 | راجع التنفيذ والـcallers في الملف. |
| `UploadProbeTests.test_prefill_from_endpoint_finding(self)` | 148 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests._seed(self, path)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests._matches(self)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests.test_upload_shaped_endpoint_reaches_the_playbook(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `UploadBridgeTests.test_non_upload_path_is_ignored(self)` | 180 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a23_engine.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pb(**over)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `_finding(value='widget panel on host', kind='endpoint')` | 25 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredKeywordTests.test_short_declared_keyword_matches(self)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredKeywordTests.test_short_token_without_declaration_never_matches(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredKeywordTests.test_declared_keyword_shape_is_enforced(self)` | 42 | راجع التنفيذ والـcallers في الملف. |
| `DeclaredKeywordTests.test_declared_keywords_are_lowercased_and_deduped(self)` | 48 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_force_pair_bypasses_the_keyword_gate(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_force_pair_still_respects_applies_to(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_force_pair_bypasses_the_prior_filter(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_approved_playbook_kinds_reads_approvals(self)` | 75 | راجع التنفيذ والـcallers في الملف. |
| `PriorGateTests.test_match_and_record_applies_the_force_list(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests._seed(self, project_name, software, kev=0, epss=None, acknowledged=0)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_kev_hits_the_cap(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_epss_scales_below_the_cap(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_acknowledged_kev_is_not_a_signal(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_other_project_or_unknown_software_is_neutral(self)` | 143 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_boost_orders_but_never_admits(self)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `ExploitBoostTests.test_boost_moves_equal_scores_only(self)` | 163 | راجع التنفيذ والـcallers في الملف. |
| `DismissDownweightTests.test_dismissals_order_but_do_not_change_scores_or_filter(self)` | 176 | راجع التنفيذ والـcallers في الملف. |

## tests/test_a25_wiring.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_lib()` | 21 | راجع التنفيذ والـcallers في الملف. |
| `A25AppliesToTests.test_shipped_declarations(self)` | 28 | راجع التنفيذ والـcallers في الملف. |
| `A25AppliesToTests.test_iis_fires_on_a_real_tech_finding(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `A25AppliesToTests.test_iis_without_tech_data_fails_closed(self)` | 51 | راجع التنفيذ والـcallers في الملف. |
| `A25AppliesToTests.test_kind_gates_keep_seeds_green_and_block_others(self)` | 60 | راجع التنفيذ والـcallers في الملف. |
| `_GraphqlHTTP.__init__(self, mode='vulnerable')` | 82 | راجع التنفيذ والـcallers في الملف. |
| `_GraphqlHTTP.__call__(self, method, url, **kwargs)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests._finding(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests._run(self, fake, inputs=None)` | 110 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_confirmed_on_one_bounded_post(self)` | 116 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_200_without_schema_is_not_found_after_both_attempts(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_both_transport_failures_are_inconclusive(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_url_required_and_scope_enforced(self)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `GraphqlProbeTests.test_registry_whitelist_and_playbook(self)` | 149 | راجع التنفيذ والـcallers في الملف. |
| `_IisHTTP.__init__(self, tilde_code=None)` | 164 | راجع التنفيذ والـcallers في الملف. |
| `_IisHTTP.__call__(self, method, url, **kwargs)` | 168 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests._finding(self)` | 183 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests._run(self, fake, inputs=None)` | 189 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_differential_is_inconclusive_and_bounded(self)` | 195 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_identical_statuses_are_not_found(self)` | 207 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_blank_url_falls_back_to_base_detection(self)` | 215 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_unreachable_base_is_an_error(self)` | 224 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_registry_whitelist_and_playbook(self)` | 234 | راجع التنفيذ والـcallers في الملف. |
| `IisProbeTests.test_graphql_playbook_keeps_firing_for_lab_suggestion(self)` | 242 | راجع التنفيذ والـcallers في الملف. |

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
| `BudgetAdmissionTests.setUp(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_bounded_command_stays_blocked_without_acceptance(self)` | 151 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_bounded_command_passes_after_recorded_acceptance(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_acceptance_alone_never_admits_unbounded_commands(self)` | 160 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_other_bounded_profiles(self)` | 169 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_local_and_introspection_paths_unaffected(self)` | 187 | راجع التنفيذ والـcallers في الملف. |
| `BudgetAdmissionTests.test_live_verified_resolves_binary_stems_to_contracts(self)` | 192 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.setUp(self)` | 200 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests._snap(self)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_missing_binary(self)` | 212 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_nonzero_exit_is_probe_failed(self)` | 218 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_timeout_disables(self)` | 226 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_foreign_httpx_cli_is_explicit_failure(self)` | 234 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_first_probe_with_missing_flag_is_refused(self)` | 244 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_first_seen_then_ok_against_pinned_snapshot(self)` | 254 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_drift_warn_keeps_pinned_caps_then_approve_promotes(self)` | 270 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_drift_unsafe_disables_adapter_and_shell_refuses(self)` | 301 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_cache_avoids_repeated_spawns(self)` | 331 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_probe_cache_avoids_repeated_spawns.fake_run(cmd, timeout=None)` | 334 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_real_bounded_process_probe(self)` | 346 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_ensure_collectors_probes_unique_binaries(self)` | 355 | راجع التنفيذ والـcallers في الملف. |
| `AdapterSnapshotTests.test_ensure_collectors_probes_unique_binaries.fake_verify(names, force=False)` | 358 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests.setUp(self)` | 369 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests._finding(self)` | 378 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests._match(self, playbook_id, status='suggested')` | 383 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests.test_run_check_refuses_when_adapter_disabled(self)` | 391 | راجع التنفيذ والـcallers في الملف. |
| `AdapterWiringTests.test_ffuf_job_refuses_when_ffuf_disabled(self)` | 409 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceTests.setUp(self)` | 427 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceTests.test_default_claim_admits_no_live_coverage(self)` | 436 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceTests.test_live_acceptance_is_explicit_and_evidenced(self)` | 439 | راجع التنفيذ والـcallers في الملف. |
| `LiveAcceptanceTests.test_contract_probe_passing_never_claims_live(self)` | 452 | راجع التنفيذ والـcallers في الملف. |
| `LiveExternalProbeTests.test_nmap_probe_on_real_binary(self)` | 466 | راجع التنفيذ والـcallers في الملف. |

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

## tests/test_cache_poisoning_probe.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_CacheHTTP.__init__(self, mode='confirmed')` | 16 | راجع التنفيذ والـcallers في الملف. |
| `_CacheHTTP.__call__(self, method, url, **kwargs)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests._finding(self)` | 61 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests._run(self, fake, inputs=None)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_canary_replayed_on_same_key_confirms(self)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_reflection_without_replay_is_not_found(self)` | 93 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_unreflected_header_is_not_found(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_replay_without_shared_cache_signal_is_inconclusive(self)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_age_only_replay_is_inconclusive(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_304_replay_is_inconclusive(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_missing_confirmation_sends_nothing(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_canary_on_control_key_invalidates_cache_claim(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_transport_failure_is_inconclusive_not_negative(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_scope_refusal_sends_nothing(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_header_outside_allowlist_is_rejected(self)` | 152 | راجع التنفيذ والـcallers في الملف. |
| `CachePoisoningProbeTests.test_registry_inputs_and_critical_contract(self)` | 160 | راجع التنفيذ والـcallers في الملف. |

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

## tests/test_curriculum_index.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `TestCurriculumIndex.test_index_is_current(self)` | 18 | راجع التنفيذ والـcallers في الملف. |
| `TestCurriculumIndex.test_cards_cover_every_shipped_playbook(self)` | 24 | راجع التنفيذ والـcallers في الملف. |
| `TestCurriculumIndex.test_zero_input_class_is_explicit(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `TestCurriculumIndex.test_pack_members_load(self)` | 38 | راجع التنفيذ والـcallers في الملف. |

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
| `DetectionProbeTests.setUp(self)` | 13 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.run_probe(self, func, fake, **extra)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.run_probe.transport(method, url, **kw)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_lfi_canary_repeated_and_absent_controls(self)` | 30 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_lfi_canary_repeated_and_absent_controls.http(method, url, kw, index)` | 32 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_lfi_cannot_confirm_reflected_baseline_marker(self)` | 40 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_login_redirect_never_becomes_lfi_negative(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_stored_markup_requires_independent_get(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_stored_markup_requires_independent_get.http(method, url, kw, index)` | 52 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_stored_reflection_on_post_is_not_persistence(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_stored_reflection_on_post_is_not_persistence.http(method, url, kw, index)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_cross_service_form_never_gets_credentials(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_held_out_prediction(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_held_out_prediction.http(method, url, kw, index)` | 74 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_small_nonconstant_sequence_not_declared_secure(self)` | 79 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_weak_ids_small_nonconstant_sequence_not_declared_secure.http(method, url, kw, index)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_brute_three_wrong_attempts_two_second_floors(self)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_brute_three_wrong_attempts_two_second_floors.http(method, url, kw, index)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_throttle_stops_after_first_signal(self)` | 97 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_throttle_stops_after_first_signal.http(method, url, kw, index)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_role_page_needs_anonymous_and_privileged_controls(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_role_page_needs_anonymous_and_privileged_controls.http(method, url, kw, index)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_role_page_public_marker_is_not_bypass_proof(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_base64_requires_two_fresh_plaintext_outputs(self)` | 113 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_base64_requires_two_fresh_plaintext_outputs.http(method, url, kw, index)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_command_split_marker_rejects_verbatim_echo(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_command_split_marker_rejects_verbatim_echo.http(method, url, kw, index)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_command_two_split_markers_confirm_without_shell_session(self)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_command_two_split_markers_confirm_without_shell_session.http(method, url, **kw)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_all_new_probes_require_runner_confirmation_before_traffic(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_original_baseline_and_small_repeatable_difference(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_original_baseline_and_small_repeatable_difference.http(method, url, **kw)` | 146 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_input_echo_only_cannot_confirm(self)` | 157 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_sqli_input_echo_only_cannot_confirm.http(method, url, **kw)` | 158 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_cookie_carried_and_login_not_found_guard_in_existing_checks(self)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_upload_submit_fields_and_relative_path_fetch(self)` | 171 | راجع التنفيذ والـcallers في الملف. |
| `DetectionProbeTests.test_upload_submit_fields_and_relative_path_fetch.http(method, url, kw, index)` | 173 | راجع التنفيذ والـcallers في الملف. |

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
| `TestStep1Safety.test_shared_module_identity(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `TestStep1Safety.test_auto_save_refuses_whole_document(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `TestStep1Safety.test_web_form_strip_counts_and_keeps_benign(self)` | 120 | راجع التنفيذ والـcallers في الملف. |
| `TestStep1Safety.test_llm_import_route_shows_banner_and_strips(self)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `TestStep1Safety.test_negative_controls_pass(self)` | 145 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup._clone(self, source, pid)` | 153 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup.test_write_drafts_skips_id_in_shipped_library(self)` | 159 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup.test_write_drafts_skips_equivalent_key_under_other_id(self)` | 171 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup.test_write_drafts_still_refreshes_its_own_file(self)` | 180 | راجع التنفيذ والـcallers في الملف. |
| `TestStep2Dedup.test_import_writeup_near_miss_adds_related_note_without_merge(self)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_import_writeup_stamps_provenance_and_low_confidence(self)` | 203 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_extract_many_forces_low_confidence(self)` | 218 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_miners_mined_prefix_and_deterministic_block(self)` | 226 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_markdown_miner_verification_defaults(self)` | 242 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_no_new_playbook_schema_field(self)` | 256 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_offline_route_stamps_source_and_block(self)` | 260 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_llm_route_stamps_source_and_block(self)` | 273 | راجع التنفيذ والـcallers في الملف. |
| `TestStep3Provenance.test_provenance_block_round_trips_through_form(self)` | 287 | راجع التنفيذ والـcallers في الملف. |
| `TestStep4ReviewSurface.test_tier_filter_and_machine_draft_badge(self)` | 308 | راجع التنفيذ والـcallers في الملف. |
| `TestStep4ReviewSurface.test_view_shows_draft_badge(self)` | 327 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject._write(self, directory, pb)` | 340 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject._client(self)` | 347 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_confirmed_reject_deletes_and_logs(self)` | 354 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_unconfirmed_reject_refuses(self)` | 371 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_reject_refuses_shipped_file(self)` | 379 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_reject_refuses_tested_tier_in_drafts(self)` | 387 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_reject_log_is_inert_for_the_loader(self)` | 395 | راجع التنفيذ والـcallers في الملف. |
| `TestStep5Reject.test_view_offers_reject_only_for_machine_draft(self)` | 404 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.setUp(self)` | 418 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch._write(self, name, body)` | 424 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch._run(self, *args)` | 429 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch._manifest(self)` | 439 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_offline_batch_writes_drafts_and_manifest(self)` | 444 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_second_run_is_skipped_identical(self)` | 472 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_weapon_document_is_refused_and_batch_continues(self)` | 483 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_llm_lane_cap_and_override(self)` | 502 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_llm_lane_writes_after_screening(self)` | 511 | راجع التنفيذ والـcallers في الملف. |
| `TestStep6Batch.test_never_overwrites_an_operator_draft(self)` | 521 | راجع التنفيذ والـcallers في الملف. |
| `_propose_args(pid='agent-widget', **over)` | 536 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.setUp(self)` | 547 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose._context(self, allow=True)` | 559 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose._client(self)` | 565 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_disabled_toggle_refuses_and_writes_no_action(self)` | 572 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_writes_stamped_draft_only(self)` | 580 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_authn_and_sess_force_second_confirmation(self)` | 602 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_weapon_steps_fail_the_action_without_a_file(self)` | 613 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_existing_id_is_skipped(self)` | 620 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_equivalent_technique_is_skipped(self)` | 628 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_propose_counts_toward_the_turn_limit(self)` | 641 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_schema_is_strict_and_has_no_privileged_fields(self)` | 649 | راجع التنفيذ والـcallers في الملف. |
| `TestStep7Propose.test_chat_form_shows_a_visible_toggle(self)` | 661 | راجع التنفيذ والـcallers في الملف. |
| `TestStep8PromptSplit.test_extract_raw_sends_rules_then_untrusted_attachment(self)` | 671 | راجع التنفيذ والـcallers في الملف. |
| `TestStep8PromptSplit.test_extract_raw_sends_rules_then_untrusted_attachment.fake_chat(messages, **kwargs)` | 676 | راجع التنفيذ والـcallers في الملف. |
| `TestStep9Boundaries._client(self)` | 693 | راجع التنفيذ والـcallers في الملف. |
| `TestStep9Boundaries.test_web_import_stays_one_draft_and_never_shadow_extracts(self)` | 700 | راجع التنفيذ والـcallers في الملف. |
| `TestStep9Boundaries.test_authoring_docs_note_g12_and_the_fences(self)` | 713 | راجع التنفيذ والـcallers في الملف. |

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
| `Test141JSEndpoints.test_navigation_link_is_not_an_endpoint(self)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_offdomain_ref_never_becomes_endpoint(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_sourcemap_paths_become_endpoints(self)` | 94 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_malformed_sourcemap_is_safe(self)` | 109 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_sourcemap_url_helpers(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_katana_missing_means_none(self)` | 129 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_katana_flag_drift_means_none(self)` | 134 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_katana_output_filtered_by_scope(self)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_new_secret_formats(self)` | 149 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_secret_placeholders_still_dropped(self)` | 166 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_cors_credentials_wildcard(self)` | 170 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_cors_star_without_credentials_not_flagged(self)` | 177 | راجع التنفيذ والـcallers في الملف. |
| `Test141JSEndpoints.test_js_endpoint_merges_with_crawler_source(self)` | 183 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks._finding(self)` | 203 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks._match(self, playbook_id, status='suggested')` | 208 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_second_confirmation_on_all_five(self)` | 216 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_run_check_refuses_without_confirm(self)` | 224 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_detection_only_flags_and_caps(self)` | 235 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_detection_only_flags_and_caps.fake_run(cmd, timeout=None)` | 240 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_negative_and_missing_and_timeout(self)` | 259 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_beu_miss_retries_full_default_suite(self)` | 285 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_beu_miss_retries_full_default_suite.fake_run(cmd, timeout=None)` | 290 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_both_passes_negative_stays_not_found(self)` | 314 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_flag_drift_is_inconclusive(self)` | 329 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_sqlmap_refuses_out_of_scope_url(self)` | 342 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_dalfox_confirmed_and_negative(self)` | 352 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ssti_confirmed_with_request_cap(self)` | 371 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ssti_confirmed_with_request_cap.fake_http(method, url, headers=None, body=None, timeout=None)` | 376 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ssti_literal_echo_is_not_found(self)` | 394 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ssti_literal_echo_is_not_found.fake_http(method, url, headers=None, body=None, timeout=None)` | 397 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_commix_and_smuggler_parse(self)` | 408 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_commix_post_body_reaches_cmd_and_marker(self)` | 428 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_commix_post_body_reaches_cmd_and_marker.fake(cmd, timeout=None)` | 433 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_commix_post_body_length_capped(self)` | 450 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_smuggler_missing_is_error(self)` | 461 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_keyerror_becomes_error_not_crash(self)` | 471 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_keyerror_becomes_error_not_crash.boom(finding, inputs, project)` | 474 | راجع التنفيذ والـcallers في الملف. |
| `Test142InpvalChecks.test_ai_chat_cannot_auto_run_loud_checks(self)` | 484 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist._match(self, playbook_id, status='suggested')` | 497 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist._finding(self)` | 505 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist.test_typo_cookie_key_is_refused_and_nothing_runs(self)` | 510 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist.test_runner_owned_keys_stay_accepted(self)` | 527 | راجع التنفيذ والـcallers في الملف. |
| `Test142InputWhitelist.test_empty_optional_values_do_not_trip_the_whitelist(self)` | 535 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing._match(self, playbook_id, status='suggested')` | 556 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing._finding(self)` | 563 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing.test_budget_blocked_surfaces_as_error_not_inconclusive(self)` | 571 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing.test_adapter_contract_refusal_surfaces_too(self)` | 588 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing.test_gate_composition_end_to_end(self)` | 605 | راجع التنفيذ والـcallers في الملف. |
| `Test142BudgetGateSurfacing.test_approve_form_records_live_acceptance_and_requires_note(self)` | 623 | راجع التنفيذ والـcallers في الملف. |
| `Test142Prefill._discovered(self)` | 658 | راجع التنفيذ والـcallers في الملف. |
| `Test142Prefill.test_url_and_param_prefilled_from_discovered_param(self)` | 667 | راجع التنفيذ والـcallers في الملف. |
| `Test142Prefill.test_existing_defaults_and_empty_context_untouched(self)` | 679 | راجع التنفيذ والـcallers في الملف. |
| `Test142Prefill.test_approve_form_renders_prefill(self)` | 689 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth._run_sub(self, resolve=None, subfinder=None, crtsh=None, deep='')` | 705 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth._wild(self, wild_ips)` | 724 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth._wild.resolve(name)` | 725 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_wildcard_detected_and_filtered(self)` | 732 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_no_wildcard_no_filtering(self)` | 745 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_transient_probe_is_unknown(self)` | 757 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_deep_off_by_default(self)` | 765 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_deep_alterx_adds_resolved(self)` | 775 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_deep_gotator_fallback(self)` | 788 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_deep_skips_brute_under_wildcard_but_keeps_recursive(self)` | 801 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_recursive_crtsh_only_when_deep(self)` | 814 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_dnsx_output_parsing(self)` | 821 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_resolve_candidates_socket_fallback(self)` | 833 | راجع التنفيذ والـcallers في الملف. |
| `Test143WildcardDepth.test_resolve_ips_taxonomy(self)` | 843 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_form_options_ok_and_bad(self)` | 857 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_start_job_post_and_validation(self)` | 880 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth._ffuf_ok(self, job_dir, results)` | 905 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth._ffuf_ok.fake(cmd, timeout=None)` | 908 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_cmd_flags(self)` | 914 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_cmd_flags.fake(cmd, timeout=None)` | 929 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_unknown_flag_retry(self)` | 948 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_unknown_flag_retry.fake(cmd, timeout=None)` | 960 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_retry_on_go_flag_phrasing(self)` | 986 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_ffuf_retry_on_go_flag_phrasing.fake(cmd, timeout=None)` | 997 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_post_and_calibration_live(self)` | 1019 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_post_and_calibration_live.Handler._send(self, body)` | 1024 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_post_and_calibration_live.Handler.do_GET(self)` | 1032 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_post_and_calibration_live.Handler.log_message(self, *args)` | 1038 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_filters_drop(self)` | 1062 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_filters_drop.Handler.do_GET(self)` | 1067 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_python_filters_drop.Handler.log_message(self, *args)` | 1074 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_backups_wordlist_and_endpoint_kind(self)` | 1097 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_post_dedup_keeps_variants_get_merges(self)` | 1120 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_legacy_row_defaults(self)` | 1145 | راجع التنفيذ والـcallers في الملف. |
| `Test144FuzzerDepth.test_preset_options_roundtrip(self)` | 1150 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.setUp(self)` | 1167 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._tech(self, name='lodash', version='4.17.20')` | 1176 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_osv_matches_ranges(self)` | 1180 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._osv_payload(self)` | 1197 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_sync_osv_row_creates_and_dedupes(self)` | 1215 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_sync_osv_row_skips_non_package_names(self)` | 1232 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_sync_osv_row_failure_raises(self)` | 1241 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._fake_urlopen(self, payload=None, fail=False)` | 1250 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._fake_urlopen.FakeResp.__enter__(self)` | 1255 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._fake_urlopen.FakeResp.__exit__(self, *a)` | 1258 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss._fake_urlopen.FakeResp.read(self)` | 1261 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_fetch_epss_parsing(self)` | 1268 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_fetch_epss_failure_is_empty(self)` | 1280 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_set_epss(self)` | 1286 | راجع التنفيذ والـcallers في الملف. |
| `Test145OsvEpss.test_epss_column_migration(self)` | 1299 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nuclei_rate_default_and_meta(self)` | 1318 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nuclei_wave_carries_rl_and_keeps_it_on_retry(self)` | 1329 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nuclei_wave_carries_rl_and_keeps_it_on_retry.fake(cmd, timeout=None)` | 1337 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_cli_nuclei_rate(self)` | 1354 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_naabu_top1000_default_and_full_opt_in(self)` | 1361 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_naabu_top1000_default_and_full_opt_in.fake(cmd, timeout=None)` | 1368 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nmap_scripts_default_and_vuln_opt_in(self)` | 1383 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_nmap_missing_shape(self)` | 1407 | راجع التنفيذ والـcallers في الملف. |
| `Test146NucleiPorts.test_stdlib_findings_marked_degraded(self)` | 1414 | راجع التنفيذ والـcallers في الملف. |
| `Test147HttpxTd.test_td_parsing(self)` | 1434 | راجع التنفيذ والـcallers في الملف. |
| `Test147HttpxTd.test_td_missing_binary_is_none(self)` | 1447 | راجع التنفيذ والـcallers في الملف. |
| `Test147HttpxTd.test_merge_with_banner(self)` | 1453 | راجع التنفيذ والـcallers في الملف. |
| `Test147HttpxTd.test_absent_httpx_keeps_current_behavior(self)` | 1473 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve(self)` | 1491 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler._form(self)` | 1495 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler._check(self)` | 1501 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler.do_GET(self)` | 1510 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler._reply(self, code, body, cookie=None, location=None)` | 1520 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler.do_POST(self)` | 1532 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._serve.Handler.log_message(self, *args)` | 1552 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar._project127(self)` | 1560 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_fetch_form_state_parsing(self)` | 1567 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_fetch_form_state_unreachable_and_scope(self)` | 1578 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_otp_reaches_verdict_with_csrf(self)` | 1587 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_session_rotation_with_csrf(self)` | 1601 | راجع التنفيذ والـcallers في الملف. |
| `Test148CsrfJar.test_spray_confirms_weak_password_with_csrf(self)` | 1614 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_detection_context_is_permissive_and_single_use(self)` | 1633 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext._seed_ports(self, *ports)` | 1658 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_https_ports_from_findings(self)` | 1667 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_https_ports_capped(self)` | 1675 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_weak_tls11_on_8443_confirmed(self)` | 1680 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_weak_tls11_on_8443_confirmed.fake_tls(host, port=443)` | 1683 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_all_ports_fail_is_inconclusive(self)` | 1694 | راجع التنفيذ والـcallers في الملف. |
| `Test149TlsContext.test_heartbleed_fingerprint_half_kept(self)` | 1703 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget._pb(self, indicator, context=None)` | 1721 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget._finding(self, value, kind='endpoint', raw='{}')` | 1729 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_substring_no_longer_matches(self)` | 1734 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_token_positive_control(self)` | 1743 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_raw_json_weight_reduced(self)` | 1750 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_seed_playbooks_still_fire(self)` | 1763 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_lfi_signatures(self)` | 1782 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_param_budget_is_per_host(self)` | 1798 | راجع التنفيذ والـcallers في الملف. |
| `Test1410MatcherLfiBudget.test_param_budget_is_per_host.fake_get(url)` | 1809 | راجع التنفيذ والـcallers في الملف. |
| `TestDoubleGateLoudChecks.test_both_gates_on_all_six(self)` | 1842 | راجع التنفيذ والـcallers في الملف. |
| `TestDoubleGateLoudChecks.test_chat_refuses_all_six(self)` | 1864 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage._finding(self)` | 1890 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage._run_cmd(self, func, url, param)` | 1895 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage._run_cmd.fake(cmd, timeout=None)` | 1901 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_sqlmap_sends_cookie(self)` | 1919 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_sends_cookie(self)` | 1934 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_flag_drift_retries_with_v2_cookie(self)` | 1943 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_flag_drift_retries_with_v2_cookie.fake(cmd, timeout=None)` | 1949 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_flag_drift_on_both_passes_stays_inconclusive(self)` | 1972 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_dalfox_flag_drift_on_both_passes_stays_inconclusive.fake(cmd, timeout=None)` | 1977 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_commix_sends_cookie(self)` | 1995 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_empty_jar_keeps_old_command(self)` | 2005 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_empty_jar_keeps_old_command.fake(cmd, timeout=None)` | 2011 | راجع التنفيذ والـcallers في الملف. |
| `TestToolCookieCarriage.test_fetch_scope_refusal_is_error(self)` | 2027 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs._finding(self)` | 2048 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_sqlmap_operator_cookie_wins_and_jar_skipped(self)` | 2053 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_sqlmap_operator_cookie_wins_and_jar_skipped.fake(cmd, timeout=None)` | 2059 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_sqlmap_operator_cookie_wins_and_jar_skipped.jar_must_not_run(*args, **kwargs)` | 2067 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_dalfox_and_commix_operator_cookie_reach_cmd(self)` | 2088 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_dalfox_and_commix_operator_cookie_reach_cmd.fake(cmd, timeout=None, _out=output)` | 2101 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_cookie_crlf_rejected_before_any_request(self)` | 2119 | راجع التنفيذ والـcallers في الملف. |
| `TestOperatorCookieInputs.test_cookie_field_present_on_the_three_tool_checks(self)` | 2130 | راجع التنفيذ والـcallers في الملف. |

## tests/test_phase16.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `_pb(**over)` | 19 | راجع التنفيذ والـcallers في الملف. |
| `_finding(value='widget panel on host', kind='endpoint', raw='{}')` | 29 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_new_fields_validate(self)` | 36 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_corpus_keeps_behavior_fields(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_optional_skill_fields_default_off(self)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_no_draft_ships_in_playbooks(self)` | 69 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_body_required(self)` | 76 | راجع التنفيذ والـcallers في الملف. |
| `Test161Schema.test_bad_values_rejected(self)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_applies_to_tech_token(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_applies_to_unknown_tech_fails_closed(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters._finding_no_tech(self)` | 122 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_applies_to_kind(self)` | 125 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_no_applies_to_unaffected(self)` | 131 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_exclude_main_tokens_only(self)` | 135 | راجع التنفيذ والـcallers في الملف. |
| `Test161Filters.test_exclude_and_semantics(self)` | 144 | راجع التنفيذ والـcallers في الملف. |
| `Test161Loader.test_dual_dir_and_dedupe(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `Test161Loader.test_missing_drafts_dir_is_fine(self)` | 177 | راجع التنفيذ والـcallers في الملف. |
| `Test161Loader.test_match_all_tech_map_plumbing(self)` | 184 | راجع التنفيذ والـcallers في الملف. |
| `Test161Loader.test_match_and_record_enriches_tech(self)` | 194 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup._libdir(self)` | 222 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup._seed(self, *path_params)` | 232 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup._matches(self)` | 243 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup.test_case_and_param_variants_collapse_to_one_suggestion(self)` | 247 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup.test_different_params_keep_separate_suggestions(self)` | 255 | راجع التنفيذ والـcallers في الملف. |
| `Test162CanonicalSuggestionDedup.test_pathless_findings_never_collide(self)` | 263 | راجع التنفيذ والـcallers في الملف. |
| `Test161ImportUi.test_import_stamps_draft(self)` | 278 | راجع التنفيذ والـcallers في الملف. |
| `Test161ImportUi.test_prompt_accepts_new_fields(self)` | 298 | راجع التنفيذ والـcallers في الملف. |
| `Test161ImportUi.test_form_roundtrip_keeps_v2(self)` | 314 | راجع التنفيذ والـcallers في الملف. |
| `Test161ImportUi.test_ui_renders_steps_and_verification(self)` | 344 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_stat_counters(self)` | 372 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_prior_math_and_fallback(self)` | 386 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_effective_tier(self)` | 406 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_ranking_tier_then_effective(self)` | 414 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_threshold_on_effective(self)` | 428 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_one_execution_cannot_filter_the_prior(self)` | 436 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_two_executions_may_filter_the_prior(self)` | 449 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop._seed_match(self, playbook_id='skill-x', status='suggested', result='', tech_snapshot=None)` | 457 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop._lib(self, playbooks)` | 468 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_dedup_skips_and_reopens_on_tech_change(self)` | 477 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_inconclusive_never_dedups(self)` | 494 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_executed_counters_and_redacted_experience(self)` | 505 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_executed_counters_and_redacted_experience.echo(finding, inputs, project)` | 511 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_rejected_and_exclude_prompt_threshold(self)` | 540 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_append_exclude_safe(self)` | 551 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_reject_route_records(self)` | 576 | راجع التنفيذ والـcallers في الملف. |
| `Test162FeedbackLoop.test_exclude_route_end_to_end(self)` | 591 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_steps_and_weapon_count(self)` | 637 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_denylist_families_strip(self)` | 646 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_hint_first_clean_block(self)` | 671 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_category_mapping(self)` | 681 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_indicator_and_slug(self)` | 689 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_indicator_skips_weapon_lines(self)` | 698 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_deterministic(self)` | 704 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_caps(self)` | 710 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_route_needs_no_llm(self)` | 715 | راجع التنفيذ والـcallers في الملف. |
| `Test163OfflineExtractor.test_llm_draft_displays_draft_tier(self)` | 728 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_nuclei_miner_sanitizes(self)` | 774 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_nuclei_miner_skips_bad_files(self)` | 791 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_wstg_miner(self)` | 800 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_markdown_miner_and_missing_dir(self)` | 814 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_assert_clean_fires(self)` | 825 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_write_drafts_idempotent(self)` | 831 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_cli_nuclei_with_limit(self)` | 847 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_token_cache_counts(self)` | 861 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_token_cache_counts.counting(text)` | 866 | راجع التنفيذ والـcallers في الملف. |
| `Test164Miners.test_throughput_ceiling_at_10k(self)` | 877 | راجع التنفيذ والـcallers في الملف. |
| `Test165FreeTierDocs.test_ingestion_sends_only_writeup(self)` | 903 | راجع التنفيذ والـcallers في الملف. |
| `Test165FreeTierDocs.test_ingestion_sends_only_writeup.fake_chat(messages, temperature=0.1, max_tokens=1500)` | 909 | راجع التنفيذ والـcallers في الملف. |
| `Test165FreeTierDocs.test_docs_cover_free_tiers(self)` | 920 | راجع التنفيذ والـcallers في الملف. |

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

## tests/test_race.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `RaceTests.inputs(self, url, n=5)` | 12 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_actual_parallel_invariant_positive_and_controls(self)` | 15 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_refuses_auth_ambiguous_excess_and_insufficient_budget_before_network(self)` | 34 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_reservations_are_atomic_one_use_and_respect_circuit(self)` | 50 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_ten_concurrency_stays_below_thirty_and_job_replay_is_not_execution(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `RaceTests.test_web_preview_second_confirmation_and_audit(self)` | 90 | راجع التنفيذ والـcallers في الملف. |

## tests/test_regressions.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ProjectCase.setUp(self)` | 22 | راجع التنفيذ والـcallers في الملف. |
| `ProjectCase.tearDown(self)` | 33 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_cidr(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_ipv6(self)` | 41 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_wildcard_exact(self)` | 44 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_frozen_scope(self)` | 49 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_missing_context_refuses_network(self)` | 54 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_project_path(self)` | 57 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_single_host_plan(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `ScopeTests.test_estimate_dependencies(self)` | 66 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_endpoint_merges_sources(self)` | 70 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_concurrent_endpoint_insert(self)` | 80 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_same_endpoint_one_finding_per_scan(self)` | 86 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_merge_preserves_distinct_paths(self)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_diff_ports(self)` | 96 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_diff_reorder(self)` | 100 | راجع التنفيذ والـcallers في الملف. |
| `FindingTests.test_scan_context_not_max_id(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_tls13_not_weak(self)` | 111 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_jwt_public_endpoint(self)` | 115 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_generic_page_not_bucket(self)` | 119 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_version_range(self)` | 121 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_nvd_failure_not_empty_success(self)` | 126 | راجع التنفيذ والـcallers في الملف. |
| `AccuracyTests.test_nvd_pagination(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_collectors_actually_overlap(self)` | 137 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_collectors_actually_overlap.collector(name)` | 140 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_collectors_actually_overlap.collector.run(project, workdir)` | 141 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_two_directory_engines_overlap_and_dedupe(self)` | 154 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_two_directory_engines_overlap_and_dedupe.external(engine, *args)` | 156 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_failed_collector_is_partial(self)` | 165 | راجع التنفيذ والـcallers في الملف. |
| `ConcurrencyTests.test_failed_collector_is_partial.fail(*args)` | 166 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.setUp(self)` | 172 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_cross_origin_post_blocked(self)` | 178 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_dns_rebinding_host_blocked(self)` | 180 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_remote_token(self)` | 182 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_preview_exact_scope(self)` | 188 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_fuzzer_states_separate(self)` | 193 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_page_renders(self)` | 199 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_restart_needs_confirmation(self)` | 204 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_restart_refuses_running_jobs_unless_forced(self)` | 210 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_restart_schedules_then_pages(self)` | 219 | راجع التنفيذ والـcallers في الملف. |
| `WebTests.test_system_restart_surfaces_inflight_clash(self)` | 225 | راجع التنفيذ والـcallers في الملف. |
| `LiveTemplateTests._source(self)` | 239 | راجع التنفيذ والـcallers في الملف. |
| `LiveTemplateTests.test_raw_text_helper_stays_deleted(self)` | 243 | راجع التنفيذ والـcallers في الملف. |
| `LiveTemplateTests.test_tab_cells_escape_every_value(self)` | 248 | راجع التنفيذ والـcallers في الملف. |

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
| `PerformRestartTests.test_staging_failure_keeps_server_alive_and_clears_pending(self)` | 98 | راجع التنفيذ والـcallers في الملف. |
| `PerformRestartTests.test_spawn_failure_keeps_server_alive_and_clears_pending(self)` | 112 | راجع التنفيذ والـcallers في الملف. |
| `RequestRestartTests.setUp(self)` | 130 | راجع التنفيذ والـcallers في الملف. |
| `RequestRestartTests.tearDown(self)` | 133 | راجع التنفيذ والـcallers في الملف. |
| `RequestRestartTests.test_single_flight(self)` | 136 | راجع التنفيذ والـcallers في الملف. |
| `RequestRestartTests.test_single_flight.fake(*args, **kwargs)` | 139 | راجع التنفيذ والـcallers في الملف. |
| `ActiveJobsTests.test_lists_running_scan_and_fuzz_job(self)` | 150 | راجع التنفيذ والـcallers في الملف. |
| `ActiveJobsTests.test_finished_jobs_are_not_listed(self)` | 179 | راجع التنفيذ والـcallers في الملف. |
| `ActiveJobsTests.test_unreadable_database_is_surfaced_not_ignored(self)` | 196 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests._write_cfg(self, tmp, **overrides)` | 209 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_launches_relaunch_command_and_removes_config(self)` | 217 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_negative_delay_floored_to_zero(self)` | 230 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_missing_config_argument_prints_usage(self)` | 239 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_unreadable_config_fails_without_spawning(self)` | 242 | راجع التنفيذ والـcallers في الملف. |
| `RestartWorkerTests.test_relaunch_failure_keeps_config_for_debugging(self)` | 254 | راجع التنفيذ والـcallers في الملف. |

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
| `CookieBindingTests.test_https_only_session_never_sent_over_cleartext.fake(url, *args, **kwargs)` | 63 | راجع التنفيذ والـcallers في الملف. |
| `CookieBindingTests.test_deleted_session_fails_loudly(self)` | 73 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests._fixture(self, seen)` | 83 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests._fixture.collector(project, workdir)` | 84 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests.test_scan_binds_session_and_persists_it(self)` | 89 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests.test_scan_without_session_stays_anonymous(self)` | 104 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests.test_unknown_session_refused_before_collectors(self)` | 117 | راجع التنفيذ والـcallers في الملف. |
| `ScanWiringTests.test_unknown_session_refused_before_collectors.collector(*args, **kwargs)` | 118 | راجع التنفيذ والـcallers في الملف. |

## tests/test_scope_policy.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `URLScopeTests.test_path_scheme_port_and_denies(self)` | 9 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_ambiguous_paths_and_invalid_policy_fail_closed(self)` | 31 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_atomic_write_keeps_existing_policy_on_bad_line(self)` | 38 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_snapshot_and_bad_runtime_policy(self)` | 45 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_legacy_bare_hosts_and_cidr_preserve_behavior(self)` | 56 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_redirect_into_denied_path_is_not_sent(self)` | 62 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_redirect_into_denied_path_is_not_sent.Handler.do_GET(self)` | 67 | راجع التنفيذ والـcallers في الملف. |
| `URLScopeTests.test_redirect_into_denied_path_is_not_sent.Handler.log_message(self, *args)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.export(self, rows)` | 88 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_hackerone_eligibility_is_not_bounty_and_exclusions_win(self)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_missing_eligibility_and_instructions_require_review(self)` | 107 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_unknown_type_aborts_whole_import_and_never_writes(self)` | 118 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_csv_explicit_mapping_and_malformed_rows(self)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `ScopeImportTests.test_confirmation_and_stale_preview_refused(self)` | 138 | راجع التنفيذ والـcallers في الملف. |
| `ScopeUITests.test_preview_then_confirmation_and_stale_digest(self)` | 149 | راجع التنفيذ والـcallers في الملف. |

## tests/test_services.py

| الدالة / method | السطر | الوصف |
|---|---:|---|
| `ServiceIdentityTests.setUp(self)` | 16 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_service_query_method_identity_and_sources(self)` | 21 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_crawler_preserves_services_and_merges_identical_sources(self)` | 39 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_relationship_attribution_and_diff_service_isolation(self)` | 58 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_unique_event_preserves_overall_and_service_prior(self)` | 72 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_known_service_never_uses_other_service_tech(self)` | 92 | راجع التنفيذ والـcallers في الملف. |
| `ServiceIdentityTests.test_legacy_snapshot_never_suppresses_known_service(self)` | 103 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.setUp(self)` | 114 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.tearDown(self)` | 124 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.finding(self, fid, url)` | 127 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.test_backup_idempotence_and_unresolved_history(self)` | 132 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.test_conflicting_services_split_without_duplicating_stats(self)` | 147 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.test_migration_failure_rolls_back_schema_and_data(self)` | 158 | راجع التنفيذ والـcallers في الملف. |
| `LegacyMigrationTests.test_migration_failure_rolls_back_schema_and_data.fail(con)` | 160 | راجع التنفيذ والـcallers في الملف. |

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

