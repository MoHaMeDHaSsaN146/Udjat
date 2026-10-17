# Operator sessions, authenticated crawl, role-diff and passive HAR import (decision 17.8)

## Sessions (`app/sessions.py`)

- Stored per project in `sessions.json` (best-effort 0600). A session binds a
  name + role to exactly one host (`app.example.test` or `host:port`).
- Cookie values are validated (count/format/size, no control characters), sent
  only to the bound host and never shown in listings, the dashboard or
  findings — surfaces show name/role/host/cookie-count only.
- Default-port canonicalization: a session bound to `app.example.test` also
  matches `app.example.test:443`/`:80`; a non-default port stays significant.
- `jar_for()` returns a cookie header *only* when the request host equals the
  binding; other in-scope hosts (e.g. an API on `api.example.test`) are crawled
  anonymously — no jar mixing, no cross-host forwarding.

## Authenticated crawl (`app/authcrawl.py`)

- Caps: `MAX_AUTH_PAGES = 100` and `MAX_AUTH_DEPTH = 3` per session per run
  (overridable per call but never uncapped by default). Every request goes
  through `scope.urlopen` — the single scope + redirect + budget opener — so
  links, redirects and subresources are scope-checked and budget-metered
  exactly like every other target request; out-of-scope redirects are refused
  by the transport and counted as blocked.
- Session expiry: a 401/403 or login-like redirect on the first page, or 5
  consecutive 401s mid-crawl, aborts with an explicit `SessionExpired` error.
  Udjat never guesses logins, replays credentials or refreshes sessions.
- `run_pair()` crawls one host as two sessions and feeds `role_diff`.

## Role-diff (`app/role_diff.py`)

- Pure set comparison: only-in-A, only-in-B and shared-path status differences.
- Differences are persisted as `AUTHZ` findings of kind `authz_candidate` with
  an explicit "candidate only — authorization matrix review required" note.
  A difference is never an authorization verdict: decision 4's matrix does the
  verdict with its own sessions, mutations and confirmation rules (session
  expiry and dynamic content can produce non-security diffs).

## Passive HAR import (`app/har_import.py`)

- Local parse only: no DNS, no replay, no resource fetch (the module has zero
  network calls; tests patch `socket`/`scope.urlopen` to fail on any use).
- Bounded: 64 MiB file cap, 10k-entry cap (explicit `truncated` flag), 2 KiB
  URL cap, dedupe by method+URL.
- Redaction before storage: `authorization`/`cookie`/`set-cookie`/api-key
  headers and cookies are dropped (counted), request bodies are never stored,
  and credential-looking query values (`token`, `session`, `sid`, `api_key`,
  `password`, …) plus URL userinfo are masked to `REDACTED`.
- In-scope URLs become endpoint seeds with provenance `har` + the operator's
  session label. Out-of-scope URLs are written to
  `har_imports/<label>-out-of-scope.txt` as discovery-only evidence — they
  never widen the scope policy and trigger no requests. Auth material is never
  taken from a HAR; real credentials enter only through the session store.

## Surface and verification

- Dashboard: `/projects/{name}/sessions` (list/add/delete, run crawl or
  role-diff, upload HAR, view candidates); linked from the project page.
- `tests/test_auth_crawl_har.py` (24 tests): host-locked jars and no
  cross-host cookie leakage, page/depth caps with every request through the
  opener, login expiry on first page and mid-crawl (no login attempt),
  out-of-scope redirect refusal, role-diff candidates persisted as candidates
  (never verdicts) with matrix note, HAR import with a fake transport proving
  zero network, secret-absence across every stored blob, provenance +
  session-label, discovery-only file, and the web surface including the
  passive upload route.
