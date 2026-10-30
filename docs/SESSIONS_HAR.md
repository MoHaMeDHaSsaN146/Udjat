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

## Login with operator-supplied credentials (`app/authlogin.py`)

A1. The operator registers a test account themselves and hands over the
username and password; the tool sends exactly ONE POST to the login endpoint and
stores the resulting cookies as a normal session, so everything below works
unchanged.

- **Credentials come from the operator only.** No generation, no signup, no
  guessing, no brute force: `login()` has no other source for them.
- **The password never lands anywhere durable.** `--login-pass-file` or
  `--login-pass-env` (or `UDJAT_LOGIN_PASS`); there is no `--login-pass` flag,
  and argparse refuses the prefix as ambiguous. The result dict, the session
  store, the log and the dashboard response all exclude it.
- **Verdicts are success / rejected / ambiguous.** An unclear response stays
  ambiguous; it is never upgraded to success.
- **Hidden state is echoed.** ASP.NET rejects a post without `__VIEWSTATE` and
  `__EVENTVALIDATION`, so the module carries a form parser that keeps values
  (`inputs.parse_forms` deliberately drops them).
- **One change-shaped password field disqualifies the form.** `password_new` +
  `password_conf` is a credential change, not a login.
- **A failed login never stops a scan.** The CLI prints one line and the scan
  runs anonymously.

CLI: `--login-url`, `--login-user`, `--login-pass-file`/`--login-pass-env`,
`--login-session`. Dashboard: the Sessions page, `action=login`.

### Second-order injection (`second-order-injection-candidate`)

With a session in the project, the form bridge names each POST field that can
store a value the account owns (text/textarea/email/url/tel, excluding search
and framework state) as a **suggestion**. It writes nothing.

Storing a canary is a state-changing POST and needs immediate approval — the
same rule as every other mutation. The login POST is the only write the tool
performs on its own, because its inputs are the operator's own.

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
