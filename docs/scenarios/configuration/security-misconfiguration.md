# Security misconfiguration (general)

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Default admin path.** A setup wizard stays reachable after install. Signal: `/setup` returns a form, not a redirect. Expected: reconfiguration or credential reset.
2. **Default credentials on a management UI.** A metrics/queue panel keeps `admin/admin`. Signal: the login accepts them. Expected: full control of the panel, often with internal network access.
3. **Directory browsing on an asset root.** `/static/` lists files. Signal: an index page with file names. Expected: source, backups and keys discovered by walking.
4. **Verbose server banner.** `Server: Apache/2.4.49`. Signal: exact version in a header. Expected: known-CVE targeting.
5. **Debug flag in a query.** `?debug=1` enables stack traces. Signal: the response includes file paths. Expected: information for the next step.
6. **Sample apps left deployed.** A framework's example app is reachable. Signal: `/examples/` or `/sample/` returns 200. Expected: an unpatched entry point with known issues.
7. **Management endpoint exposed.** `/actuator`, `/debug/pprof`, `/metrics` reachable anonymously. Signal: JSON with env vars or heap profiles. Expected: secrets and memory disclosure.
8. **TRACE enabled.** `TRACE` echoes the request including headers. Signal: a 200 with the request body. Expected: cookie theft via cross-site tracing.
9. **Unnecessary HTTP methods.** `PUT`/`DELETE` allowed on static paths. Signal: `OPTIONS` lists them. Expected: file write or deletion.
10. **Directory indexing with backups.** The listing includes `.bak` and `.old`. Signal: listed names. Expected: source disclosure.
11. **Path traversal in a static handler.** `/static/..%2f..%2fetc/passwd`. Signal: file contents. Expected: arbitrary read.
12. **Symlink following.** An uploaded symlink points outside the root. Signal: the target file is served. Expected: read outside the document root.
13. **Case-insensitive routing to a protected path.** `/ADMIN` bypasses a path rule. Signal: 200 instead of 403. Expected: access-control bypass.
14. **Trailing-dot/semicolon routing.** `/admin.` or `/admin;` reaches the handler. Signal: 200. Expected: filter bypass.
15. **Double extension.** `shell.php.jpg` executed as PHP. Signal: the response runs code. Expected: RCE.
16. **Backup of the config.** `config.php.bak` served as text. Signal: credentials in the body. Expected: database access.
17. **`.git` exposed.** `/.git/HEAD` returns a ref. Signal: a valid ref line. Expected: full source recovery.
18. **`.env` exposed.** `/.env` returns key-value pairs. Signal: `APP_KEY=` present. Expected: secret forgery and DB access.
19. **Cloud storage listing open.** A bucket root lists objects. Signal: XML `ListBucketResult`. Expected: mass download.
20. **CORS `*` on an authenticated API.** Signal: `Access-Control-Allow-Origin: *` with credentials reflected. Expected: cross-origin reads.
21. **Cache-control absent on private pages.** Signal: no `no-store`/`private`. Expected: shared caches serve one user's page to another.
22. **Proxy trust too wide.** `X-Forwarded-For` accepted from the internet. Signal: the app logs the spoofed IP. Expected: rate-limit and IP-allowlist bypass.
23. **Host header trusted.** Password-reset links built from `Host`. Signal: the link points at the attacker host. Expected: token theft.
24. **Error page with a stack trace.** Signal: framework frames and SQL in the body. Expected: schema and path disclosure.
25. **Default TLS certificate.** Self-signed on an internal panel. Signal: certificate mismatch. Expected: interception, and a sign the panel is unmanaged.
26. **HTTP allowed on a login page.** No HSTS, no redirect. Signal: plain HTTP serves the form. Expected: credential interception.
27. **Directory listing on an upload folder.** Signal: index of uploads. Expected: user files enumerated.
28. **Unrestricted file permissions on a config.** A world-readable secret file is served by a misrouted static handler. Signal: the file body. Expected: secret disclosure.
29. **Feature flag left on.** A beta endpoint without auth. Signal: `/beta/...` returns data. Expected: unauthenticated access to a new surface.
30. **Negative control.** Defaults changed, samples removed, debug off, `.git`/`.env` 404, CORS restricted. Signal: all probes clean. Expected: no finding.
