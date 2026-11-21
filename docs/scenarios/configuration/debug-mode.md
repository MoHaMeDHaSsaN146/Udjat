# Debug mode / exposed debug pages

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Framework debug page on error.** A 500 renders a traceback with locals. Signal: file paths and variable values in the body. Expected: secrets and schema.
2. **Debug flag in the query.** `?debug=true` switches templates to verbose. Signal: extra sections appear. Expected: internals exposed to any user.
3. **Debug flag in a cookie.** A cookie value enables it. Signal: setting the cookie changes the output. Expected: the same, with no URL trace.
4. **Django `DEBUG=True`.** Signal: the yellow error page with settings. Expected: `SECRET_KEY`, DB URL.
5. **Laravel `APP_DEBUG=true`.** Signal: the Ignition-style page with env values. Expected: credentials, and a possible RCE gadget in old versions.
6. **Spring Boot actuator.** `/actuator/env`, `/actuator/heapdump`. Signal: JSON with property sources, or a heap file. Expected: secrets and session data.
7. **`/debug/pprof`.** Signal: a profile index. Expected: memory with tokens; CPU exhaustion if profiled.
8. **Rails `better_errors`.** Signal: an interactive console page. Expected: code execution in development leftovers.
9. **PHP `display_errors=On`.** Signal: warnings with full paths. Expected: path disclosure, and partial source in some errors.
10. **`X-Debug-Token` header.** Signal: a profiler token on every response. Expected: the profiler UI reveals queries and config.
11. **Profiler UI reachable.** `/_profiler/`. Signal: a list of requests. Expected: POST bodies and cookies of other users.
12. **Debug route registered in production.** `/debug/routes` lists the router. Signal: every route and middleware. Expected: hidden admin routes.
13. **Debug SQL console.** `/debug/sql` executes queries. Signal: a form. Expected: full database read.
14. **Debug mail catcher.** `/mail` shows sent messages. Signal: an inbox UI. Expected: reset tokens.
15. **Debug cache viewer.** `/cache` lists keys. Signal: keys with values. Expected: session data.
16. **Debug config dump.** `/config` prints settings. Signal: JSON with secrets. Expected: direct credential use.
17. **Verbose SQL in the response.** A query error prints the statement. Signal: `SELECT ... WHERE`. Expected: schema mapping.
18. **Debug timing panel.** A footer shows query timings and counts. Signal: the panel is present. Expected: a blind-SQLi oracle.
19. **Debug headers with build info.** `X-Build`, `X-Commit`. Signal: commit hash. Expected: source lookup for that exact revision.
20. **Feature-flag debug listing.** `/flags` prints all flags. Signal: JSON. Expected: unreleased features and bypass toggles.
21. **Debug mode changes auth.** Debug bypasses the login. Signal: `/` returns 200 with a banner. Expected: full unauthenticated access.
22. **Debug endpoint with a stack trace on demand.** `/debug/throw`. Signal: a traceback. Expected: path and version disclosure.
23. **Source maps served in debug.** Signal: `.map` accessible. Expected: front-end source.
24. **Debug log endpoint.** `/logs?tail=100`. Signal: log lines with tokens. Expected: credential harvesting.
25. **Negative control.** Errors return a generic page with a correlation id, and no debug routes exist. Signal: no trace, no `/debug`. Expected: no finding.
