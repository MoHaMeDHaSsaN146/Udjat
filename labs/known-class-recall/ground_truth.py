"""Ground truth for the known-class recall test.

Every case is a REAL instance served by lab_app.py, not a marker: the route
below genuinely exhibits the class the draft tests for. `signal` records what
the matcher would need to see, which is what makes the false-negative reasons
honest:

  file    the route itself is the artifact (path evidence is sufficient)
  status  the response status/body is the observable
  header  a response header is the observable
  body    the response body is the observable
  behavior a differential across requests is the observable

The recall bar: if the target really has the instance, the tool must surface
the registered draft for it.
"""

CASES = [
    # --- CONFIG / INFO: artifacts exposed at a named path ------------------
    {"id": "exposed-debug-log-file", "category": "CONFIG",
     "route": "/debug.log", "signal": "file", "mechanism": "path",
     "instance": "real Python traceback log served at /debug.log"},
    {"id": "iis-web-config-file-exposure", "category": "AUTHN",
     "route": "/web.config", "signal": "file", "mechanism": "path",
     "instance": "real IIS web.config with a connection string"},
    {"id": "javascript-source-map-file-exposure", "category": "INFO",
     "route": "/app.js.map", "signal": "file", "mechanism": "path",
     "instance": "real source map JSON with sourcesContent"},
    {"id": "java-web-inf-descriptor-exposure", "category": "INFO",
     "route": "/WEB-INF/web.xml", "signal": "file", "mechanism": "path",
     "instance": "real servlet descriptor readable at /WEB-INF/web.xml"},
    {"id": "phpinfo-page-exposed", "category": "INFO",
     "route": "/phpinfo.php", "signal": "file", "mechanism": "path",
     "instance": "real phpinfo page with PHP Version 7.4.3"},
    {"id": "node-package-manifest-file-exposure", "category": "INFO",
     "route": "/package.json", "signal": "file", "mechanism": "path",
     "instance": "real npm manifest with dependencies"},
    {"id": "swagger-ui-exposed", "category": "INFO",
     "route": "/swagger-ui.html", "signal": "file", "mechanism": "path",
     "instance": "real Swagger UI page linking /v3/api-docs"},
    {"id": "crossdomain-wildcard-trust-observation", "category": "CONFIG",
     "route": "/crossdomain.xml", "signal": "file", "mechanism": "path",
     "instance": "real crossdomain policy with allow-access-from domain=*"},
    {"id": "directory-listing-exposure", "category": "INFO",
     "route": "/uploads/", "signal": "body", "mechanism": "content",
     "instance": "real autoindex listing (Index of /uploads + Parent Directory)"},
    {"id": "apache-status-page-anonymous-access", "category": "INFO",
     "route": "/server-status", "signal": "body", "mechanism": "content",
     "instance": "real Apache server-status page, no auth"},
    {"id": "spring-actuator-exposure", "category": "AUTHN",
     "route": "/actuator", "signal": "body", "mechanism": "content",
     "instance": "real actuator _links JSON with env/heapdump, no auth"},
    {"id": "dot-env-file-anonymous-read-check", "category": "AUTHN",
     "route": "/.env", "signal": "file", "mechanism": "path",
     "instance": "real .env with DATABASE_URL and SECRET_KEY"},
    {"id": "exposed-git-config", "category": "INFO",
     "route": "/.git/config", "signal": "file", "mechanism": "path",
     "instance": "real git config with repositoryformatversion + origin"},
    {"id": "nginx-alias-off-by-slash", "category": "INPVAL",
     "route": "/static../", "signal": "body", "mechanism": "content",
     "instance": "real alias traversal serving the parent directory index"},

    # --- header/body/behaviour classes ------------------------------------
    {"id": "docker-registry-v2-anonymous", "category": "AUTHN",
     "route": "/v2/", "signal": "header", "mechanism": "content",
     "instance": "registry v2 API answering 200 with Docker-Distribution-Api-Version"},
    {"id": "grafana-anon-dashboards", "category": "AUTHN",
     "route": "/api/dashboards/home", "signal": "body", "mechanism": "content",
     "instance": "anonymous Grafana home-dashboard JSON"},
    {"id": "oauth-state-parameter-missing", "category": "AUTHN",
     "route": "/oauth2/authorize", "signal": "header", "mechanism": "content",
     "instance": "authorize redirect with client_id+redirect_uri and no state"},
    {"id": "unauth-protected-endpoint", "category": "AUTHN",
     "route": "/internal/tickets/latest", "signal": "body", "mechanism": "content",
     "instance": "internal tickets endpoint answering 200 anonymously"},
    {"id": "opencode3-open-redirect", "category": "INPVAL",
     "route": "/redirect?next=", "signal": "header", "mechanism": "content",
     "instance": "Location header honours an external next value"},
    {"id": "opencode3-ssti-arithmetic", "category": "INPVAL",
     "route": "/search?q={{7391*3}}", "signal": "body", "mechanism": "behavior",
     "instance": "server evaluates {{7391*3}} to 22173 in the response"},
    {"id": "opencode3-xxe-internal-entity", "category": "INPVAL",
     "route": "/xml", "signal": "body", "mechanism": "behavior",
     "instance": "XML parser expands a locally declared internal entity"},
    {"id": "opencode3-reflected-xss-marker", "category": "INPVAL",
     "route": "/search?q=", "signal": "body", "mechanism": "behavior",
     "instance": "search reflects unencoded markup into the page"},
    {"id": "clickjacking-frame-protection-missing", "category": "CLIENT",
     "route": "/", "signal": "header", "mechanism": "absence",
     "instance": "home page sends no X-Frame-Options or CSP frame-ancestors"},
    {"id": "cors-live-probe", "category": "CLIENT",
     "route": "/api/profile", "signal": "header", "mechanism": "content",
     "instance": "API reflects any Origin with Allow-Credentials true"},
    {"id": "session-cookie-attribute-hygiene-spot-check", "category": "SESS",
     "route": "/", "signal": "header", "mechanism": "absence",
     "instance": "session cookie set without Secure/HttpOnly"},
    {"id": "weak-session-id-probe", "category": "SESS",
     "route": "/", "signal": "header", "mechanism": "absence",
     "instance": "session id is 8 hex chars (insufficient entropy)"},
]

PROJECT = "known-class-recall"
TARGET = "127.0.0.1"
# The pipeline builds URLs from the hostname alone (target_host strips a
# port), so the lab must answer on 80 for the real collectors to reach it.
PORT = 80
