"""Ground truth for the exposure-library lab.

Every planted route maps to the draft playbook(s) that describe it. The
``kind`` column separates what the matcher can decide from path evidence
("path") from what it would need response content for ("content"). Content
rows are reported but not counted in the path-anchored recall number.

``negative`` routes are ordinary pages: any specific suggestion on them is a
false positive.
"""

from __future__ import annotations

PROJECT = "exposure-library-lab"
TARGET = "192.168.1.2"

# route -> (kind, expected draft ids)
EXPECTED: dict[str, tuple[str, list[str]]] = {
    "/server-status": ("path", ["apache-status-page-anonymous-access"]),
    "/server-info": ("path", ["apache-config-info-page-anonymous-access"]),
    "/Dockerfile": ("path", ["docker-build-file-web-root-exposure"]),
    "/package.json": ("path", ["node-package-manifest-file-exposure"]),
    "/phpinfo.php": ("path", ["phpinfo-page-exposed",
                              "php-info-page-exposure-check"]),
    "/metrics": ("path", ["prometheus-metrics-exposed",
                          "prometheus-metrics-endpoint-exposure"]),
    "/web.config": ("path", ["iis-web-config-file-exposure"]),
    "/WEB-INF/web.xml": ("path", ["java-web-inf-descriptor-exposure"]),
    "/.git/config": ("path", ["exposed-git-config",
                              "git-metadata-config-file-anonymous-read-check"]),
    "/.env": ("path", ["dot-env-file-anonymous-read-check"]),
    "/.DS_Store": ("path", ["ds-store-file-exposed",
                            "finder-ds-store-metadata-file-exposure"]),
    "/.svn/wc.db": ("path", ["subversion-working-copy-database-exposure"]),
    "/app.js.map": ("path", ["javascript-source-map-file-exposure"]),
    "/crossdomain.xml": ("path", ["crossdomain-wildcard-trust-observation"]),
    "/robots.txt": ("path", ["robots-sensitive-path-disclosure-scan"]),
    "/v2/": ("path", ["docker-registry-v2-anonymous"]),
    "/manager/html": ("path", ["tomcat-manager-reachable"]),
    "/script": ("path", ["jenkins-script-console-reachable"]),
    "/debug/pprof/": ("path", ["golang-pprof-debug-exposed"]),
    "/actuator": ("path", ["spring-actuator-exposure"]),
    "/swagger-ui.html": ("path", ["swagger-ui-exposed"]),
    "/api/dashboards/home": ("path", ["grafana-anon-dashboards"]),
    "/solr/": ("path", ["solr-admin-panel-reachable"]),
    "/api/overview": ("path", ["rabbitmq-management-reachable"]),
    "/debug.log": ("path", ["exposed-debug-log-file"]),
    "/uploads/": ("path", ["directory-listing-exposure"]),
    "/assets/": ("path", ["web-root-autoindex-directory-listing-probe"]),
    "/biz/admin": ("path", ["xff-internal-access-bypass"]),
    "/account/settings/.css": ("path", [
        "web-cache-deception-path-confusion"]),
    "/oauth2/authorize": ("path", ["oauth-state-parameter-missing"]),
    "/api/user": ("path", ["jsonp-callback-reflection-probe"]),
    "/admin-roles": ("content", ["method-based-access-control-bypass"]),
    "/internal/tickets/latest": ("content", ["unauth-protected-endpoint"]),
    "/dashboard": ("content", ["session-response-shared-cacheability-check"]),
    "/forgot-password": ("content", ["password-reset-user-enumeration"]),
    "/login": ("content", ["login-error-message-username-enumeration-differential",
                           "username-enumeration-different-responses"]),
    "/search": ("content", ["xpath-query-error-differential-probe"]),
    "/plain": ("content", ["missing-response-security-headers-baseline"]),
}

NEGATIVE: list[str] = ["/about", "/home"]
