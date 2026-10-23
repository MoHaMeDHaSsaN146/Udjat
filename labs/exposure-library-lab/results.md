# Exposure-library lab results (2026-10-23)

Engine before = 242e157 (pushed redesign), after = working tree.

Project exposure-library-lab, scan 1: 55 findings, 42 planted routes.


===== BEFORE (242e157) ===== suggestions=105 path=29/31 content=5/7
  /server-status             path    OK [('apache-status-page-anonymous-access', 0.55)]
  /server-info               path    OK [('apache-config-info-page-anonymous-access', 0.55)]
  /Dockerfile                path    OK [('docker-build-file-web-root-exposure', 0.55)]
  /package.json              path    OK [('node-package-manifest-file-exposure', 0.55)]
  /phpinfo.php               path    OK [('php-info-page-exposure-check', 0.55)]
  /metrics                   path    OK [('prometheus-metrics-endpoint-exposure', 0.55)]
  /web.config                path    OK [('iis-web-config-file-exposure', 0.42)]
  /WEB-INF/web.xml           path    OK [('java-web-inf-descriptor-exposure', 0.74)]
  /.git/config               path    OK [('exposed-git-config', 0.8)]
  /.env                      path    OK [('dot-env-file-anonymous-read-check', 0.55)]
  /.DS_Store                 path    OK [('ds-store-file-exposed', 0.55)]
  /.svn/wc.db                path    OK [('subversion-working-copy-database-exposure', 0.55)]
  /app.js.map                path    OK [('javascript-source-map-file-exposure', 0.55)]
  /crossdomain.xml           path    OK [('crossdomain-wildcard-trust-observation', 0.55)]
  /robots.txt                path    OK [('robots-sensitive-path-disclosure-scan', 0.55)]
  /v2/                       path    --
  /manager/html              path    OK [('tomcat-manager-reachable', 0.55)]
  /script                    path    OK [('jenkins-script-console-reachable', 0.55)]
  /debug/pprof/              path    OK [('golang-pprof-debug-exposed', 0.69)]
  /actuator                  path    OK [('spring-actuator-exposure', 0.55)]
  /swagger-ui.html           path    OK [('swagger-ui-exposed', 0.55)]
  /api/dashboards/home       path    OK [('grafana-anon-dashboards', 0.86)]
  /solr/                     path    OK [('solr-admin-panel-reachable', 0.55)]
  /api/overview              path    OK [('rabbitmq-management-reachable', 0.72)]
  /debug.log                 path    --
  /uploads/                  path    OK [('directory-listing-exposure', 0.44)]
  /assets/                   path    OK [('web-root-autoindex-directory-listing-probe', 0.51)]
  /biz/admin                 path    OK [('xff-internal-access-bypass', 0.74)]
  /account/settings/.css     path    OK [('web-cache-deception-path-confusion', 0.78)]
  /oauth2/authorize          path    OK [('oauth-state-parameter-missing', 0.8)]
  /api/user                  path    OK [('jsonp-callback-reflection-probe', 0.72)]
  /admin-roles               content --
  /internal/tickets/latest   content OK [('unauth-protected-endpoint', 0.91)]
  /dashboard                 content OK [('session-response-shared-cacheability-check', 0.55)]
  /forgot-password           content OK [('password-reset-user-enumeration', 0.0)]
  /login                     content OK [('login-error-message-username-enumeration-differential', 0.43)]
  /search                    content OK [('xpath-query-error-differential-probe', 0.53)]
  /plain                     content --
  negatives: {'/about': [], '/home': [('grafana-anon-dashboards', 0.51), ('https-forced-redirect-baseline-check', 0.51), ('server-version-banner-fingerprint-scan', 0.51)]}

===== AFTER ===== suggestions=73 path=30/31 content=5/7
  /server-status             path    OK [('apache-status-page-anonymous-access', 0.55)]
  /server-info               path    OK [('apache-config-info-page-anonymous-access', 0.55)]
  /Dockerfile                path    OK [('docker-build-file-web-root-exposure', 0.55)]
  /package.json              path    OK [('node-package-manifest-file-exposure', 0.55)]
  /phpinfo.php               path    OK [('php-info-page-exposure-check', 0.51)]
  /metrics                   path    OK [('prometheus-metrics-endpoint-exposure', 0.55)]
  /web.config                path    OK [('iis-web-config-file-exposure', 0.55)]
  /WEB-INF/web.xml           path    OK [('java-web-inf-descriptor-exposure', 0.7)]
  /.git/config               path    OK [('exposed-git-config', 0.76)]
  /.env                      path    OK [('dot-env-file-anonymous-read-check', 0.55)]
  /.DS_Store                 path    OK [('ds-store-file-exposed', 0.55)]
  /.svn/wc.db                path    OK [('subversion-working-copy-database-exposure', 0.8)]
  /app.js.map                path    OK [('javascript-source-map-file-exposure', 0.55)]
  /crossdomain.xml           path    OK [('crossdomain-wildcard-trust-observation', 0.55)]
  /robots.txt                path    OK [('robots-sensitive-path-disclosure-scan', 0.55)]
  /v2/                       path    --
  /manager/html              path    OK [('tomcat-manager-reachable', 0.55)]
  /script                    path    OK [('jenkins-script-console-reachable', 0.55)]
  /debug/pprof/              path    OK [('golang-pprof-debug-exposed', 0.59)]
  /actuator                  path    OK [('spring-actuator-exposure', 0.55)]
  /swagger-ui.html           path    OK [('swagger-ui-exposed', 0.55)]
  /api/dashboards/home       path    OK [('grafana-anon-dashboards', 0.82)]
  /solr/                     path    OK [('solr-admin-panel-reachable', 0.55)]
  /api/overview              path    OK [('rabbitmq-management-reachable', 0.67)]
  /debug.log                 path    OK [('exposed-debug-log-file', 0.55)]
  /uploads/                  path    OK [('directory-listing-exposure', 0.36)]
  /assets/                   path    OK [('web-root-autoindex-directory-listing-probe', 0.44)]
  /biz/admin                 path    OK [('xff-internal-access-bypass', 0.7)]
  /account/settings/.css     path    OK [('web-cache-deception-path-confusion', 0.74)]
  /oauth2/authorize          path    OK [('oauth-state-parameter-missing', 0.8)]
  /api/user                  path    OK [('jsonp-callback-reflection-probe', 0.64)]
  /admin-roles               content OK [('method-based-access-control-bypass', 0.55)]
  /internal/tickets/latest   content OK [('unauth-protected-endpoint', 0.9)]
  /dashboard                 content OK [('session-response-shared-cacheability-check', 0.55)]
  /forgot-password           content OK [('password-reset-user-enumeration', 0.0)]
  /login                     content --
  /search                    content OK [('xpath-query-error-differential-probe', 0.46)]
  /plain                     content --
  negatives: {'/about': [], '/home': [('grafana-anon-dashboards', 0.44), ('https-forced-redirect-baseline-check', 0.44), ('server-version-banner-fingerprint-scan', 0.44)]}
