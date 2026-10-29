"""50 invented single-step scenarios + 18 decoys, in one table.

Scope: the classes the chain round and the parallel round-3 batch do NOT cover —
build leftovers that ship into the web root, API descriptor documents,
token/session material a page or URL leaks, server/version/method banners, and
legacy debug/admin consoles.

Every scenario is INVENTED. The document shape is the real product's or file
format's own grammar (a real `.DS_Store` header, a real `$apr1$` hash line, a
real `edmx:Edmx` envelope); the host, data and deployment are fabricated. None
of it is attributed to a CVE, an advisory or a write-up.

`fmt` is the body-format id the draft keys on (None = the draft keys on a
header/parameter name instead, which is Tier B evidence in the same engine).
"""

from __future__ import annotations

JSON = "application/json"
TEXT = "text/plain; charset=utf-8"
HTML = "text/html; charset=utf-8"
XML = "application/xml"
BIN = "application/octet-stream"

SCENARIOS = [
    # ---------------------------------------------------------------- A. build leftovers
    dict(id="ds-store-web-root", cls="build leftover", stack="macOS upload",
         route="/.DS_Store", ctype=BIN, fmt="ds-store", severity="low",
         body=b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00\x00\x00\x08\x00\x00\x00\x00"
              b"\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00deploy",
         indicator="http://example.test/.DS_Store — Finder metadata file served",
         technique=("A .DS_Store committed with the site lists every file name in "
                    "the directory, including ones no link points at."),
         steps=["Send one GET to /.DS_Store.",
                "Confirm only when the body is the Finder metadata file (its own "
                "binary header), not a text file that mentions it.",
                "Report the path and the file size only. Do not enumerate the "
                "names inside the file.",
                "A 404 or an HTML page is absence."],
         keywords=["ds_store", "finder"]),
    dict(id="svn-entries-served", cls="build leftover", stack="Subversion",
         route="/.svn/entries", ctype=TEXT, fmt="svn-entries", severity="medium",
         body=b"12\ndir\n10\nsvn://svn.example.test/repos/app\nsvn:wc:ra_dav:version-url\n"
              b"/repos/!svn/ver/118/trunk\n",
         indicator="http://example.test/.svn/entries — Subversion working-copy metadata served",
         technique=("A .svn directory left in the web root hands over the working "
                    "copy layout and, in older formats, the pristine copies of "
                    "every file."),
         steps=["Send one GET to /.svn/entries.",
                "Confirm only when the body is the working-copy entries file.",
                "Report the path and the repository URL only. Do not fetch a "
                "pristine copy.",
                "A 404 is absence."],
         keywords=["svn", "wcprops"]),
    dict(id="git-head-served", cls="build leftover", stack="git",
         route="/.git/HEAD", ctype=TEXT, fmt="git-head", severity="medium",
         body=b"ref: refs/heads/main\n",
         indicator="http://example.test/.git/HEAD — git metadata directory served",
         technique=("A served .git/HEAD proves the whole repository is reachable: "
                    "objects, refs and the commit history follow from it."),
         steps=["Send one GET to /.git/HEAD.",
                "Confirm only when the body is a git ref pointer.",
                "Report the path and the branch name only. Do not fetch objects.",
                "A 404 is absence."],
         keywords=["heads", "detached"]),
    dict(id="htpasswd-served", cls="build leftover", stack="Apache",
         route="/.htpasswd", ctype=TEXT, fmt="htpasswd-file", severity="high",
         body=b"ops:$apr1$Y0kQ9v2m$3sV0nB8pQeR7tLxW1cZ4d/\nadmin:$2y$10$Qm9vX1sT"
              b"eR2bY8nK4pL0cuJ7wA6hD3fG5iM1oP9qS2tU\n",
         indicator="http://example.test/.htpasswd — basic-auth password file served",
         technique=("The password file behind HTTP basic auth is served as text. "
                    "The hashes are offline-crackable and name the accounts."),
         steps=["Send one GET to /.htpasswd.",
                "Confirm only when the body is a password file (one or more "
                "`user:hash` lines with a recognised hash prefix).",
                "Report the user NAMES and the hash ALGORITHM only. Never quote a "
                "hash, never attempt a crack.",
                "A 403 or 404 is absence."],
         keywords=["htpasswd", "apr1"]),
    dict(id="bash-history-served", cls="build leftover", stack="Linux",
         route="/backup/.bash_history", ctype=TEXT, fmt="bash-history",
         severity="medium",
         body=b"ls -la /var/www\ncd /var/www/app\nsudo -u deploy git pull\n"
              b"ssh deploy@10.4.2.9\nmysql -u root -p orders < dump.sql\n",
         indicator="http://example.test/backup/.bash_history — shell history served",
         technique=("A shell history names the commands, hosts and sometimes the "
                    "credentials an operator used. It is a map of the estate."),
         steps=["Send one GET to the history path.",
                "Confirm only when the body is a shell history (several command "
                "lines with a prompt-less run of cd/sudo/ssh).",
                "Report the path and the count of lines only. Never quote a "
                "command that carries a password.",
                "A 404 is absence."],
         keywords=["bash", "history", "sudo"]),
    dict(id="composer-lock-served", cls="dependency manifest", stack="PHP",
         route="/composer.lock", ctype=JSON, fmt="composer-lock", severity="low",
         body=b'{"_readme":["This file locks the dependencies"],"content-hash":'
              b'"9f2c1a","packages":[{"name":"guzzlehttp/guzzle","version":"6.5.5"},'
              b'{"name":"symfony/http-kernel","version":"4.4.0"}]}',
         indicator="http://example.test/composer.lock — PHP dependency lock file served",
         technique=("A lock file pins exact versions, which is a precise inventory "
                    "of the vulnerable components behind the site."),
         steps=["Send one GET to /composer.lock.",
                "Confirm only when the body is a composer lock document.",
                "Report the package count and the first few names only.",
                "A 404 is absence."],
         keywords=["composer", "packages"]),
    dict(id="npm-lock-served", cls="dependency manifest", stack="Node.js",
         route="/package-lock.json", ctype=JSON, fmt="npm-lock", severity="low",
         body=b'{"name":"storefront","version":"3.1.0","lockfileVersion":2,'
              b'"packages":{"":{"name":"storefront"},"node_modules/lodash":'
              b'{"version":"4.17.11"}}}',
         indicator="http://example.test/package-lock.json — npm lock file served",
         technique=("The npm lock file names every installed version, including "
                    "the transitive ones nobody audits."),
         steps=["Send one GET to /package-lock.json.",
                "Confirm only when the body is an npm lock document.",
                "Report the package count only. Do not fetch the packages.",
                "A 404 is absence."],
         keywords=["lockfileversion", "packages"]),
    dict(id="wp-config-backup-served", cls="config backup", stack="WordPress",
         route="/wp-config.php.bak", ctype=TEXT, fmt="wp-config-backup",
         severity="critical",
         body=b"<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'wp_app');\n"
              b"define('DB_PASSWORD', 'S3cret-Do-Not-Store');\n"
              b"$table_prefix = 'wp_';\n",
         indicator="http://example.test/wp-config.php.bak — editor backup of the WordPress config served",
         technique=("Editors and deploy scripts leave `wp-config.php.bak` next to "
                    "the real file. PHP is not executed for the backup extension, "
                    "so the credentials are served as text."),
         steps=["Send one GET to the backup path.",
                "Confirm only when the body is a WordPress config (database "
                "constants plus a table prefix).",
                "Report the KEY NAMES only. Never quote the password constant's "
                "value.",
                "A 404 or an executed (blank) page is absence."],
         keywords=["wp-config", "table_prefix"]),
    dict(id="sql-dump-served", cls="backup exposure", stack="MySQL",
         route="/backup/db.sql", ctype=TEXT, fmt="sql-dump", severity="critical",
         body=b"-- MySQL dump 10.13  Distrib 8.0.34\n-- Host: localhost  Database: orders\n"
              b"CREATE TABLE `users` (`id` int, `email` varchar(255));\n"
              b"INSERT INTO `users` VALUES (1,'a@example.test'),(2,'b@example.test');\n",
         indicator="http://example.test/backup/db.sql — database dump served",
         technique=("A dump in the web root is the whole database: schema, rows, "
                    "and usually the password hashes."),
         steps=["Send one GET to the dump path.",
                "Confirm only when the body is a SQL dump (its own header "
                "comment plus an INSERT INTO statement).",
                "Report the path and the table names only. Never quote a row.",
                "A 404 is absence."],
         keywords=["mysqldump", "copydump"]),
    dict(id="phpunit-config-served", cls="build leftover", stack="PHP",
         route="/phpunit.xml", ctype=XML, fmt="phpunit-config", severity="low",
         body=b'<?xml version="1.0"?>\n<phpunit bootstrap="tests/bootstrap.php">\n'
              b'  <testsuite name="unit"><directory>tests/unit</directory></testsuite>\n'
              b'</phpunit>\n',
         indicator="http://example.test/phpunit.xml — test runner configuration served",
         technique=("Test configuration names the test layout, the bootstrap file "
                    "and often the database DSN used by the suite."),
         steps=["Send one GET to /phpunit.xml.",
                "Confirm only when the body is a test-runner configuration.",
                "Report the path only.",
                "A 404 is absence."],
         keywords=["phpunit", "testsuite"]),
    dict(id="web-config-served", cls="config exposure", stack="IIS/ASP.NET",
         route="/web.config", ctype=XML, fmt="web-config", severity="high",
         body=b'<?xml version="1.0"?>\n<configuration>\n  <system.webServer>\n'
              b'    <handlers accessPolicy="Read, Script" />\n  </system.webServer>\n'
              b'  <connectionStrings><add name="orders" connectionString='
              b'"Server=10.4.2.9;Database=orders;User Id=app;Password=S3cret" />'
              b'</connectionStrings>\n</configuration>\n',
         indicator="http://example.test/web.config — IIS configuration served as text",
         technique=("A served web.config carries connection strings and machine "
                    "keys. IIS normally blocks it, so a 200 means the handler "
                    "mapping is wrong."),
         steps=["Send one GET to /web.config.",
                "Confirm only when the body is an IIS configuration document.",
                "Report the connection-string NAMES only. Never quote a password.",
                "A 404 or 500 is absence."],
         keywords=["configuration", "webserver"]),
    dict(id="crossdomain-policy-wildcard", cls="cross-domain policy", stack="Flash/Silverlight",
         route="/crossdomain.xml", ctype=XML, fmt="crossdomain-policy", severity="medium",
         body=b'<?xml version="1.0"?>\n<cross-domain-policy>\n'
              b'  <allow-access-from domain="*" secure="false" />\n'
              b'</cross-domain-policy>\n',
         indicator="http://example.test/crossdomain.xml — cross-domain policy allows every origin",
         technique=("A wildcard cross-domain policy lets any site read the "
                    "responses this origin serves, including authenticated ones."),
         steps=["Send one GET to /crossdomain.xml.",
                "Confirm only when the body is a cross-domain policy with a "
                "wildcard grant.",
                "Report the policy path and the wildcard only.",
                "A restrictive policy is not this class."],
         keywords=["cross-domain", "allow-access-from"]),

    # ---------------------------------------------------------------- B. API descriptors
    dict(id="wsdl-definition-served", cls="API descriptor", stack="SOAP/.NET",
         route="/services/Orders.wsdl", ctype=XML, fmt="wsdl-definition",
         severity="low",
         body=b'<?xml version="1.0"?>\n<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"'
              b' targetNamespace="http://tempuri.org/">\n'
              b'  <service name="Orders"><port name="OrdersSoap" binding="tns:OrdersSoap"/>'
              b'</service>\n</definitions>\n',
         indicator="http://example.test/services/Orders.wsdl — SOAP service description served",
         technique=("A WSDL lists every operation, message and internal endpoint "
                    "the SOAP service exposes. It is the API's map."),
         steps=["Send one GET to the WSDL path.",
                "Confirm only when the body is a WSDL definitions document.",
                "Report the service name and the operation count only. Do not call "
                "an operation.",
                "A 404 is absence."],
         keywords=["wsdl", "definitions"]),
    dict(id="odata-metadata-served", cls="API descriptor", stack="OData",
         route="/odata/$metadata", ctype=XML, fmt="odata-metadata", severity="low",
         body=b'<?xml version="1.0"?>\n<edmx:Edmx Version="4.0" '
              b'xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx">\n'
              b'  <edmx:DataServices><Schema Namespace="Orders">'
              b'<EntityType Name="Order"/></Schema></edmx:DataServices>\n</edmx:Edmx>\n',
         indicator="http://example.test/odata/$metadata — OData service metadata served",
         technique=("The OData metadata document is a complete entity model: every "
                    "entity, property and navigation path."),
         steps=["Send one GET to the metadata path.",
                "Confirm only when the body is an OData metadata document.",
                "Report the entity count only. Do not query an entity set.",
                "A 404 is absence."],
         keywords=["edmx", "dataservices"]),
    dict(id="grpc-reflection-open", cls="API descriptor", stack="gRPC",
         route="/grpc/reflection", ctype=JSON, fmt="grpc-reflection", severity="medium",
         body=b'{"fileDescriptorResponse":{"fileDescriptorProto":'
              b'["CgZvcmRlcnM=","CgZiaWxsaW5n"]}}',
         indicator="http://example.test/grpc/reflection — gRPC server reflection answered",
         technique=("Server reflection hands out the compiled service descriptors, "
                    "so every method and message is enumerable without the .proto "
                    "files."),
         steps=["Send one GET to the reflection route the gateway exposes.",
                "Confirm only when the body is a reflection response carrying file "
                "descriptors.",
                "Report the descriptor count only. Do not invoke a method.",
                "A 404 or an unimplemented error is absence."],
         keywords=["grpc", "reflection"]),
    dict(id="graphql-field-suggestions", cls="API descriptor", stack="GraphQL",
         route="/graphql", ctype=JSON, fmt="graphql-suggestions", severity="low",
         body=b'{"errors":[{"message":"Cannot query field \\"usr\\" on type '
              b'\\"Query\\". Did you mean \\"user\\" or \\"users\\"?",'
              b'"locations":[{"line":1,"column":2}],'
              b'"extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}',
         indicator="http://example.test/graphql — schema suggestions returned to an invalid query",
         technique=("A GraphQL server that answers with field suggestions hands "
                    "out the schema one typo at a time, even with introspection "
                    "disabled."),
         steps=["Send one GET with an invalid field name.",
                "Confirm only when the error suggests concrete field names.",
                "Report the suggestion count only. Do not walk the schema.",
                "A generic syntax error is not this class."],
         keywords=["graphql", "typename"]),
    dict(id="graphiql-ide-exposed", cls="API descriptor", stack="GraphQL",
         route="/graphiql", ctype=HTML, fmt="graphiql-ui", severity="low",
         body=b'<!doctype html><html><head><title>GraphiQL</title></head><body>'
              b'<div id="graphiql" data-graphql-endpoint="/graphql">GraphiQL</div>'
              b'<script src="/graphiql.js"></script></body></html>',
         indicator="http://example.test/graphiql — GraphiQL IDE served in production",
         technique=("The in-browser IDE is a development tool. Served in "
                    "production it documents the schema and lets anyone run a "
                    "query by hand."),
         steps=["Send one GET to the IDE path.",
                "Confirm only when the page is the IDE shell itself.",
                "Report the path only. Do not run a query.",
                "A 404 is absence."],
         keywords=["graphiql"]),
    dict(id="raml-spec-served", cls="API descriptor", stack="RAML",
         route="/api.raml", ctype=TEXT, fmt="raml-spec", severity="low",
         body=b"#%RAML 1.0\nbaseUri: https://api.example.test/\ntitle: Orders\n"
              b"/orders:\n  get:\n    description: list orders\n",
         indicator="http://example.test/api.raml — RAML API definition served",
         technique=("A served RAML document is the API contract, including the "
                    "internal base URI and every resource."),
         steps=["Send one GET to the RAML path.",
                "Confirm only when the body is a RAML document.",
                "Report the path and the base URI only.",
                "A 404 is absence."],
         keywords=["raml", "baseuri"]),
    dict(id="asyncapi-spec-served", cls="API descriptor", stack="AsyncAPI",
         route="/asyncapi.json", ctype=JSON, fmt="asyncapi-spec", severity="low",
         body=b'{"asyncapi":"2.6.0","info":{"title":"Orders events"},'
              b'"channels":{"orders.created":{"subscribe":{}}}}',
         indicator="http://example.test/asyncapi.json — AsyncAPI definition served",
         technique=("The AsyncAPI document names every event channel and broker, "
                    "which is the message-bus map."),
         steps=["Send one GET to the AsyncAPI path.",
                "Confirm only when the body is an AsyncAPI document.",
                "Report the channel count only.",
                "A 404 is absence."],
         keywords=["asyncapi", "channels"]),
    dict(id="jsonp-callback-enabled", cls="API behaviour", stack="REST/JSONP",
         route="/api/users?callback=cb", ctype="application/javascript", fmt=None,
         severity="low",
         body=b'cb([{"id":1,"name":"A"},{"id":2,"name":"B"}]);\n',
         indicator="http://example.test/api/users?callback=cb — the API wraps its JSON in a caller-chosen callback",
         technique=("A JSONP endpoint reflects the caller's callback name, so any "
                    "origin can read the response through a script tag. The "
                    "`callback` parameter is the evidence."),
         steps=["Send one GET with a benign callback value.",
                "Confirm only when the response is the data wrapped in exactly "
                "that callback name.",
                "Report the parameter name only. Do not test a malicious "
                "callback.",
                "A JSON response that ignores the parameter is not this class."],
         keywords=["jsonp", "jsonp_callback"]),

    # ---------------------------------------------------------------- C. token/session
    dict(id="jwt-in-reset-url", cls="token in URL", stack="SaaS app",
         route="/account/reset?token=eyJhbGciOiJIUzI1NiJ9.eyJ1aWQiOjF9.abc123",
         ctype=HTML, fmt=None, severity="high",
         body=b'<!doctype html><html><body><h1>Choose a new password</h1>'
              b'<form method="post"><input name="password" type="password">'
              b'</form></body></html>',
         indicator="http://example.test/account/reset?token=eyJ... — password-reset token carried in the URL",
         technique=("A reset token in the query string lands in proxy logs, "
                    "browser history and Referer headers. The `token` parameter "
                    "holding a JWT-shaped value is the evidence."),
         steps=["Send one GET with a syntactically valid but expired-looking token.",
                "Confirm only when the page accepts the token parameter as the "
                "reset identity (a reset form is rendered).",
                "Report the parameter name only. Never quote the token, never "
                "submit the form.",
                "A generic 'invalid token' page is not this class."],
         keywords=["jwt", "eyj"]),
    dict(id="api-key-in-query", cls="token in URL", stack="REST",
         route="/api/v1/orders?api_key=ak_live_9f2c1a4b", ctype=JSON, fmt=None,
         severity="high",
         body=b'{"orders":[{"id":1041,"total":129.0}]}',
         indicator="http://example.test/api/v1/orders?api_key=... — API key accepted in the query string",
         technique=("An API key in the query string is logged by every proxy and "
                    "shared in every copied URL. The `api_key` parameter is the "
                    "evidence that the key travels in the URL."),
         steps=["Send one GET with the operator's own key.",
                "Confirm only when the response is data and the request was "
                "authenticated by the query parameter alone.",
                "Report the parameter name only. Never quote the key.",
                "A 401 is the gate holding."],
         keywords=["api_key", "apikey"]),
    dict(id="bearer-token-in-js", cls="token in asset", stack="SPA",
         route="/static/app.js", ctype="application/javascript", fmt="bearer-token-js",
         severity="high",
         body=b'const cfg={api:"https://api.example.test"};\n'
              b'fetch(cfg.api+"/me",{headers:{Authorization:"Bearer '
              b'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2ln"}});\n',
         indicator="http://example.test/static/app.js — a bearer token hardcoded in the bundle",
         technique=("A token compiled into the JavaScript bundle is served to every "
                    "visitor. The Authorization header with a Bearer value in a "
                    "static asset is the evidence."),
         steps=["Send one GET to the bundle.",
                "Confirm only when the asset contains an Authorization header with "
                "a Bearer value.",
                "Report the asset path only. Never quote the token.",
                "A bundle that reads the token from storage is not this class."],
         keywords=["bearer", "authorization"]),
    dict(id="session-id-in-url", cls="session in URL", stack="Java servlet",
         route="/portal/home;jsessionid=8F2A1C9D4E", ctype=HTML, fmt="jsessionid-url",
         severity="medium",
         body=b'<!doctype html><html><body><h1>Portal</h1>'
              b'<a href="/portal/home;jsessionid=8F2A1C9D4E">Home</a></body></html>',
         indicator="http://example.test/portal/home;jsessionid=... — session identifier carried in the URL",
         technique=("URL-rewritten sessions leak through logs, Referer and shared "
                    "links. The `;jsessionid=` path parameter is the evidence."),
         steps=["Send one GET to the route.",
                "Confirm only when the served links carry a session identifier in "
                "the path.",
                "Report the route only. Never quote the identifier.",
                "A cookie-only session is not this class."],
         keywords=["jsessionid"]),
    dict(id="signed-url-long-expiry", cls="token in URL", stack="S3-compatible",
         route="/files/report.pdf?X-Amz-Signature=9f2c1a&X-Amz-Expires=604800",
         ctype="application/pdf", fmt=None, severity="medium",
         body=b"%PDF-1.4\n%lab\n",
         indicator="http://example.test/files/report.pdf?X-Amz-Signature=... — pre-signed URL valid for a week",
         technique=("A week-long pre-signed URL is a bearer capability: anyone "
                    "with the link has the object until it expires. The "
                    "`X-Amz-Expires` parameter is the evidence."),
         steps=["Send one GET to the signed URL the operator holds.",
                "Confirm only when the object is served and the expiry parameter "
                "is measured in days.",
                "Report the expiry in days only. Never quote the signature.",
                "An expired signature is not this class."],
         keywords=["signature", "expires"]),
    dict(id="oauth-implicit-token", cls="auth flow", stack="OAuth 2.0",
         route="/oauth/authorize?response_type=token&client_id=web&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcb",
         ctype=HTML, fmt="oauth-implicit", severity="medium",
         body=b'<!doctype html><html><body><h1>Authorize web</h1>'
              b'<a href="/oauth/authorize?response_type=token&client_id=web">Sign in</a>'
              b'<script>location.hash="access_token=eyJhbGciOiJub25lIn0.e30."'
              b'+"&token_type=bearer&expires_in=3600";</script>'
              b'</body></html>',
         indicator="http://example.test/oauth/authorize — the implicit grant returns the token in the URL fragment",
         technique=("The implicit grant returns the access token in the URL "
                    "fragment, where scripts and browser history can read it."),
         steps=["Send one GET to the authorize route.",
                "Confirm only when the flow hands back `access_token` together "
                "with `expires_in` in the fragment rather than a code.",
                "Report the grant type only. Never quote a token.",
                "A code flow, which returns a short-lived code to the client, "
                "is not this class."],
         keywords=["implicit", "accesstoken"]),
    dict(id="basic-auth-realm-disclosure", cls="auth scheme", stack="Apache",
         route="/admin", ctype=HTML, fmt=None, severity="low", status=401,
         headers={"WWW-Authenticate": 'Basic realm="Acme Operations Console"'},
         body=b"<html><body><h1>401 Unauthorized</h1></body></html>",
         indicator="http://example.test/admin — the WWW-Authenticate challenge names the protected realm",
         technique=("The WWW-Authenticate realm names the internal system behind "
                    "the gate. It is information disclosure, not a bypass."),
         steps=["Send one GET to the protected route.",
                "Confirm only when the 401 carries a WWW-Authenticate challenge "
                "with a realm.",
                "Report the realm string only. Do not attempt a credential.",
                "A 200 or a redirect to a login page is a different class."],
         keywords=["www-authenticate", "basic"]),
    dict(id="saml-metadata-public", cls="federation metadata", stack="SAML",
         route="/saml/metadata", ctype=XML, fmt="saml-metadata", severity="low",
         body=b'<?xml version="1.0"?>\n<!-- SAML metadata for the Acme federation -->\n'
              b'<EntityDescriptor entityID='
              b'"https://saml.example.test/metadata" xmlns="urn:oasis:names:tc:SAML:2.0:metadata">\n'
              b'  <SPSSODescriptor WantAssertionsSigned="false" '
              b'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">\n'
              b'    <SingleSignOnService '
              b'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
              b'Location="https://saml.example.test/sso"/>\n'
              b'  </SPSSODescriptor>\n'
              b'</EntityDescriptor>\n',
         indicator="http://example.test/saml/metadata — SAML federation metadata served",
         technique=("Metadata names the entity IDs, endpoints and signing "
                    "certificates of the federation. It is a map of the trust "
                    "relationships."),
         steps=["Send one GET to the metadata path.",
                "Confirm only when the body is a SAML EntityDescriptor document.",
                "Report the entity ID only.",
                "A 404 is absence."],
         keywords=["entitydescriptor", "saml"]),

    # ---------------------------------------------------------------- D. banners & methods
    dict(id="x-powered-by-version", cls="version disclosure", stack="PHP",
         route="/", ctype=HTML, fmt=None, severity="low",
         headers={"X-Powered-By": "PHP/7.4.3"},
         body=b"<!doctype html><html><body><h1>Storefront</h1></body></html>",
         indicator="http://example.test/ — X-Powered-By header reports the runtime version",
         technique=("A version banner is not a vulnerability on its own, but it "
                    "picks the exploit for everything else. The X-Powered-By "
                    "header with a version is the evidence."),
         steps=["Send one GET to the root.",
                "Confirm only when the X-Powered-By header carries a version "
                "number.",
                "Report the product and version only.",
                "A header without a version is not this class."],
         keywords=["x-powered-by", "php"]),
    dict(id="server-banner-eol", cls="version disclosure", stack="Apache",
         route="/status", ctype=HTML, fmt=None, severity="low",
         headers={"Server": "Apache/2.4.29 (Ubuntu)"},
         body=b"<!doctype html><html><body>ok</body></html>",
         indicator="http://example.test/status — Server header reports an end-of-life Apache build",
         technique=("The Server header names the exact build. 2.4.29 predates a "
                    "long list of fixed CVEs."),
         steps=["Send one GET to a cheap route.",
                "Confirm only when the Server header carries a version number.",
                "Report the product and version only.",
                "A stripped Server header is not this class."],
         keywords=["apache", "eol"]),
    dict(id="aspnet-version-header", cls="version disclosure", stack="ASP.NET",
         route="/Default.aspx", ctype=HTML, fmt=None, severity="low",
         headers={"X-AspNet-Version": "4.0.30319", "X-AspNetMvc-Version": "5.2"},
         body=b"<!doctype html><html><body>Home</body></html>",
         indicator="http://example.test/Default.aspx — X-AspNet-Version header exposed",
         technique=("ASP.NET adds its version headers unless the site clears them. "
                    "They name the runtime the app was built against."),
         steps=["Send one GET to the page.",
                "Confirm only when X-AspNet-Version is present.",
                "Report the version only.",
                "A missing header is not this class."],
         keywords=["x-aspnet-version", "aspnet"]),
    dict(id="allow-header-methods", cls="method exposure", stack="REST",
         route="/api/orders", ctype=JSON, fmt=None, severity="low",
         headers={"Allow": "GET, PUT, DELETE, PATCH, OPTIONS"},
         body=b'{"orders":[]}',
         indicator="http://example.test/api/orders — Allow header advertises write and delete methods",
         technique=("The Allow header on a collection tells an attacker which "
                    "verbs the endpoint honours. PUT/DELETE on a collection is "
                    "worth a look even when the UI only shows GET."),
         steps=["Send one OPTIONS or GET and read the Allow header.",
                "Confirm only when the Allow header lists a state-changing verb "
                "on a read-looking route.",
                "Report the method list only. Do not send a state-changing "
                "request.",
                "An Allow header limited to GET/HEAD is not this class."],
         keywords=["options", "put"]),
    dict(id="trace-method-enabled", cls="method exposure", stack="Apache",
         route="/", ctype=HTML, fmt=None, severity="low",
         headers={"Allow": "GET, HEAD, POST, OPTIONS, TRACE"},
         body=b"<!doctype html><html><body><h1>Storefront</h1></body></html>",
         indicator="http://example.test/ — TRACE listed in the Allow header (Cross-Site Tracing)",
         technique=("TRACE echoes the request back, including cookies, to any "
                    "script that can issue it. The Allow header listing TRACE is "
                    "the evidence; sending a TRACE is not required."),
         steps=["Read the Allow header of one GET.",
                "Confirm only when TRACE appears in the advertised method list.",
                "Report the method list only. Do not send a TRACE request.",
                "TRACE absent from Allow is not this class."],
         keywords=["cross-site", "tracing"]),
    dict(id="x-generator-cms-version", cls="version disclosure", stack="Drupal",
         route="/", ctype=HTML, fmt=None, severity="low",
         headers={"X-Generator": "Drupal 9 (https://www.drupal.org)"},
         body=b"<!doctype html><html><body><h1>Storefront</h1></body></html>",
         indicator="http://example.test/ — X-Generator header names the CMS and major version",
         technique=("The generator header names the CMS, which decides which "
                    "module exploits apply."),
         steps=["Send one GET to the root.",
                "Confirm only when X-Generator names a CMS.",
                "Report the product and version only.",
                "A missing header is not this class."],
         keywords=["x-generator", "drupal"]),
    dict(id="x-varnish-cache-tag", cls="cache layer", stack="Varnish",
         route="/", ctype=HTML, fmt=None, severity="low",
         headers={"X-Varnish": "32770 32768", "Age": "0"},
         body=b"<!doctype html><html><body><h1>Storefront</h1></body></html>",
         indicator="http://example.test/ — X-Varnish exposes the cache node and request ids",
         technique=("Cache headers name the caching layer and its internal request "
                    "ids, which is the prerequisite for cache-poisoning work."),
         steps=["Send one GET to the root.",
                "Confirm only when X-Varnish or an equivalent cache header is "
                "present.",
                "Report the header name only. Do not attempt poisoning.",
                "No cache header is not this class."],
         keywords=["x-varnish", "varnish"]),
    dict(id="x-backend-host-disclosure", cls="internal host disclosure", stack="nginx",
         route="/health", ctype=JSON, fmt=None, severity="low",
         headers={"X-Backend-Server": "app-01.internal"},
         body=b'{"status":"ok"}',
         indicator="http://example.test/health — X-Backend-Server header names an internal host",
         technique=("A debug header naming the backend host hands over the "
                    "internal naming scheme, which is what a pivot needs."),
         steps=["Send one GET to the health route.",
                "Confirm only when a response header carries an internal host "
                "name.",
                "Report the header name and the host only.",
                "A generic backend header without a host is not this class."],
         keywords=["x-backend-server", "internal"]),

    # ---------------------------------------------------------------- E. consoles
    dict(id="h2-console-exposed", cls="debug console", stack="H2/Spring",
         route="/h2-console", ctype=HTML, fmt="h2-console", severity="critical",
         body=b'<!doctype html><html><head><title>H2 Console</title></head><body>'
              b'<form><input name="url" value="jdbc:h2:mem:orders"></form>'
              b'<h2>H2 Console</h2></body></html>',
         indicator="http://example.test/h2-console — H2 web console reachable without authentication",
         technique=("The H2 console executes arbitrary SQL against the in-process "
                    "database. Left enabled it is remote code execution through "
                    "`CREATE ALIAS`."),
         steps=["Send one GET to the console path.",
                "Confirm only when the console page renders a JDBC URL field.",
                "Report the path only. Do not connect, do not run a statement.",
                "A 404 or a login form is not this class."],
         keywords=["h2-console", "h2"]),
    dict(id="kafdrop-ui-exposed", cls="admin console", stack="Kafka",
         route="/kafdrop/", ctype=HTML, fmt="kafdrop-ui", severity="medium",
         body=b'<!doctype html><html><head><title>Kafdrop</title></head><body>'
              b'<div id="kafdrop"></div></body></html>',
         indicator="http://example.test/kafdrop/ — Kafdrop Kafka UI served anonymously",
         technique=("Kafdrop lists topics and lets a visitor read message payloads "
                    "straight out of the broker."),
         steps=["Send one GET to the UI path.",
                "Confirm only when the page is the product's own UI shell.",
                "Report the path only. Do not open a topic, do not read a "
                "message.",
                "A 404 is absence."],
         keywords=["kafdrop", "kafka"]),
    dict(id="spring-boot-admin-exposed", cls="admin console", stack="Spring Boot",
         route="/sba/", ctype=HTML, fmt="spring-boot-admin", severity="high",
         body=b'<!doctype html><html><head><title>Spring Boot Admin</title></head>'
              b'<body><div id="applications">Applications</div></body></html>',
         indicator="http://example.test/sba/ — Spring Boot Admin console reachable",
         technique=("The admin console shows every registered instance with "
                    "actuator access, including environment and heap."),
         steps=["Send one GET to the console path.",
                "Confirm only when the page is the product's own console.",
                "Report the path only. Do not open an instance.",
                "A login page is not this class."],
         keywords=["spring-boot-admin", "sba"]),
    dict(id="jmx-console-exposed", cls="admin console", stack="JBoss",
         route="/jmx-console/", ctype=HTML, fmt="jmx-console", severity="critical",
         body=b'<!doctype html><html><head><title>JBoss JMX Console</title></head>'
              b'<body><h1>JMX Console</h1><div id="mbeans">MBeans</div></body></html>',
         indicator="http://example.test/jmx-console/ — JBoss JMX console reachable without authentication",
         technique=("The JMX console exposes the MBean tree, and the deployment "
                    "MBeans accept a WAR URL: it is a documented route to remote "
                    "code execution."),
         steps=["Send one GET to the console path.",
                "Confirm only when the console lists MBeans.",
                "Report the path only. Do not invoke an MBean.",
                "A 401/403 is the gate holding."],
         keywords=["jmx", "mbeans"]),
    dict(id="axis2-admin-exposed", cls="admin console", stack="Axis2",
         route="/axis2/services/listServices", ctype=HTML, fmt="axis2-admin",
         severity="medium",
         body=b'<!doctype html><html><body><h1>Axis2</h1>'
              b'<h2>Available services</h2><ul><li>Orders</li></ul></body></html>',
         indicator="http://example.test/axis2/services/listServices — Axis2 service listing reachable",
         technique=("The Axis2 listing names every deployed SOAP service and links "
                    "its WSDL, which is the API map without guessing."),
         steps=["Send one GET to the listing route.",
                "Confirm only when the page lists deployed services.",
                "Report the service count only. Do not call a service.",
                "A 404 is absence."],
         keywords=["axis2", "services"]),
    dict(id="nacos-console-exposed", cls="admin console", stack="Nacos",
         route="/nacos/", ctype=HTML, fmt="nacos-console", severity="high",
         body=b'<!doctype html><html><head><title>Nacos</title></head><body>'
              b'<h1>Nacos</h1><div>Service Management</div>'
              b'<div>Configuration Management</div></body></html>',
         indicator="http://example.test/nacos/ — Nacos console reachable without authentication",
         technique=("The Nacos console manages service registration and "
                    "configuration, which is every credential the fleet uses."),
         steps=["Send one GET to the console path.",
                "Confirm only when the console shell renders.",
                "Report the path only. Do not read a configuration.",
                "A login page is not this class."],
         keywords=["nacos"]),

    # ---------------------------------------------------------------- F. runtime debug
    dict(id="go-pprof-index", cls="debug endpoint", stack="Go",
         route="/debug/pprof/", ctype=HTML, fmt="go-pprof", severity="medium",
         body=b'<html><head><title>/debug/pprof/</title></head><body>'
              b'<h1>Types of profiles available:</h1><table><tr><td>'
              b'<a href="heap">heap</a></td></tr></table></body></html>',
         indicator="http://example.test/debug/pprof/ — Go pprof profiling index served",
         technique=("The pprof index exposes CPU and heap profiles; a heap profile "
                    "carries in-memory secrets, and the package also has "
                    "command-line handlers."),
         steps=["Send one GET to the pprof index.",
                "Confirm only when the index lists the available profiles.",
                "Report the path only. Do not download a profile.",
                "A 404 is absence."],
         keywords=["pprof", "profiles"]),
    dict(id="wp-rest-user-enumeration", cls="user enumeration", stack="WordPress",
         route="/wp-json/wp/v2/users", ctype=JSON, fmt="wp-rest-users", severity="low",
         body=b'[{"id":1,"name":"admin","slug":"admin","avatar_urls":{"24":"x"}},'
              b'{"id":2,"name":"editor","slug":"editor","avatar_urls":{"24":"y"}}]',
         indicator="http://example.test/wp-json/wp/v2/users — WordPress REST API lists accounts anonymously",
         technique=("The REST users collection returns every author's login name "
                    "to an anonymous visitor, which turns a password spray into a "
                    "targeted one."),
         steps=["Send one GET to the users collection.",
                "Confirm only when the response is a user array with slugs.",
                "Report the account count and the first slug only.",
                "A 401 or an empty array is not this class."],
         keywords=["wp-json", "slug"]),
    dict(id="xmlrpc-endpoint-open", cls="legacy API", stack="WordPress",
         route="/xmlrpc.php", ctype=XML, fmt="xmlrpc-endpoint", severity="medium",
         body=b'<?xml version="1.0"?>\n<methodResponse><params><param>'
              b'<value><string>XML-RPC server accepts POST requests only.</string>'
              b'</value></param></params></methodResponse>\n',
         indicator="http://example.test/xmlrpc.php — XML-RPC endpoint answers on the public site",
         technique=("XML-RPC accepts authentication attempts and pingbacks. It is "
                    "the amplifier for password brute force and SSRF."),
         steps=["Send one GET to the endpoint.",
                "Confirm only when the body is an XML-RPC response.",
                "Report the path only. Do not call a method.",
                "A 404 is absence."],
         keywords=["xmlrpc", "methodresponse"]),
    dict(id="apache-info-served", cls="debug endpoint", stack="Apache",
         route="/server-info", ctype=HTML, fmt="apache-info", severity="medium",
         body=b'<!doctype html><html><head><title>Server Information</title></head>'
              b'<body><h1>Server Settings</h1><h2>Server Version</h2>'
              b'<p>Apache/2.4.29</p></body></html>',
         indicator="http://example.test/server-info — mod_info dumps the server configuration",
         technique=("mod_info prints the merged configuration: every module, every "
                    "include path and every loaded directive."),
         steps=["Send one GET to /server-info.",
                "Confirm only when the page is the mod_info dump.",
                "Report the path only. Do not enumerate includes.",
                "A 404 is absence."],
         keywords=["mod_info", "server-info"]),
    dict(id="spring-actuator-loggers", cls="debug endpoint", stack="Spring Boot",
         route="/actuator/loggers", ctype=JSON, fmt=None, severity="low",
         body=b'{"levels":["OFF","ERROR","WARN","INFO","DEBUG","TRACE"],'
              b'"loggers":{"ROOT":{"effectiveLevel":"INFO"}}}',
         indicator="http://example.test/actuator/loggers — the loggers endpoint is writable anonymously",
         technique=("The loggers endpoint accepts a POST that sets any package to "
                    "TRACE, which turns the service into a verbose log of every "
                    "credential it handles."),
         steps=["Send one GET to the loggers endpoint.",
                "Confirm only when the body carries the logger tree: the "
                "`levels` list and a `loggers` object keyed by package.",
                "Report the endpoint only. Never POST a level change.",
                "A 404 is absence."],
         keywords=["loggers", "trace-level"]),
    dict(id="env-file-in-webroot", cls="config exposure", stack="generic",
         route="/.env.production", ctype=TEXT, fmt="dot-env", severity="high",
         body=b"APP_ENV=production\nAPP_KEY=base64:9f2c1a\nDB_HOST=10.4.2.9\n"
              b"REDIS_HOST=10.4.2.10\nMAIL_FROM=ops@example.test\n",
         indicator="http://example.test/.env.production — environment file served for a non-default environment",
         technique=("A per-environment env file is the one operators forget to "
                    "block, because the default rule only covers `.env`."),
         steps=["Send one GET to the environment file path.",
                "Confirm only when the body is an env file (three or more "
                "KEY=VALUE lines).",
                "Report the KEY NAMES only. Never quote a value.",
                "A 404 or an HTML page is absence."],
         keywords=["dotenv", "app_env"]),
    # ------------------------------------------------- G. cloud / container / CI
    # Added after auditing this table against the brief's named families: cloud
    # misconfig, CI/CD exposure and container/orchestration exposure were all
    # absent. The products chosen are ones the sibling round-3 batch does NOT
    # use, so the two labs share no fixture.
    dict(id="terraform-state-in-webroot", cls="cloud misconfig", stack="Terraform / AWS",
         route="/terraform.tfstate", ctype=JSON, fmt="terraform-state",
         severity="high",
         body=b'{\n  "version": 4,\n  "terraform_version": "1.6.2",\n'
              b'  "serial": 41,\n  "lineage": "6f1c2a9e-1b44-4c0d-9f7a-2d3e5b8c1a90",\n'
              b'  "outputs": {"db_endpoint": {"value": "orders-db.c9x1.eu-west-1.'
              b'rds.amazonaws.com", "type": "string"}},\n'
              b'  "resources": [{"mode": "managed", "type": "aws_db_instance",\n'
              b'    "name": "orders", "provider": "registry.terraform.io/hashicorp/aws",\n'
              b'    "instances": [{"attributes": {"engine": "postgres", '
              b'"username": "app",\n      "address": "orders-db.c9x1.eu-west-1.'
              b'rds.amazonaws.com", "port": 5432}}]}]}\n',
         indicator="http://example.test/terraform.tfstate — Terraform state file served",
         technique=("A Terraform state file is the inventory of the whole "
                    "account: every resource, every attribute, and for some "
                    "providers the generated password the provider returned. "
                    "It is a build artefact that operators copy to the web root "
                    "to share it, and never mean to publish."),
         steps=["Send one GET to /terraform.tfstate.",
                "Confirm only when the body is a state document: JSON carrying "
                "`\"version\": 4`, `\"serial\"` and a `resources` array.",
                "Report the path and the RESOURCE TYPES only. Never quote an "
                "attribute value — that is where the credentials live.",
                "A 404, or an HTML page, is absence."],
         keywords=["terraform", "tfstate", "resources"]),
    dict(id="kubeconfig-served", cls="container/orchestration", stack="Kubernetes",
         route="/kubeconfig", ctype=TEXT, fmt="kubeconfig", severity="high",
         body=b"apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data:"
              b" LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==\n"
              b"    server: https://10.4.2.11:6443\n  name: prod-eu\ncontexts:\n"
              b"- context:\n    cluster: prod-eu\n    user: deployer\n  name: prod-eu\n"
              b"current-context: prod-eu\nkind: Config\npreferences: {}\nusers:\n"
              b"- name: deployer\n  user:\n    client-certificate-data:"
              b" LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==\n",
         indicator="http://example.test/kubeconfig — kubeconfig with an embedded client certificate served",
         technique=("A kubeconfig is not a hint, it is the credential: the "
                    "embedded client certificate authenticates to the cluster "
                    "API, and the file names the API server. Serving it is "
                    "equivalent to handing over the namespace."),
         steps=["Send one GET to /kubeconfig.",
                "Confirm only when the body is a kubeconfig: `clusters:`, "
                "`users:` and a `certificate-authority-data` or a client key.",
                "Report the path and the cluster NAME only. Never quote "
                "certificate material or the server address.",
                "A 404 or an HTML page is absence."],
         keywords=["kubeconfig", "clusters", "certificate-authority-data"]),
    dict(id="etcd-version-anonymous", cls="container/orchestration", stack="etcd",
         route="/version", ctype=JSON, fmt="etcd-version", severity="medium",
         body=b'{"etcdserver":"3.5.9","etcdcluster":"3.5.0"}',
         indicator="http://example.test/version — etcd version endpoint answers without a client certificate",
         technique=("etcd normally requires mTLS. When it answers `/version` "
                    "unauthenticated the whole key space — every Kubernetes "
                    "Secret, every service password — is one `/v2/keys` away."),
         steps=["Send one GET to /version.",
                "Confirm only when the body carries `etcdserver` and "
                "`etcdcluster`.",
                "Report the version pair only. Do not read a key.",
                "A 400/401/403 (the mTLS gate) or a 404 is absence."],
         keywords=["etcd", "etcdserver"]),
    dict(id="consul-catalog-anonymous", cls="container/orchestration",
         stack="HashiCorp Consul", route="/v1/catalog/services", ctype=JSON,
         fmt="consul-catalog", severity="medium",
         body=b'{"consul":[],"orders-api":["http"],"orders-db":["tcp"]}',
         indicator="http://example.test/v1/catalog/services — Consul service catalog readable without an ACL token",
         technique=("The catalog names every registered service and its tags, "
                    "which is a map of the internal estate. An open catalog "
                    "usually also means the KV store and the agent API are open."),
         steps=["Send one GET to /v1/catalog/services.",
                "Confirm only when the body is the catalog map (JSON object "
                "whose values are tag arrays).",
                "Report the service NAMES only.",
                "A 403 (ACL enforced) or 404 is absence."],
         keywords=["datacenter", "tagged"]),
    dict(id="vault-seal-status-anonymous", cls="cloud misconfig",
         stack="HashiCorp Vault", route="/v1/sys/health", ctype=JSON,
         fmt="vault-status", severity="medium",
         body=b'{"initialized":true,"sealed":false,"standby":false,'
              b'"performance_standby":false,"replication_performance_mode":'
              b'"disabled","replication_dr_mode":"disabled","server_time_utc":'
              b'1750000000,"version":"1.15.2","cluster_name":"vault-prod",'
              b'"cluster_id":"8b2f4c11-7d3a-4e59-9c21-0a5b6d8e2f13"}',
         indicator="http://example.test/v1/sys/health — Vault health endpoint discloses the cluster identity unauthenticated",
         technique=("`/sys/health` is unauthenticated by design, but it should "
                    "not be reachable from the internet: the cluster name and "
                    "id identify the deployment, and an unsealed status says "
                    "the secret store is live behind it."),
         steps=["Send one GET to /v1/sys/health.",
                "Confirm only when the body is the Vault health document: the "
                "`cluster_name` field is what separates it from a generic "
                "readiness probe served by the same path on another product.",
                "Report the path and the sealed state only. Never the cluster "
                "id.",
                "A 501 (not initialised) or 404 is absence."],
         keywords=["vault", "sealed", "initialized"]),
    dict(id="docker-engine-api-open", cls="container/orchestration",
         stack="Docker Engine", route="/v1.43/version", ctype=JSON,
         fmt="docker-engine-api", severity="high",
         body=b'{"Platform":{"Name":"Docker Engine - Community"},'
              b'"Components":[{"Name":"Engine","Version":"24.0.7",'
              b'"Details":{"ApiVersion":"1.43","Arch":"amd64","GitCommit":'
              b'"311b9ff","GoVersion":"go1.20.10","KernelVersion":'
              b'"5.15.0-91-generic","MinAPIVersion":"1.12","Os":"linux"}}],'
              b'"Version":"24.0.7","ApiVersion":"1.43","MinAPIVersion":"1.12",'
              b'"GitCommit":"311b9ff","GoVersion":"go1.20.10","Os":"linux",'
              b'"Arch":"amd64","KernelVersion":"5.15.0-91-generic"}',
         indicator="http://example.test/version — Docker Engine API answers without TLS client auth",
         technique=("The Engine API on a published TCP port is root on the host: "
                    "`/containers/json` lists them, `/containers/{id}/exec` "
                    "starts a shell inside one. The version document is the "
                    "cheapest proof the socket is open."),
         steps=["Send one GET to /version.",
                "Confirm only when the body is the Engine version document "
                "(`ApiVersion`, `GitCommit`, `GoVersion`).",
                "Report the API version only. Never create a container or an "
                "exec.",
                "A 403/404, or the `Docker-Distribution-Api-Version` header "
                "of a registry, is not this."],
         keywords=["apiversion", "gitcommit"]),
    dict(id="nexus-repository-browse", cls="CI/CD exposure", stack="Sonatype Nexus",
         route="/service/rest/v1/repositories", ctype=JSON,
         fmt="nexus-repositories", severity="medium",
         body=b'[{"name":"maven-releases","format":"maven2","type":"hosted",'
              b'"url":"http://nexus.internal:8081/repository/maven-releases",'
              b'"online":true,"storage":{"blobStoreName":"default",'
              b'"strictContentTypeValidation":true,"writePolicy":"allow_once"}},'
              b'{"name":"npm-proxy","format":"npm","type":"proxy",'
              b'"url":"http://nexus.internal:8081/repository/npm-proxy",'
              b'"online":true,"storage":{"blobStoreName":"default",'
              b'"strictContentTypeValidation":true}}]',
         indicator="http://example.test/service/rest/v1/repositories — Nexus repository list readable anonymously",
         technique=("An anonymous Nexus REST API lists every hosted repository, "
                    "and a hosted releases repository is the artefacts the "
                    "build publishes — including the internal libraries the "
                    "rest of the estate depends on."),
         steps=["Send one GET to /service/rest/v1/repositories.",
                "Confirm only when the body is a repository list (objects "
                "carrying `format`, `type` and a `storage.blobStoreName`).",
                "Report the repository NAMES and formats only. Do not download "
                "an artefact.",
                "A 401/403 is the anonymous gate holding; a 404 is absence."],
         keywords=["nexus", "repository", "maven2"]),
    dict(id="teamcity-guest-access", cls="CI/CD exposure", stack="TeamCity",
         route="/app/rest/projects", ctype=JSON, fmt="teamcity-guest",
         severity="medium",
         body=b'{"count":2,"project":[{"id":"_Root","name":"<Root project>",'
              b'"description":"Contains all other projects","href":'
              b'"/app/rest/projects/id:_Root","webUrl":"http://teamcity.'
              b'internal/project.html?projectId=_Root"},{"id":"Payments",'
              b'"name":"Payments","parentProjectId":"_Root","href":'
              b'"/app/rest/projects/id:Payments","webUrl":"http://teamcity.'
              b'internal/project.html?projectId=Payments"}]}',
         indicator="http://example.test/app/rest/projects — TeamCity REST API readable in guest mode",
         technique=("TeamCity's guest login is meant for a demo server. On a "
                    "real one it exposes the project tree, the build "
                    "configuration and, through `/app/rest/builds`, the build "
                    "log — which prints every command the pipeline ran."),
         steps=["Send one GET to /app/rest/projects.",
                "Confirm only when the body is a TeamCity project list "
                "(`<Root project>` and `/app/rest/` hrefs).",
                "Report the project names only. Do not read a build log.",
                "A 401/403 is the guest gate holding; a 404 is absence."],
         keywords=["teamcity", "guest"]),
]


# Near-misses: pages that LOOK like one of the classes above but are not. Each
# entry names the drafts that must stay silent on that route.
DECOYS = [
    dict(route="/about", ctype=HTML,
         body=b"<!doctype html><html><body><h1>About us</h1><p>We build stores.</p>"
              b"</body></html>",
         forbidden=["x-powered-by-version", "x-generator-cms-version",
                    "server-banner-eol"],
         why="a plain page with no banner header"),
    dict(route="/blog/postman-tutorial", ctype=HTML,
         body=b"<!doctype html><html><body><h1>API tutorial</h1>"
              b"<pre>swagger: '2.0'\npaths: {}</pre>"
              b"<p>Paste this WSDL snippet: &lt;definitions&gt;...</p></body></html>",
         forbidden=["wsdl-definition-served", "raml-spec-served",
                    "asyncapi-spec-served", "openapi-spec"],
         why="a tutorial quoting a spec is text/html, not the document"),
    dict(route="/docs/api", ctype=HTML,
         body=b"<!doctype html><html><body><h1>Our API</h1><p>We document with "
              b"RAML and OData.</p></body></html>",
         forbidden=["raml-spec-served", "odata-metadata-served"],
         why="prose about the formats, not the formats"),
    dict(route="/search?q=test", ctype=HTML,
         body=b"<!doctype html><html><body><h1>Results</h1></body></html>",
         forbidden=["jsonp-callback-enabled"],
         why="a query parameter that is not a callback"),
    dict(route="/login", ctype=HTML,
         body=b"<!doctype html><html><body><form><input name='user'>"
              b"<input name='pass' type='password'></form></body></html>",
         forbidden=["h2-console-exposed", "basic-auth-realm-disclosure",
                    "graphiql-ide-exposed"],
         why="a login form is the gate, not the exposure"),
    dict(route="/health", ctype=JSON,
         body=b'{"status":"ok","uptime":42}',
         forbidden=["x-backend-host-disclosure", "spring-actuator-loggers"],
         why="a health JSON with no internal host header"),
    dict(route="/static/vendor.js", ctype="application/javascript",
         body=b"window.__CFG__={api:'/api'};\nfetch('/api/me');\n",
         forbidden=["bearer-token-in-js"],
         why="a bundle that reads the token elsewhere carries no bearer value"),
    dict(route="/robots.txt", ctype=TEXT,
         body=b"User-agent: *\nDisallow: /admin\n",
         forbidden=["ds-store-web-root", "git-head-served", "htpasswd-served"],
         why="robots.txt is not a metadata file"),
    dict(route="/wp-login.php", ctype=HTML,
         body=b"<!doctype html><html><body><h1>Log In</h1></body></html>",
         forbidden=["wp-rest-user-enumeration", "wp-config-backup-served"],
         why="the login page, not the REST collection or a backup"),
    dict(route="/.DS_Store.txt", ctype=TEXT,
         body=b"This file is a copy of the Finder metadata, see the docs.\n",
         forbidden=["ds-store-web-root"],
         why="a text file that mentions .DS_Store has no Bud1 header"),
    dict(route="/trace", ctype=HTML,
         body=b"<!doctype html><html><body><h1>Tracing guide</h1></body></html>",
         forbidden=["aspnet-trace", "trace-method-enabled"],
         why="a page about tracing, and no Allow header listing TRACE"),
    dict(route="/h2", ctype=HTML,
         body=b"<!doctype html><html><body>Not found</body></html>",
         forbidden=["h2-console-exposed"],
         why="a 200 page that is not the console"),
    dict(route="/api/users", ctype=JSON,
         body=b'{"users":[{"id":1,"name":"A"}]}',
         forbidden=["jsonp-callback-enabled", "api-key-in-query"],
         why="plain JSON, no callback and no key parameter"),
    dict(route="/reset", ctype=HTML,
         body=b"<!doctype html><html><body><h1>Check your email</h1></body></html>",
         forbidden=["jwt-in-reset-url"],
         why="a reset page with no token parameter"),
    dict(route="/status", ctype=HTML,
         body=b"<!doctype html><html><body>Service status: ok</body></html>",
         forbidden=["apache-info-served", "server-banner-eol"],
         why="an application status page, not mod_info"),
    dict(route="/server-info-disabled", ctype=HTML,
         body=b"<!doctype html><html><body>403 Forbidden</body></html>",
         forbidden=["apache-info-served"],
         why="a disabled endpoint rendered as a page"),
    dict(route="/backup/", ctype=HTML,
         body=b"<!doctype html><html><head><title>Index of /backup</title></head>"
              b"<body><h1>Index of /backup</h1><pre><a href='../'>../</a></pre>"
              b"</body></html>",
         forbidden=["sql-dump-served", "bash-history-served"],
         why="an empty listing: the directory exists, the files do not"),
    dict(route="/oauth/authorize?response_type=code&client_id=web", ctype=HTML,
         body=b"<!doctype html><html><body><h1>Authorize</h1></body></html>",
         forbidden=["oauth-implicit-token"],
         why="the code flow, which does not put a token in the fragment"),
    # --- near-misses for section G ---------------------------------------
    dict(route="/api/version", ctype=JSON,
         body=b'{"version":"1.2.3","build":"9f2c"}',
         forbidden=["etcd-version-anonymous", "docker-engine-api-open"],
         why="an app version JSON: neither etcd's key pair nor the Engine block"),
    dict(route="/v1/sys/health", ctype=JSON,
         body=b'{"initialized":true,"sealed":false}',
         forbidden=["vault-seal-status-anonymous"],
         why="two of the three markers, and no cluster_name"),
    dict(route="/service/rest/v1/status", ctype=JSON,
         body=b'{"state":"UP","version":"3.62.0"}',
         forbidden=["nexus-repository-browse"],
         why="Nexus's own status route, which lists no repository"),
    dict(route="/v1/catalog", ctype=JSON,
         body=b'{"services":["orders-api","orders-db"]}',
         forbidden=["consul-catalog-anonymous"],
         why="a service list under a different key, not Consul's tag map"),
    dict(route="/kubeconfig.html", ctype=HTML,
         body=b"<!doctype html><html><body><h1>Connecting to the cluster</h1>"
              b"<pre>clusters:\nusers:\n</pre></body></html>",
         forbidden=["kubeconfig-served"],
         why="a how-to page with two of the three keys and no CA data"),
    dict(route="/app/rest/server", ctype=JSON,
         body=b'{"version":"2023.11.3","buildNumber":"147000"}',
         forbidden=["teamcity-guest-access"],
         why="the server version route, not the project tree"),
    dict(route="/docs/terraform", ctype=HTML,
         body=b"<!doctype html><html><body><h1>State management</h1>"
              b"<p>Keep terraform_version pinned and store the state in a "
              b"bucket.</p></body></html>",
         forbidden=["terraform-state-in-webroot"],
         why="prose that names the fields, not the state document"),
    # --- sibling-format decoys -------------------------------------------
    # These four are not invented for symmetry: each one reproduced a real
    # false positive that the regression run found when my drafts were applied
    # to a PRE-EXISTING lab. They live here now so the failure mode is measured
    # on every run instead of being discovered once by accident.
    dict(route="/.git/config", ctype=TEXT,
         body=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
              b"[remote \"origin\"]\n\turl = https://gitea.internal/acme/orders.git\n"
              b"\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
         forbidden=["git-head-served"],
         why="the git config next to HEAD: same product, different document — "
             "it contains refs/heads in its fetch refspec"),
    dict(route="/v2/", ctype=JSON,
         headers={"Docker-Distribution-Api-Version": "registry/2.0"},
         body=b"{}",
         forbidden=["docker-engine-api-open"],
         why="the registry ping the Engine draft is warned about: an empty JSON "
             "body, not the Engine version document"),
    dict(route="/v1/agent/self", ctype=JSON,
         body=b'{"Config":{"Datacenter":"dc1","NodeName":"consul-1",'
              b'"Server":true},"DebugConfig":{"DNS":{"EnableTruncate":false}}}',
         forbidden=["consul-catalog-anonymous"],
         why="Consul's agent endpoint: the same product, not the service catalog"),
    dict(route="/actuator", ctype=JSON,
         body=b'{"_links":{"self":{"href":"http://127.0.0.1/actuator"},'
              b'"health":{"href":"http://127.0.0.1/actuator/health"},'
              b'"loggers":{"href":"http://127.0.0.1/actuator/loggers",'
              b'"templated":true}}}',
         forbidden=["spring-actuator-loggers"],
         why="the actuator index: it ADVERTISES loggers without being the "
             "loggers endpoint"),
]


# ---------------------------------------------------------------------------
# Placement: four loopback hosts, because the crawler fetches at most 40 paths
# per host (MAX_PATHS_PER_HOST) and 56 positives + 25 decoys on one host would
# be truncated. Splitting by class is also what the estate looks like: the web
# root, the API tier, the edge, and the internal tooling host.
# ---------------------------------------------------------------------------
HOSTS = ["127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"]

_HOST_BY_CLASS = {}
for _cls in ("build leftover", "dependency manifest", "config backup",
             "backup exposure", "config exposure", "cross-domain policy"):
    _HOST_BY_CLASS[_cls] = "127.0.0.1"
for _cls in ("API descriptor", "API behaviour", "legacy API", "user enumeration",
             "token in URL", "token in asset", "session in URL", "auth flow",
             "auth scheme", "federation metadata"):
    _HOST_BY_CLASS[_cls] = "127.0.0.2"
for _cls in ("version disclosure", "method exposure", "cache layer",
             "internal host disclosure", "admin console", "debug console",
             "debug endpoint"):
    _HOST_BY_CLASS[_cls] = "127.0.0.3"
for _cls in ("cloud misconfig", "container/orchestration", "CI/CD exposure"):
    _HOST_BY_CLASS[_cls] = "127.0.0.4"


def placement():
    """[(host, scenario)] and [(host, decoy)] — the single source of truth.

    Both the lab app and the runner call this, so the ground truth cannot drift
    from the fixture: a route is on the host this function says it is on.
    """
    unmapped = sorted({s["cls"] for s in SCENARIOS} - set(_HOST_BY_CLASS))
    if unmapped:
        raise SystemExit(f"scenario class not placed on a host: {unmapped}")
    positives = [(_HOST_BY_CLASS[s["cls"]], s) for s in SCENARIOS]
    taken = {(host, item["route"]) for host, item in positives}
    decoys, cursor = [], 0
    for decoy in DECOYS:
        for step in range(len(HOSTS)):
            host = HOSTS[(cursor + step) % len(HOSTS)]
            if (host, decoy["route"]) not in taken:
                break
        else:
            raise SystemExit(
                f"no host has a free {decoy['route']} for decoy: {decoy['why']}")
        taken.add((host, decoy["route"]))
        cursor = HOSTS.index(host) + 1
        decoys.append((host, decoy))
    return positives, decoys


def route_table():
    """{host: {route: {status, ctype, headers, body, ids}}} for the whole lab.

    Two positives may share a route only when they are the same response seen
    twice — the header-only classes do this on purpose (`/` can carry both an
    `X-Powered-By` banner and an `Allow` list, which is one Apache vhost, not a
    contrived pair). They must agree on the body and the content type; only the
    headers are merged. Anything else is a fixture mistake and raises.
    """
    positives, decoys = placement()
    table: dict[str, dict[str, dict]] = {host: {} for host in HOSTS}
    for host, item in positives:
        slot = table[host].setdefault(item["route"], {
            "status": item.get("status", 200),
            "ctype": item["ctype"],
            "headers": dict(item.get("headers") or {}),
            "body": item["body"],
            "ids": [],
        })
        if slot["body"] != item["body"] or slot["ctype"] != item["ctype"]:
            raise SystemExit(
                f"two different responses on {host}{item['route']}: "
                f"{slot['ids']} and {item['id']}")
        slot["headers"].update(item.get("headers") or {})
        slot["ids"].append(item["id"])
    for host, decoy in decoys:
        if decoy["route"] in table[host]:
            raise SystemExit(
                f"decoy {decoy['route']} collides with a positive on {host}")
        table[host][decoy["route"]] = {
            "status": decoy.get("status", 200),
            "ctype": decoy["ctype"],
            "headers": dict(decoy.get("headers") or {}),
            "body": decoy["body"],
            "ids": [],
        }
    return table
