"""Body formats for the broad single-step batch (2026-10-27).

Kept in their own module so the shared `playbook_engine.py` gets a three-line
seam instead of a 200-line insertion — two sessions are editing that file this
round, and a merge there is the expensive kind.

Every entry is a document's own grammar, not a word that can appear on an
unrelated page. The distinction is the whole point of a format: `body:<id>` is
Tier B evidence, and a strong format can floor a suggestion on its own, so a
sloppy marker here becomes a false positive everywhere in the library.

Classes covered: build leftovers that ship into the web root, API descriptor
documents, framework debug consoles, legacy admin consoles, plus a deliberately
disjoint slice of cloud/container/CI: cloud *storage and identity* documents and
*container-runtime* APIs. The sibling round-3 batch owns the k8s list endpoints,
the registry catalog and the CI pipeline files, so the two labs share no fixture
even where they share a family.
"""

from __future__ import annotations

# id -> {"phrases": (prose tokens for the matcher), "markers": ((tokens...), ...)}
EXTRA_FORMATS: dict[str, dict] = {
    # --- build leftovers shipped into the web root -----------------------
    "ds-store": {
        "phrases": ("ds_store", "finder metadata"),
        "markers": (("\x00\x00\x00\x01bud1",),),
    },
    "svn-entries": {
        "phrases": ("svn", "entries", "working copy"),
        "markers": (("svn:wc:",), ("wcprops", "dir")),
    },
    "git-head": {
        "phrases": ("git", "refs/heads", "detached head"),
        "markers": (("ref: refs/heads/",), ("ref: refs/", "head")),
    },
    "htpasswd-file": {
        "phrases": ("htpasswd", "basic auth", "apr1"),
        "markers": ((":$apr1$",), (":$2y$",), (":{sha}",)),
    },
    "bash-history": {
        "phrases": ("bash history", "shell history"),
        "markers": (("sudo ", "\ncd "), ("ssh ", "\ncd "), ("git clone", "\ncd ")),
    },
    "composer-lock": {
        "phrases": ("composer", "packages", "content-hash"),
        "markers": (('"packages":', '"content-hash"'),),
    },
    "npm-lock": {
        "phrases": ("npm", "lockfileversion", "packages"),
        "markers": (('"lockfileversion":', '"packages"'),),
    },
    "wp-config-backup": {
        "phrases": ("wp-config", "wordpress", "table_prefix"),
        "markers": (("db_password", "table_prefix"),
                    ("db_password", "$table_prefix")),
    },
    "sql-dump": {
        "phrases": ("mysqldump", "sql dump", "insert into"),
        "markers": (("-- mysql dump", "insert into"),
                    ("-- postgresql database dump", "copy ")),
    },
    "phpunit-config": {
        "phrases": ("phpunit", "testsuite"),
        "markers": (("<phpunit", "<testsuite"),),
    },
    "web-config": {
        "phrases": ("web.config", "system.webserver", "aspnet"),
        "markers": (("<configuration", "<system.webserver"),),
    },
    "crossdomain-policy": {
        "phrases": ("crossdomain.xml", "cross-domain-policy", "allow-access-from"),
        "markers": (("<cross-domain-policy", "allow-access-from"),
                    ("<access-policy", "cross-domain-access")),
    },
    # --- API descriptors --------------------------------------------------
    "wsdl-definition": {
        "phrases": ("wsdl", "definitions", "soap"),
        "markers": (("<definitions", "wsdl/"), ("<wsdl:definitions",)),
    },
    "odata-metadata": {
        "phrases": ("odata", "edmx", "dataservices"),
        "markers": (("edmx:edmx", "edmx:dataservices"),),
    },
    "grpc-reflection": {
        "phrases": ("grpc", "reflection", "file_descriptor_proto"),
        "markers": (('"filedescriptorresponse"',), ('"file_descriptor_proto"',)),
    },
    "graphql-suggestions": {
        "phrases": ("graphql", "did you mean", "suggestions"),
        "markers": (("did you mean", "graphql"), ("did you mean", "__typename")),
    },
    "graphiql-ui": {
        "phrases": ("graphiql", "graphql ide"),
        "markers": (("graphiql", "graphql"),),
    },
    "raml-spec": {
        "phrases": ("raml", "api spec"),
        "markers": (("#%raml",),),
    },
    "asyncapi-spec": {
        "phrases": ("asyncapi", "channels"),
        "markers": (('"asyncapi":', '"channels"'),),
    },
    # --- debug / admin consoles ------------------------------------------
    "elmah-error-log": {
        "phrases": ("elmah", "error log"),
        "markers": (("elmah", "error log"), ("elmah.axd", "errors")),
    },
    "aspnet-trace": {
        "phrases": ("trace.axd", "request details", "trace information"),
        "markers": (("trace information", "request details"),),
    },
    "h2-console": {
        "phrases": ("h2 console", "jdbc:h2"),
        "markers": (("h2 console", "jdbc:h2"),),
    },
    "kafdrop-ui": {
        "phrases": ("kafdrop", "kafka", "topics"),
        "markers": (("kafdrop",),),
    },
    "spring-boot-admin": {
        "phrases": ("spring boot admin", "applications", "instances"),
        "markers": (("spring boot admin", "applications"),),
    },
    "jmx-console": {
        "phrases": ("jmx console", "mbeans", "jboss"),
        "markers": (("jmx console", "mbeans"),),
    },
    "axis2-admin": {
        "phrases": ("axis2", "available services", "web services"),
        "markers": (("axis2", "available services"),),
    },
    # --- token / session material in a served document -------------------
    "bearer-token-js": {
        "phrases": ("bearer", "authorization", "jwt"),
        "markers": (("bearer eyj",), ("authorization: bearer",)),
    },
    "jsessionid-url": {
        "phrases": ("jsessionid", "session id in url"),
        "markers": ((";jsessionid=",),),
    },
    # --- language/runtime specific ---------------------------------------
    "go-pprof": {
        "phrases": ("pprof", "profiles", "goroutine"),
        "markers": (("types of profiles available",), ("/debug/pprof/", "goroutine")),
    },
    "wp-rest-users": {
        "phrases": ("wordpress", "wp-json", "users"),
        "markers": (('"slug":', '"avatar_urls"'),),
    },
    "xmlrpc-endpoint": {
        "phrases": ("xml-rpc", "methodcall", "pingback"),
        "markers": (("xml-rpc", "methodcall"), ("<methodresponse",)),
    },
    "apache-info": {
        "phrases": ("server settings", "mod_info", "server version"),
        "markers": (("server settings", "server version"),),
    },
    "nacos-console": {
        "phrases": ("nacos", "service management", "configuration management"),
        "markers": (("nacos", "service management"),),
    },
    # --- cloud storage / identity, container runtime, CI servers ----------
    # These four fill families the sibling round-3 batch does not use (it has
    # k8s list endpoints, the registry catalog, and the CI *pipeline* files),
    # so the two labs never share a fixture.
    "dot-env": {
        "phrases": ("env file", "environment file", "dotenv", "key=value"),
        "markers": (("app_env=", "db_host="), ("app_key=", "db_password="),
                    ("secret_key=", "database_url="), ("app_env=", "redis_host=")),
    },
    "consul-catalog": {
        "phrases": ("consul catalog", "service catalog", "catalog/services"),
        "markers": (('"consul":[]',), ('"consul":["http"]',)),
    },
    "nexus-repositories": {
        "phrases": ("nexus", "repository", "maven2", "blobstore"),
        # `blobStoreName` is the storage key Nexus actually emits; a marker of
        # `"blobstore"` (with the closing quote) can never match
        # `"blobstorename"`, which is how this format silently detected nothing
        # on the first broad run while the scenario still scored from keywords.
        "markers": (('"format":"maven2"', '"blobstorename"'),
                    ('"format":"npm"', '"blobstorename"')),
    },
    "teamcity-guest": {
        "phrases": ("teamcity", "guest auth", "app/rest"),
        "markers": (('"<root project>"',), ('"href":"/app/rest/',)),
    },
}

# Formats whose genuine answer is a machine document (JSON/XML/text/binary), so
# an HTML page carrying the same markers is a copy, not the service's answer.
# The HTML products are deliberately absent. That includes two that look like
# machine documents but are not: `apache-info` (mod_info renders an HTML page)
# and `go-pprof` (the `/debug/pprof/` index is text/html). Listing either here
# would delete the only evidence the scenario produces — measured on the first
# broad run, where both scenarios went silent with the format still detected.
EXTRA_NON_HTML = frozenset({
    "ds-store", "svn-entries", "git-head", "htpasswd-file", "bash-history",
    "composer-lock", "npm-lock", "wp-config-backup", "sql-dump",
    "phpunit-config", "web-config", "crossdomain-policy", "wsdl-definition",
    "odata-metadata", "grpc-reflection", "raml-spec", "asyncapi-spec",
    "bearer-token-js", "jsessionid-url", "wp-rest-users",
    "xmlrpc-endpoint", "dot-env", "consul-catalog", "nexus-repositories",
    "teamcity-guest",
})

# Strong = the marker group is the document's complete shape. Everything above
# qualifies except the ones whose markers are ordinary tokens a page can print:
# `bash-history` (plain shell commands) and `graphiql-ui` (a documented UI) stay
# weak, and so does `dot-env`, whose markers are two ordinary config keys that a
# deployment guide can show side by side.
EXTRA_STRONG = frozenset(
    set(EXTRA_FORMATS) - {"bash-history", "graphiql-ui", "dot-env"})
