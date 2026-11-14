"""Ground truth for the error-evidence batch lab.

Every scenario is INVENTED for this fixture (see lab_app.py). `kind` is the
detection route under test:

- "format": the body is a real framework/database error shape; `format` must
  be detected and `playbook` must be suggested ON THAT ROUTE.
- "probe": a sink-shaped form field or query parameter; the bridge must queue
  `playbook` on that route (nothing executes).

`forbidden` lists playbooks that must NOT fire on the route. The decoy list
covers prose that merely talks about errors, generic form slots, and auth
redirects.
"""

PROJECT = "error-evidence-lab"
TARGET = "127.0.0.2"
PORT = 80

CASES = [
    # --- database error disclosure ----------------------------------------
    {"kind": "format", "format": "sql-error", "route": "/debug/mysql",
     "playbook": "error-based-sql-syntax-disclosure",
     "forbidden": ["server-stack-trace-disclosure-marker-scan"]},
    {"kind": "format", "format": "sql-error", "route": "/api/orders",
     "playbook": "error-based-sql-syntax-disclosure",
     "forbidden": ["server-stack-trace-disclosure-marker-scan"]},

    # --- stack trace / debug page disclosure ------------------------------
    {"kind": "format", "format": "stack-trace", "route": "/report",
     "playbook": "server-stack-trace-disclosure-marker-scan",
     "forbidden": ["error-based-sql-syntax-disclosure"]},
    {"kind": "format", "format": "stack-trace", "route": "/servlet/quote",
     "playbook": "server-stack-trace-disclosure-marker-scan",
     "forbidden": ["error-based-sql-syntax-disclosure"]},
    {"kind": "format", "format": "stack-trace", "route": "/portal/error",
     "playbook": "server-stack-trace-disclosure-marker-scan",
     "forbidden": ["error-based-sql-syntax-disclosure"]},
    {"kind": "format", "format": "stack-trace", "route": "/legacy/index.php",
     "playbook": "server-stack-trace-disclosure-marker-scan",
     "forbidden": ["error-based-sql-syntax-disclosure"]},
    {"kind": "format", "format": "stack-trace", "route": "/whoops",
     "playbook": "server-stack-trace-disclosure-marker-scan",
     "forbidden": ["error-based-sql-syntax-disclosure"]},
    {"kind": "format", "format": "stack-trace", "route": "/console",
     "playbook": "server-stack-trace-disclosure-marker-scan",
     "forbidden": ["error-based-sql-syntax-disclosure"]},

    # --- credential-shaped documents --------------------------------------
    {"kind": "format", "format": "cloud-metadata",
     "route": "/latest/meta-data/",
     "playbook": "cloud-metadata-service-exposure",
     "forbidden": ["private-key-material-exposure"]},
    {"kind": "format", "format": "cloud-metadata",
     "route": "/latest/meta-data/iam/security-credentials/app-role",
     "playbook": "cloud-metadata-service-exposure",
     "forbidden": ["private-key-material-exposure"]},
    {"kind": "format", "format": "private-key", "route": "/backup/id_rsa",
     "playbook": "private-key-material-exposure",
     "forbidden": ["cloud-metadata-service-exposure"]},
    {"kind": "format", "format": "private-key", "route": "/backup/deploy_key",
     "playbook": "private-key-material-exposure",
     "forbidden": ["cloud-metadata-service-exposure"]},

    # --- sink-shaped inputs (probe suggestions, never execution) ----------
    {"kind": "probe", "format": None, "route": "/download", "param": "file",
     "playbook": "lfi-traversal-probe", "forbidden": ["sqlmap-injection-probe"]},
    {"kind": "probe", "format": None, "route": "/view", "param": "page",
     "playbook": "lfi-traversal-probe", "forbidden": ["sqlmap-injection-probe"]},
    {"kind": "probe", "format": None, "route": "/ping", "param": "host",
     "playbook": "command-injection-probe", "forbidden": ["lfi-traversal-probe"]},
    {"kind": "probe", "format": None, "route": "/run", "param": "cmd",
     "playbook": "command-injection-probe", "forbidden": ["lfi-traversal-probe"]},
    {"kind": "probe", "format": None, "route": "/go", "param": "next",
     "playbook": "open-redirect-probe", "forbidden": ["lfi-traversal-probe"]},
    {"kind": "probe", "format": None, "route": "/fetch", "param": "url",
     "playbook": "open-redirect-probe", "forbidden": ["lfi-traversal-probe"]},
    {"kind": "probe", "format": None, "route": "/upload", "param": "uploaded",
     "playbook": "file-upload-probe", "forbidden": ["lfi-traversal-probe"]},
    {"kind": "probe", "format": None, "route": "/items", "param": "cat",
     "playbook": "sqlmap-injection-probe", "forbidden": ["lfi-traversal-probe"]},
    {"kind": "probe", "format": None, "route": "/catalog", "param": "product",
     "playbook": "sqlmap-injection-probe", "forbidden": ["lfi-traversal-probe"]},
    # `q` is in the SQLi vocabulary, and the bridge deliberately picks ONE
    # probe class per input (SQLi is checked first), so the expected queue is
    # sqlmap here.
    {"kind": "probe", "format": None, "route": "/search", "param": "q",
     "playbook": "sqlmap-injection-probe", "forbidden": ["lfi-traversal-probe"]},
    {"kind": "probe", "format": None, "route": "/comment", "param": "comment",
     "playbook": "dalfox-xss-probe", "forbidden": ["sqlmap-injection-probe"]},
]

DECOYS = [
    # A support article: words, not error output.
    {"route": "/kb/sql-syntax",
     "forbidden": ["error-based-sql-syntax-disclosure",
                   "server-stack-trace-disclosure-marker-scan"],
     "why": "prose about SQL syntax errors, no driver output"},
    {"route": "/blog/stack-traces",
     "forbidden": ["server-stack-trace-disclosure-marker-scan",
                   "verbose-error-information-disclosure"],
     "why": "prose about stack traces, no traceback markers"},
    # Auth redirects: a route that demands a login is not an exposure.
    {"route": "/admin",
     "forbidden": ["error-based-sql-syntax-disclosure",
                   "server-stack-trace-disclosure-marker-scan"],
     "why": "302 to /login; must never be positive exposure evidence"},
    # Generic slots must not queue probes.
    {"route": "/profile",
     "forbidden": ["sqlmap-injection-probe", "dalfox-xss-probe",
                   "lfi-traversal-probe"],
     "why": "username/email/password login slots"},
    {"route": "/settings",
     "forbidden": ["sqlmap-injection-probe", "dalfox-xss-probe",
                   "lfi-traversal-probe"],
     "why": "generic `name` field plus a <select>"},
    {"route": "/token",
     "forbidden": ["sqlmap-injection-probe", "dalfox-xss-probe"],
     "why": "hidden CSRF token only"},
    {"route": "/language",
     "forbidden": ["sqlmap-injection-probe", "dalfox-xss-probe"],
     "why": "<select> only; no text sink"},
    {"route": "/account",
     "forbidden": ["sqlmap-injection-probe"],
     "why": "generic `id` query parameter"},
    {"route": "/feedback",
     "forbidden": ["sqlmap-injection-probe", "dalfox-xss-probe"],
     "why": "generic `message` textarea"},
    {"route": "/health",
     "forbidden": ["error-based-sql-syntax-disclosure",
                   "server-stack-trace-disclosure-marker-scan"],
     "why": "ordinary JSON health response"},
    {"route": "/docs/metadata",
     "forbidden": ["cloud-metadata-service-exposure"],
     "why": "docs listing IMDS fields without placement/availability-zone"},
    {"route": "/docs/ssh",
     "forbidden": ["private-key-material-exposure"],
     "why": "quoted PEM header without a terminated key block"},
]
