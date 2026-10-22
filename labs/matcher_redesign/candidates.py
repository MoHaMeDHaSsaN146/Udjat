"""Ground truth for the multi-vuln-pilot-20261022 matcher calibration.

One entry per row of `Lab Prep Talk/MULTI_VULN_LAB_REPORT.md` (33 candidates),
same numbering: A=3, B=5, C=22, D=2, SKIP=1.

`fids` are `scan_findings.id` values in scan 1 of the project DB; `expected`
are the playbook ids that would be a CORRECT suggestion. A row counts as
recovered when at least one expected playbook reaches SUGGEST_THRESHOLD on at
least one of its finding ids (or is emitted through a non-threshold path).
"""

from __future__ import annotations

PROJECT = "multi-vuln-pilot-20261022"

# (row, label, outcome, finding ids, expected playbook ids)
CANDIDATES: list[tuple[int, str, str, list[int], list[str]]] = [
    (1, "cache-poisoning", "A", [21], ["cache-poisoning-probe"]),
    (2, "host-header-reset", "B", [58], ["host-header-password-reset-poisoning"]),
    (3, "csrf-state-change", "C", [70],
     ["csrf-detection-methodology-state-changing-endpoint-with-no-a"]),
    (4, "apache-41773", "D", [51],
     ["cve-2021-41773-apache-http-server-2-4-49-path-traversal"]),
    (5, "struts-5638", "C", [75],
     ["cve-2017-5638-apache-struts-2-content-type-parser-expression"]),
    (6, "spring-22965", "C", [74],
     ["cve-2022-22965-spring-framework-data-binding-property-access"]),
    (7, "fortinet-40684", "C", [50],
     ["cve-2022-40684-fortinet-administrative-interface-authenticat"]),
    (8, "grafana-43798", "D", [71], ["cve-2021-43798-grafana-plugin-path-traversal"]),
    (9, "ivanti-46805", "C", [49],
     ["cve-2023-46805-ivanti-connect-secure-web-component-authentic"]),
    (10, "joomla-23752", "C", [46],
     ["cve-2023-23752-joomla-webservice-endpoint-improper-access-ch"]),
    (11, "superset-27524", "C", [61],
     ["cve-2023-27524-apache-superset-default-secret-key-session-si"]),
    (12, "panos-0012", "C", [67],
     ["cve-2024-0012-pan-os-management-web-interface-authentication"]),
    (13, "exchange-26855", "C", [65],
     ["cve-2021-26855-microsoft-exchange-server-ssrf-proxylogon"]),
    (14, "crlf-splitting", "C", [64], [
        "crlf-response-splitting",
        "crlf-response-header-injection",
        "crlf-response-header-injection-canary-probe",
    ]),
    (15, "subdomain-takeover", "SKIP", [], []),
    (16, "cache-deception", "B", [42, 43], ["web-cache-deception-path-confusion"]),
    (17, "actuator", "C", [44], ["spring-actuator-exposure"]),
    (18, "password-reset-enum", "B", [66], ["password-reset-user-enumeration"]),
    (19, "xff-bypass", "C", [60], ["xff-internal-access-bypass"]),
    (20, "x-original-url", "C", [45], [
        "url-based-access-control-bypass",
        "original-url-header-acl-bypass",
    ]),
    (21, "git-config-h1", "B", [39], [
        "exposed-git-config",
        "git-metadata-config-file-anonymous-read-check",
    ]),
    (22, "tickets-unauth", "C", [52], ["unauth-protected-endpoint"]),
    (23, "dir-listing-h1", "C", [54], [
        "directory-listing-exposure",
        "web-root-autoindex-directory-listing-probe",
    ]),
    (24, "git-config-wstg", "B", [39],
     ["git-metadata-config-file-anonymous-read-check"]),
    (25, "dot-env", "C", [38], ["dot-env-file-anonymous-read-check"]),
    (26, "security-headers", "A", [21], ["transport-hygiene-check"]),
    (27, "cookie-flags", "A", [21], ["transport-hygiene-check"]),
    (28, "login-enum", "C", [61, 62], [
        "login-error-message-username-enumeration-differential",
        "username-enumeration-different-responses",
    ]),
    (29, "idor", "C", [47, 48],
     ["horizontal-resource-reachability-access-control-probe"]),
    (30, "crlf-canary-wstg", "C", [64],
     ["crlf-response-header-injection-canary-probe"]),
    (31, "stack-trace", "C", [53], [
        "server-stack-trace-disclosure-marker-scan",
        "verbose-error-information-disclosure",
    ]),
    (32, "xpath", "C", [73], ["xpath-query-error-differential-probe"]),
    (33, "dir-listing-wstg", "C", [54],
     ["web-root-autoindex-directory-listing-probe"]),
]

C_ROWS = [c for c in CANDIDATES if c[2] == "C"]
A_ROWS = [c for c in CANDIDATES if c[2] == "A"]
B_ROWS = [c for c in CANDIDATES if c[2] == "B"]

# Findings that must NOT attract a specific suggestion: OSINT leads (dorks,
# GitHub hits), unrelated taxonomy rows, and plain endpoints the lab never
# flagged as a candidate.
NEGATIVE_FINDING_IDS: list[int] = [
    1, 2, 3, 4, 7, 8, 13, 14, 19,
    26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
    99, 100, 104,
] + list(range(76, 99))
