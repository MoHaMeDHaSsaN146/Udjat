"""Build Lab Prep Talk/Buffy_module.md from the real artifacts on disk.

Nothing here is hand-transcribed: the YAML fields come from playbooks_drafts/,
the function bodies from app/checks_pilot/, and the per-item test output from a
real unittest run of each test file.
"""
from __future__ import annotations

import importlib.util
import inspect
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DRAFTS = ROOT / "playbooks_drafts"
PILOT = ROOT / "app" / "checks_pilot"
DOC = ROOT / "Lab Prep Talk" / "Buffy_module.md"

# (module stem, function name, title, source line, draft id, proves, does not, limitation)
ITEMS = [
    ("Buffy_apache_traversal", "check_apache_traversal",
     "CVE-2021-41773 Apache HTTP Server 2.4.49 path traversal",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
     "cve-2021-41773-apache-http-server-2-4-49-path-traversal",
     "the aliased traversal path answers 200 while an innocuous file in the same "
     "alias answers 403/404 in the same run, so the path escaped the alias root.",
     "read, store or return the fetched file body, or touch any path beyond one "
     "fixed traversal probe and one control.",
     "Status-only by design, so a catch-all handler is reported as inconclusive; "
     "403 from `Require all denied` is indistinguishable from a patched build at "
     "this layer (which is correct for this CVE, but it is a config-side denial)."),
    ("Buffy_struts_s2045", "check_struts_s2045",
     "CVE-2017-5638 Apache Struts 2 S2-045 Content-Type OGNL",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2017-5638 (probe shape: Apache "
     "S2-045 bulletin + Qualys arithmetic-marker check)",
     "cve-2017-5638-apache-struts-2-content-type-parser-expression",
     "the multipart parser evaluates the Content-Type value as an OGNL "
     "expression, shown by the arithmetic marker 3007 appearing only on the "
     "mutated request.",
     "execute commands, touch the filesystem, send a #cmd header or read a "
     "response body beyond the marker comparison.",
     "The marker needs an endpoint that actually reaches the Jakarta multipart "
     "parser; a WAF that rewrites the header, or a template that echoes it, lands "
     "in inconclusive instead of confirmed (tested)."),
    ("Buffy_spring4shell", "check_spring4shell",
     "CVE-2022-22965 Spring4Shell data-binding property access",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2022-22965 (probe shape: OWASP "
     "ZAP detection note + Tarlogic)",
     "cve-2022-22965-spring-framework-data-binding-property-access",
     "the binder walks a class-loader property path (documented harmless probe "
     "answers 400) while an unrelated unknown parameter is ignored.",
     "supply any exploit parameter (logging pattern, log file path, write "
     "target), upload anything or attempt code execution.",
     "A 400 can also come from an endpoint that rejects unknown parameters "
     "generally; that case is reported inconclusive (tested), and the real CVE "
     "additionally needs WAR-on-Tomcat, which no HTTP probe can see."),
    ("Buffy_fortinet_auth_bypass", "check_fortinet_auth_bypass",
     "CVE-2022-40684 Fortinet administrative interface authentication bypass",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2022-40684 (request shape: "
     "public Nuclei template + Horizon3 analysis)",
     "cve-2022-40684-fortinet-administrative-interface-authenticat",
     "an unauthenticated administrative API request is answered 200 only when "
     "the documented forwarding headers are present, i.e. the request is treated "
     "as local.",
     "read the response body, PUT/POST anything, add an administrator or change "
     "configuration — the published Nuclei template's second (write) request is "
     "deliberately excluded.",
     "Reachability only: a 200 proves the bypass reached the route, not what it "
     "returned. The read-only differential is a positive indicator, not a "
     "vendor-published patched/unpatched status rule."),
    ("Buffy_grafana_traversal", "check_grafana_traversal",
     "CVE-2021-43798 Grafana plugin path traversal",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2021-43798 (probe shape: "
     "GHSA-8pjx-jj86-j47p discussion + j0vsec VERSION probe)",
     "cve-2021-43798-grafana-plugin-path-traversal",
     "a plugin route plus dot-dot segments returns Grafana's own VERSION file, "
     "so the plugin handler serves files outside the plugin directory.",
     "request /etc/passwd, configuration, database or credential files — only "
     "Grafana's public VERSION file is fetched.",
     "Needs a plugin id that exists on the target (alertlist may be absent → "
     "inconclusive), and an intermediary that normalises dot segments defeats the "
     "probe. The VERSION body is the signal, so this one does read a file — it is "
     "Grafana's own version string, not operator data."),
    ("Buffy_ivanti_auth_bypass", "check_ivanti_auth_bypass",
     "CVE-2023-46805 Ivanti Connect Secure web component bypass",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2023-46805 (probe shape: "
     "watchTowr detection write-up)",
     "cve-2023-46805-ivanti-connect-secure-web-component-authentic",
     "the bookmark API route answers 403 with an empty body — the documented "
     "unmitigated answer — instead of the 403 block page, or answers 200 to an "
     "unauthenticated caller at all.",
     "call the system-information or user-backup-code routes, read appliance "
     "internals, or keep an unauthenticated 200 body.",
     "watchTowr's differential distinguishes mitigation-XML applied vs not "
     "applied, not a fully patched build; a 200 is proof of reachability and is "
     "reported as such without its body."),
    ("Buffy_joomla_api_access", "check_joomla_api_access",
     "CVE-2023-23752 Joomla webservice endpoint improper access check",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2023-23752 / GHSA-jmc9-376w-885v",
     "cve-2023-23752-joomla-webservice-endpoint-improper-access-ch",
     "the configuration webservice answers an unauthenticated JSON:API request, "
     "so the access check is missing.",
     "read, store or return the response body. That body contains the site "
     "database credentials, so this is the clearest reachability-not-content case "
     "in the batch.",
     "A 200 with a non-JSON content type is inconclusive (routing page), and a "
     "hardened site may answer 401/403/404 depending on its webservice config, so "
     "a denial is reported as not_found with the exact statuses shown."),
    ("Buffy_superset_default_key", "check_superset_default_key",
     "CVE-2023-27524 Apache Superset default SECRET_KEY",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2023-27524 (default-key list: "
     "Horizon3 disclosure + checker)",
     "cve-2023-27524-apache-superset-default-secret-key-session-si",
     "the session cookie the server itself issued verifies under one of the "
     "published default SECRET_KEY values, so sessions are forgeable by anyone "
     "who knows that key.",
     "forge, modify or replay a cookie, log in, or request any authenticated "
     "page. The HMAC comparison is local and nothing is sent back.",
     "It proves the key, not that a forged admin session is accepted. The "
     "candidate list is finite (four published defaults), so a custom key is "
     "reported not_found rather than 'safe'."),
    ("Buffy_panos_auth_bypass", "check_panos_auth_bypass",
     "CVE-2024-0012 PAN-OS management web interface authentication bypass",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2024-0012 (probe shape: "
     "watchTowr analysis + Nuclei template)",
     "cve-2024-0012-pan-os-management-web-interface-authentication",
     "the public Zero Touch Provisioning page is served without a session when "
     "the authentication-check header is switched off, while the same path "
     "without that header redirects to the login page.",
     "read configuration, call an administrative API, create a session or change "
     "any setting. One path, two requests, no follow-up.",
     "The paired 'patched build' capture for the header-bearing request is not "
     "published; the redirect baseline is documented for the header-less request, "
     "so the differential is a strong heuristic, not a vendor status rule."),
    ("Buffy_exchange_proxylogon", "check_exchange_proxylogon",
     "CVE-2021-26855 Microsoft Exchange ProxyLogon SSRF",
     "NVD — https://nvd.nist.gov/vuln/detail/CVE-2021-26855 (probe and marker: "
     "MSRC March 2021 guidance + CSS-Exchange Nmap script + Project Zero RCA)",
     "cve-2021-26855-microsoft-exchange-server-ssrf-proxylogon",
     "the front end proxies an anonymous request to its own loopback backend "
     "(500 plus X-CalculatedBETarget: localhost, the documented Nmap-script "
     "marker).",
     "point the proxy at any host other than localhost, probe internal ranges, "
     "read a mailbox or chain into the other ProxyLogon CVEs.",
     "The cookie embeds a fixed loopback ECP path, so this is a narrow SSRF "
     "proof. Deployed builds differ; Project Zero documents 503 on the patched "
     "host-validation path, and a bare 503 or a marker already present on the "
     "baseline is reported not_found/inconclusive rather than confirmed."),
]

FUNCTION_ONLY = True


def load_module(stem: str):
    key = f"docgen.{stem}"
    spec = importlib.util.spec_from_file_location(key, PILOT / f"{stem}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    spec.loader.exec_module(module)
    return module


def run_test_file(stem: str) -> tuple[bool, str]:
    path = ROOT / "tests" / f"test_pilot_{stem}.py"
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests",
         "-p", f"test_pilot_{stem}.py", "-v"],
        cwd=ROOT, capture_output=True, text=True)
    return proc.returncode == 0, (proc.stdout + proc.stderr).strip()


def indent(text: str) -> str:
    return "\n".join("  " + line for line in text.splitlines())


def draft_fields(draft_id: str) -> str:
    data = yaml.safe_load((DRAFTS / f"{draft_id}.yaml").read_text(encoding="utf-8"))
    keep = {k: data.get(k) for k in ("id", "category", "trigger", "tier",
                                     "auto_try", "confidence", "severity",
                                     "requires_second_confirmation", "source",
                                     "technique", "steps", "verification")}
    return yaml.safe_dump(keep, sort_keys=False, allow_unicode=True).strip()


def main() -> int:
    rows, blocks = [], []
    for index, (stem, func, title, source, draft_id, proves, does_not, limit) in enumerate(ITEMS, 1):
        module = load_module(stem)
        code = inspect.getsource(getattr(module, func))
        passed, output = run_test_file(stem)
        rows.append(f"| {index}. {title} | Y | Y | {'PASS' if passed else 'FAIL'} |")
        blocks.append(f"""### {index}. {title}
- **Source:** {source}
- **Registered draft:** `playbooks_drafts/{draft_id}.yaml`

  ```yaml
{indent(draft_fields(draft_id))}
  ```

- **Confirmation code:** `app/checks_pilot/{stem}.py`

  ```python
{indent(code.rstrip())}
  ```

- **Unit test:** `tests/test_pilot_{stem}.py` — {'PASS' if passed else 'FAIL'}

  ```text
{indent(output)}
  ```
- **What this code proves:** {proves}
- **What it deliberately does NOT do:** {does_not}
- **Limitation hit:** {limit}
""")
    doc = DOC.read_text(encoding="utf-8") if DOC.exists() else ""
    head = doc.split("\n## 1. ")[0] if "\n## 1. " in doc else doc
    tail_marker = "\n## Per-write-up records\n"
    head = head.split(tail_marker)[0]
    body = "\n".join(blocks)
    DOC.write_text(head + tail_marker + "\n" + body + "\nBuffy finished\n",
                   encoding="utf-8")
    print("\n".join(rows))
    return 0 if all("FAIL" not in r for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
