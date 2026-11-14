"""Operator review pass on the 10 CVE pilot drafts (2026-10-22).

Fills what the offline extractor cannot know, using only facts already on disk:

- `severity`  — NVD CVSS base severity for that CVE (labs/pilot_buffy/nvd_severity.json)
- `technique` — detection method distilled from the write-up steps
- `verification` — the true/false-positive pair the checklist in the write-up implies
- `requires_second_confirmation` — the shared AUTHN/SESS rule (propose.SECOND_CONFIRM_CATEGORIES),
  which the batch lane now applies too
- Joomla CVE-2023-23752 — category AUTHN -> AUTHZ: the root cause is a missing
  access-control check on the webservice route, and the keyword counter had put it
  in AUTHN because "authentication" out-scores "access control" in the text.

Every file stays tier=draft, auto_try=false, and is re-validated against the
Playbook schema plus the safety denylist before it is written back in the exact
shape the batch lane uses.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.ingestion import safety
from app.ingestion.propose import SECOND_CONFIRM_CATEGORIES
from app.playbook_engine import Playbook

DRAFTS = Path("playbooks_drafts")
SEVERITIES = json.loads(Path("labs/pilot_buffy/nvd_severity.json").read_text(encoding="utf-8"))
REVIEW_NOTE = ("operator review 2026-10-22: severity=CVSS base severity from NVD "
               "(not a judgement of exploitability), technique/verification distilled "
               "from the write-up steps, consent flag set by the AUTHN/SESS rule.")

# id -> (category override, technique, true_positive, false_positive)
FIXES = {
    "cve-2021-41773-apache-http-server-2-4-49-path-traversal": (
        None,
        "Prerequisite: a reachable Apache httpd 2.4.49 serving an aliased directory. "
        "Send one GET to the encoded traversal path under that alias and one control "
        "GET to a random non-existent file in the same alias, both with redirects "
        "disabled. Evidence: the traversal answers 200 while the control answers "
        "403 or 404. Negative control: a fixed or properly denied build refuses the "
        "traversal path as well.",
        "Probe 200 with the control denied in the same run (status only; the body "
        "is never read or stored).",
        "A catch-all handler that answers 200 for every path, or an intermediary "
        "that rewrites the encoded segments — the control request separates these, "
        "otherwise inconclusive."),
    "cve-2017-5638-apache-struts-2-content-type-parser-expression": (
        None,
        "Prerequisite: a Struts 2 action that reaches the Jakarta multipart parser. "
        "POST a small multipart body twice, once with a well-formed Content-Type and "
        "once with a single arithmetic OGNL header. Evidence: only the mutated "
        "response carries the computed marker header (31*97 = 3007). Negative "
        "control: the plain multipart request must not carry the marker.",
        "The response carries the computed marker value only on the mutated request.",
        "A WAF or template that echoes the header shows it on both requests, and a "
        "wrong marker value, are inconclusive rather than confirmed."),
    "cve-2022-22965-spring-framework-data-binding-property-access": (
        None,
        "Prerequisite: a Spring data-binding endpoint. Send the documented harmless "
        "probe parameter and an unrelated unknown parameter of the same shape. "
        "Evidence: only the class-loader probe is rejected with 400. Negative "
        "control: unknown parameters must not be rejected on the same endpoint.",
        "Probe answered 400 while the unrelated control parameter answered a "
        "non-400 status.",
        "An endpoint that rejects every unknown parameter with 400 gives no "
        "differential and is reported inconclusive."),
    "cve-2022-40684-fortinet-administrative-interface-authenticat": (
        None,
        "Prerequisite: an exposed FortiOS 7.0.x or 7.2.0-7.2.1 administrative "
        "interface. Send one unauthenticated GET to the administrative API path "
        "with, and then without, the documented forwarding headers. Evidence: 200 "
        "with the headers, 401 or 403 without them. Negative control: a patched "
        "build denies both. No request body and no write verb is used.",
        "Spoofed request answered 200 while the plain request was denied.",
        "A route that is readable by design answers 200 both ways, which is "
        "reported inconclusive instead of confirmed."),
    "cve-2021-43798-grafana-plugin-path-traversal": (
        None,
        "Prerequisite: Grafana 8.0.0-beta1 through 8.3.0 with at least one plugin "
        "installed. GET a plugin's plugin.json, then the same plugin path with "
        "dot-dot segments reaching Grafana's own VERSION file, sent exactly as "
        "written. Evidence: a 200 whose first line is a bare semantic version. "
        "Negative control: patched builds refuse the traversal.",
        "Traversal answered 200 with a bare semantic-version first line while the "
        "baseline plugin route existed.",
        "An absent plugin route, or a 200 that is not a version line (a proxy "
        "rewriting dot segments), lands inconclusive."),
    "cve-2023-46805-ivanti-connect-secure-web-component-authentic": (
        None,
        "Prerequisite: an exposed Ivanti Connect Secure 9.x or 22.x. Send one "
        "unauthenticated GET to the bookmark API route. Evidence: 403 with an empty "
        "body (unmitigated) or an unauthenticated 200. Negative control: a "
        "mitigated appliance answers 403 with its block page.",
        "403 with an empty body, or a 200 reached without any session.",
        "403 carrying the administrator block page means the mitigation is applied; "
        "a 302 to the login page is inconclusive."),
    "cve-2023-23752-joomla-webservice-endpoint-improper-access-ch": (
        "AUTHZ",
        "Prerequisite: Joomla 4.0.0 through 4.2.7 with the webservice API enabled. "
        "Send one unauthenticated GET to the configuration webservice, and the "
        "alternate API path only if the first answers 404. Evidence: 200 with an "
        "application/json content type. Negative control: 4.2.8 and later answer "
        "401, 403 or 404. The body carries the database credentials, so it is "
        "never read, stored or returned.",
        "Unauthenticated 200 with a JSON content type on either API path "
        "(reachability only — the body is deliberately unread).",
        "A 200 that is not JSON:API content is a routing page, not proof; any "
        "denial is reported not_found with the exact statuses shown."),
    "cve-2023-27524-apache-superset-default-secret-key-session-si": (
        None,
        "Prerequisite: Superset up to 2.0.1 that still signs sessions with a "
        "shipped default SECRET_KEY. GET the login page and parse the server-issued "
        "flask session cookie. Evidence: its signature verifies offline under one "
        "of the published default keys. Negative control: a unique random key "
        "never verifies. No cookie is forged, modified or replayed.",
        "The cookie the server issued verifies under a documented default key.",
        "A custom key verifies under none of the candidates; a cookie that is not "
        "itsdangerous-shaped is inconclusive rather than safe."),
    "cve-2024-0012-pan-os-management-web-interface-authentication": (
        None,
        "Prerequisite: PAN-OS 10.2, 11.0, 11.1 or 11.2 with the management web "
        "interface reachable. GET the Zero Touch Provisioning page path twice, with "
        "and without the authentication-check header. Evidence: 200 with the ZTP "
        "page markers only when the header is present, while the plain request "
        "redirects to the login page. Negative control: a patched build redirects "
        "in both cases.",
        "200 with the ZTP markers on the header request while the plain request "
        "redirected to login.",
        "200 on both requests (a public page by design) or 200 without the ZTP "
        "markers (a proxy page) is inconclusive."),
    "cve-2021-26855-microsoft-exchange-server-ssrf-proxylogon": (
        None,
        "Prerequisite: Exchange 2013, 2016 or 2019 before the March 2021 updates "
        "with /owa reachable. Send one GET to a static OWA asset with the "
        "anonymous-resource cookie pointing at the loopback backend, and the same "
        "request without that cookie. Evidence: 500 with X-CalculatedBETarget: "
        "localhost only on the cookie request. Negative control: 503, or the same "
        "statuses with no marker, on a patched build.",
        "500 with X-CalculatedBETarget: localhost on the cookie request and not on "
        "the baseline.",
        "A marker already present on the baseline, or a bare 503, is patched or an "
        "intermediary artefact and is never confirmed."),
}


def main() -> int:
    changed = []
    for draft_id, (category, technique, tp, fp) in FIXES.items():
        path = DRAFTS / f"{draft_id}.yaml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        before = {k: data.get(k) for k in ("category", "severity", "technique",
                                           "requires_second_confirmation")}
        cve_key = "-".join(draft_id.split("-")[:3]).upper()
        severity = (SEVERITIES.get(cve_key) or {}).get("severity")
        severity = (severity or "info").lower()
        assert severity in ("info", "low", "medium", "high", "critical"), severity
        data["severity"] = severity
        if category:
            data["category"] = category
        data["technique"] = technique
        data["verification"] = {"true_positive": tp, "false_positive": fp}
        data["requires_second_confirmation"] = data["category"] in SECOND_CONFIRM_CATEGORIES
        note = REVIEW_NOTE if data.get("notes", "").endswith(REVIEW_NOTE) else \
            (data.get("notes") or "").rstrip() + "\n\n" + REVIEW_NOTE
        data["notes"] = note

        pb = Playbook.model_validate(data)          # schema first
        hit = safety.scan_playbook(pb)              # then the weapon denylist
        if hit:
            raise SystemExit(f"refusing {draft_id}: {hit}")
        body = yaml.safe_dump(pb.model_dump(exclude_none=True), sort_keys=False,
                              allow_unicode=True)
        path.write_text(body, encoding="utf-8")
        after = {"category": pb.category, "severity": pb.severity,
                 "technique": "filled", "requires_second_confirmation":
                     pb.requires_second_confirmation}
        changed.append((draft_id, before, after))
        print(f"{draft_id}\n  before {before}\n  after  {after}")
    print(f"\n{len(changed)} drafts repaired")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
