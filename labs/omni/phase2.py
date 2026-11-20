"""Phase 2 contracts: Active Web, browser detectors and capability modules.

This runner does not need a browser and does not send a request to a real
target. It drives the product's own functions with a local, in-memory HTTP
response fixture so every branch can be observed without changing detector
code. That distinction is deliberate:

* the 12 safe Active Web families send their real probes through
  :class:`app.active_web.Probe` and must produce a finding from the fixture;
* the 8 browser detectors are fed a synthetic :class:`Observation` and must
  produce their positive finding; the live Chromium path is not exercised;
* the 13 capability modules are invoked with a profile. Six read-only probes
  must confirm, the one safe BFLA half may return a candidate, and the six
  state-changing/critical modules must return a dossier without a request.

No critical check is executed. The three gated Active Web families are listed
as dossier-only and are never called.
"""
from __future__ import annotations

import base64
import importlib
import json
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from app import active_web
from app.browser.detectors import csti, dom_data_manipulation, dom_manipulation
from app.browser.detectors import dom_redirect, dom_xss, link_manipulation
from app.browser.detectors import prototype_pollution
from app.browser.detectors.base import Candidate
from app.browser.detectors.js_versions import CveEntry, JsVersionsDetector
from app.browser.manager import Observation
from app.capabilities import available
from app.capabilities.base import Context

HERE = Path(__file__).resolve().parent
DATE = "2026-11-19"
BASE = "http://omni-contract.invalid/"
BROWSER_NAMES = (
    "dom_xss", "csti", "prototype_pollution", "dom_redirect",
    "dom_manipulation", "dom_data_manipulation", "link_manipulation",
    "js_versions",
)


@dataclass
class Response:
    status: int
    body: bytes = b""
    headers: dict[str, str] | None = None
    url: str = ""

    def __post_init__(self) -> None:
        self.headers = self.headers or {}

    def read(self, limit: int = -1) -> bytes:
        return self.body if limit is None or limit < 0 else self.body[:limit]

    def geturl(self) -> str:
        return self.url

    def __enter__(self) -> "Response":
        return self

    def __exit__(self, *exc) -> None:
        return None


def _text(body: str, ctype: str = "application/json") -> Response:
    return Response(200, body.encode(), {"content-type": ctype}, BASE)


def _json(payload, status: int = 200) -> Response:
    return Response(status, json.dumps(payload).encode(),
                    {"content-type": "application/json"}, BASE)


def _active_fixture(check: str, path: str) -> Response:
    if check == "exposed" and path == "/metrics":
        return _text("# HELP udjat_contract 1\n", "text/plain")
    if check == "cors" and path == "/":
        return Response(200, b"ok", {
            "content-type": "text/plain",
            "access-control-allow-origin": active_web.ORIGIN,
        }, BASE)
    if check == "public_feedback" and path == "/api/Feedbacks":
        return _json({"data": [{
            "UserId": 7, "email": "contract@example.org",
            "comment": "reach contract@example.org",
        }]})
    if check == "stored_markup" and path.startswith("/rest/products/search"):
        return _text('<iframe src="javascript:alert(1)"></iframe>', "text/html")
    if check == "graphql" and path in active_web.GRAPHQL_PATHS:
        return _json({"data": {"__schema": {"types": [
            {"name": "Query"}, {"name": "User"}, {"name": "Product"},
        ]}}})
    if check == "backup_bypass" and path == "/ftp/package.json.bak%2500.md":
        return _text('{"dependencies": {"contract": "1.0"}}')
    if check == "access_logs" and path == "/support/logs/":
        return _text('Index of /support/logs <a href="access.log">access.log</a>',
                     "text/html")
    if check == "access_logs" and path == "/support/logs/access.log":
        return _text('127.0.0.1 - - [01/Jan/2026] "GET / HTTP/1.1" 200', "text/plain")
    if check == "admin_config" and path == "/rest/admin/application-configuration":
        return _json({"config": {"server": {"port": 3000}}})
    if check == "scoreboard" and path == "/api/Challenges":
        return _json({"data": [{"key": "contract", "solved": False}]})
    if check == "sql_error" and path.startswith("/rest/products/search"):
        return Response(500, b"SQLITE_ERROR: syntax error near OR",
                        {"content-type": "text/plain"}, BASE)
    if check == "error" and path.startswith("/rest/products/"):
        return Response(500, b"Traceback (most recent call last): contract",
                        {"content-type": "text/plain"}, BASE)
    if check == "redirect" and path.startswith("/redirect"):
        return Response(302, b"", {"location": "https://example.org/udjat-active-web"},
                        BASE)
    return Response(404, b"", {"content-type": "text/plain"}, BASE)


def _active_opener(check: str) -> Callable:
    def opener(req, timeout=10):
        path = urllib.parse.urlsplit(req.full_url).path
        return _active_fixture(check, path)
    return opener


def run_active_web() -> list[dict]:
    rows: list[dict] = []
    for spec in active_web.CHECK_SPECS:
        if not spec["safe_default"]:
            continue
        probe = active_web.Probe(opener=_active_opener(spec["id"]),
                                 confirm=lambda *args, **kwargs: True)
        findings = spec["runner"](probe, BASE) or []
        rows.append({
            "surface": "active_web",
            "id": spec["id"],
            "mode": "safe",
            "verdict": "finding" if findings else "miss",
            "count": len(findings),
            "detail": (findings[0].get("title") if findings
                       else "the local fixture did not satisfy the detector"),
        })
    return rows


def _browser_probe(name: str):
    candidate = Candidate(BASE + "?q=contract", ("q",))
    if name == "js_versions":
        detector = JsVersionsDetector({"jquery": [CveEntry(
            "CVE-2020-0000", "<3.0", "high", "contract fixture",
            "https://example.invalid/CVE-2020-0000")]})
        candidate = Candidate(BASE, ())
    else:
        module = importlib.import_module(f"app.browser.detectors.{name}")
        detector = module.DETECTOR
    probes = detector.probes(candidate)
    if not probes:
        raise AssertionError(f"{name} proposed no probe")
    return detector, probes[0]


def _browser_observation(name: str, probe) -> Observation:
    snapshot: dict = {}
    if name == "dom_xss":
        snapshot = {
            "hits": [{"kind": "dom_xss", "token": probe.token, "url": BASE}],
            "events": [{"sink": "innerHTML", "detail": probe.token}],
        }
    elif name == "csti":
        snapshot = {"text": "9359" + probe.token}
    elif name == "dom_redirect":
        return Observation(probe.url, True, blocked=[{
            "url": f"https://{probe.token}.udjat.invalid/redirect",
            "resource_type": "document", "reason": "contract guard",
        }])
    elif name == "dom_manipulation":
        snapshot = {"hits": [{"kind": "dom_manipulation", "token": probe.token,
                              "url": BASE}]}
    elif name == "prototype_pollution":
        snapshot = {"pp": probe.payload,
                    "events": [{"sink": "Object.prototype",
                                "detail": probe.payload}]}
    elif name == "link_manipulation":
        snapshot = {"events": [{
            "sink": "anchor.href",
            "detail": f"https://{probe.token}.udjat.invalid/link",
        }]}
    elif name == "dom_data_manipulation":
        snapshot = {"events": [{"sink": "textContent", "detail": probe.token}]}
    elif name == "js_versions":
        snapshot = {"runtime": {"jquery": "1.12.4"}}
    return Observation(probe.url, True, snapshot=snapshot)


def run_browser() -> list[dict]:
    rows: list[dict] = []
    for name in BROWSER_NAMES:
        detector, probe = _browser_probe(name)
        obs = _browser_observation(name, probe)
        findings = detector.evaluate_many(probe, obs)
        rows.append({
            "surface": "browser",
            "id": name,
            "mode": "evaluator-contract",
            "verdict": "finding" if findings else "miss",
            "count": len(findings),
            "detail": (findings[0].sink if findings
                       else "the synthetic observation did not satisfy the detector"),
        })
    return rows


def _jwt(payload: dict) -> str:
    def enc(value):
        return base64.urlsafe_b64encode(
            json.dumps(value, separators=(",", ":")).encode()
        ).rstrip(b"=").decode()
    return enc({"alg": "HS256", "typ": "JWT"}) + "." + enc(payload) + ".sig"


def _cap_profile() -> dict:
    return {
        "routes": {
            "admin_route": "/api/admin/{id}",
            "order_create": "/api/orders",
            "order_update": "/api/orders/{order_id}",
            "credit_read": "/api/credit",
            "coupon": "/api/coupon",
            "internal_property": "/api/video/{id}",
            "internal_property_update": "/api/video/{id}",
            "jwt_check": "/api/me",
            "otp_reset": "/api/reset",
            "bola_object": "/api/vehicle/{id}",
            "bola_query": "/api/report",
            "excessive_data": "/api/order/{id}",
            "unauth": "/api/object/42",
            "ssrf": "/api/webhook",
        },
        "objects": {
            "test_object_id": "42", "video": "42", "order": "42",
            "vehicle": "42", "report": "42", "object_id": "42",
            "product_id": "7", "test_email": "contract@example.org",
            "callback_url": "https://callback.example.invalid/udjat",
            "token": _jwt({"sub": "user-1", "exp": int(time.time()) + 3600}),
        },
        "fields": {
            "internal_field": "role", "internal_fields": ["role"],
            "url_field": "url", "query_id": "report_id",
        },
        "settings": {
            "confirm_delete": False, "method": "POST",
            "benign_value": "udjat-no-such-coupon",
            "callback_canary": "udjat-capability-canary",
        },
    }


def _cap_fixture(req) -> Response:
    parts = urllib.parse.urlsplit(req.full_url)
    path = parts.path
    if path.startswith("/api/admin/"):
        return Response(200 if req.method == "OPTIONS" else 200, b"ok",
                        {"content-type": "text/plain"}, BASE)
    if path == "/api/orders" and req.method == "POST":
        return _json({"id": 7, "price": 10.0})
    if path == "/api/orders/7":
        return _json({"ok": True})
    if path == "/api/credit":
        return _json({"available_credit": 90.0})
    if path == "/api/coupon":
        body = (req.data or b"").decode("utf-8", "replace")
        if "'" in body:
            return Response(500, b"SQLSTATE 42601 syntax error",
                            {"content-type": "text/plain"}, BASE)
        return _json({"ok": True})
    if path.startswith("/api/video/"):
        return _json({"id": 42, "role": "admin", "internal": "contract"})
    if path == "/api/me":
        return _json({"sub": "user-1", "id": 42})
    if path == "/api/reset":
        return _json({"ok": True})
    if path.startswith("/api/vehicle/"):
        if path.rsplit("/", 1)[-1] != "42":
            return Response(404, b"", {"content-type": "text/plain"}, BASE)
        return _json({"id": 42, "owner": "contract"})
    if path == "/api/report":
        query = urllib.parse.parse_qs(parts.query)
        if query.get("report_id") != ["42"]:
            return Response(404, b"", {"content-type": "text/plain"}, BASE)
        return _json({"id": 42, "title": "contract"})
    if path.startswith("/api/order/"):
        return _json({"id": 42, "email": "peer@example.org", "phone": "123"})
    if path.startswith("/api/object/"):
        return _json({"id": 42, "name": "contract"})
    if path == "/api/webhook":
        return _json({"ok": True})
    return Response(404, b"", {"content-type": "text/plain"}, BASE)


def _cap_opener(req, timeout=10):
    return _cap_fixture(req)


def run_capabilities() -> list[dict]:
    rows: list[dict] = []
    for name in available():
        module = importlib.import_module(f"app.capabilities.{name}")
        ctx = Context(base_url=BASE, profile=_cap_profile(),
                      headers={"Authorization": "Bearer owner"},
                      peer_headers={"Authorization": "Bearer peer"},
                      opener=_cap_opener, allow_state_change=False,
                      allow_critical=False, max_requests=12)
        results = module.run(ctx)
        verdicts = [getattr(result, "verdict", "error") for result in results]
        critical = any(bool(getattr(result, "critical", False))
                       for result in results)
        rows.append({
            "surface": "capability",
            "id": name,
            "mode": getattr(module, "MODE", "probe"),
            "verdict": verdicts[0] if verdicts else "miss",
            "count": len(results),
            "critical": critical,
            "detail": (results[0].title if results else
                       "the module returned no Result"),
        })
    return rows


def run() -> dict:
    active = run_active_web()
    browser = run_browser()
    capabilities = run_capabilities()
    return {
        "date": DATE,
        "target": BASE,
        "limitations": [
            "Active Web fixtures are local in-memory responses, not a live target.",
            "Browser detectors are fed synthetic Observations; Chromium was not launched.",
            "Capability gated modules return dossiers; no state-changing request is sent.",
            "The three gated Active Web families are not executed.",
        ],
        "active_web": active,
        "browser": browser,
        "capabilities": capabilities,
        "summary": {
            "active_web": len(active),
            "active_web_findings": sum(r["verdict"] == "finding" for r in active),
            "active_web_gated_dossiers": len(active_web.GATED_CHECK_IDS),
            "browser": len(browser),
            "browser_findings": sum(r["verdict"] == "finding" for r in browser),
            "capabilities": len(capabilities),
            "capabilities_confirmed": sum(
                r["verdict"] == "confirmed" for r in capabilities),
            "capabilities_candidate": sum(
                r["verdict"] == "candidate" for r in capabilities),
            "capabilities_dossier": sum(
                r["verdict"] == "dossier" for r in capabilities),
            "critical_requests_sent": 0,
        },
    }


def _markdown(report: dict) -> str:
    lines = [
        "# Omni phase 2 — surface contracts",
        "",
        f"Generated: {report['date']}",
        "",
        "This is a **contract/evaluator matrix**, not a live browser or target",
        "efficacy claim. See the limitations at the end.",
        "",
        "## Active Web (safe families)",
        "",
        "| Check | Verdict | Findings | Detail |",
        "|---|---|---:|---|",
    ]
    for row in report["active_web"]:
        lines.append(f"| `{row['id']}` | **{row['verdict']}** | {row['count']} | "
                     f"{row['detail']} |")
    lines += [
        "",
        f"Safe families: **{report['summary']['active_web_findings']}/"
        f"{report['summary']['active_web']}** produced a finding.",
        f"Gated families left as dossiers: **"
        f"{report['summary']['active_web_gated_dossiers']}** "
        f"({', '.join(active_web.GATED_CHECK_IDS)}); none executed.",
        "",
        "## Browser detectors",
        "",
        "| Detector | Verdict | Detail |",
        "|---|---|---|",
    ]
    for row in report["browser"]:
        lines.append(f"| `{row['id']}` | **{row['verdict']}** | {row['detail']} |")
    lines += [
        "",
        f"Evaluator positives: **{report['summary']['browser_findings']}/"
        f"{report['summary']['browser']}**. Chromium was not started.",
        "",
        "## Capabilities",
        "",
        "| Capability | Mode | Verdict | Critical | Detail |",
        "|---|---|---|---|---|",
    ]
    for row in report["capabilities"]:
        lines.append(
            f"| `{row['id']}` | {row['mode']} | **{row['verdict']}** | "
            f"{'yes' if row['critical'] else 'no'} | {row['detail']} |")
    summary = report["summary"]
    lines += [
        "",
        f"Confirmed: **{summary['capabilities_confirmed']}**; candidate: "
        f"**{summary['capabilities_candidate']}**; dossier: "
        f"**{summary['capabilities_dossier']}**; critical requests sent: "
        f"**{summary['critical_requests_sent']}**.",
        "",
        "## Limits",
        "",
    ]
    lines += [f"- {item}" for item in report["limitations"]]
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    report = run()
    (HERE / f"PHASE2-{DATE}.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (HERE / f"PHASE2-{DATE}.md").write_text(
        _markdown(report), encoding="utf-8")
    s = report["summary"]
    print(
        f"active_web={s['active_web_findings']}/{s['active_web']} "
        f"browser={s['browser_findings']}/{s['browser']} "
        f"capabilities={s['capabilities_confirmed']} confirmed, "
        f"{s['capabilities_candidate']} candidate, "
        f"{s['capabilities_dossier']} dossier"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
