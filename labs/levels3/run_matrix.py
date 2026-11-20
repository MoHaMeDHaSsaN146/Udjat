"""Run the existing generic detectors against the four real lab servers.

Levels 1-3 are deliberately vulnerable and measure sensitivity.  Level 0 is
the hardened twin of level 3: it measures specificity, so any
`confirmed`/`candidate` cell there is a detector false positive and the run
exits non-zero.  This file is measurement glue only: it imports the detectors
unchanged and never enables state-changing or AUTHN gates.
"""
from __future__ import annotations

import argparse
import importlib
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import active_web  # noqa: E402
from app.capabilities.base import Context  # noqa: E402

CAPABILITIES = [
    "unauth_object_read",
    "bola_object_read",
    "bola_query_read",
    "excessive_data",
    "internal_property_read",
    "admin_bfla",
    "coupon_sqli",
    "ssrf_url_fetch",
    "jwt_alg_none",
    "otp_reset_flow",
    "refund_without_return",
    "balance_inflation",
    "internal_property_update",
]

WEB_CHECKS = ["cors", "graphql", "redirect"]
WEB_FAMILIES = {
    "cors": ("CORS origin reflection", "cors_reflection"),
    "graphql": ("GraphQL introspection", "graphql_introspection"),
    "redirect": ("Open redirect", "open_redirect"),
}
FAMILY_LABELS = {
    "unauth_object_read": "Unauthenticated object read",
    "bola_object_read": "BOLA object read",
    "bola_query_read": "BOLA query read",
    "excessive_data": "Excessive data exposure",
    "internal_property_read": "Internal property read",
    "admin_bfla": "BFLA admin route",
    "coupon_sqli": "Coupon SQLi",
    "ssrf_url_fetch": "SSRF URL fetch",
    "jwt_alg_none": "JWT alg=none",
    "otp_reset_flow": "OTP reset disclosure",
    "refund_without_return": "Refund without return",
    "balance_inflation": "Balance inflation",
    "internal_property_update": "Internal property update",
    "cors": "CORS origin reflection",
    "graphql": "GraphQL introspection",
    "redirect": "Open redirect",
}
PASSWORDS = {"alice": "alice-lab-pass", "bob": "bob-lab-pass"}
LOGIN_PATHS = {
    0: ("/api/v3/auth/login", "token"),
    1: ("/auth/login", "token"),
    2: ("/portal/session/login", "access_token"),
    3: ("/api/v3/auth/login", "token"),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(
    NoRedirect(), urllib.request.ProxyHandler({}),
)


def open_http(req, timeout=10):
    return OPENER.open(req, timeout=timeout)


def http_json(method: str, url: str, body: Optional[dict] = None,
              headers: Optional[dict] = None) -> tuple[int, dict, str]:
    data = json.dumps(body).encode() if body is not None else None
    merged = {"Accept": "application/json"}
    merged.update(headers or {})
    if data is not None:
        merged["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, method=method,
                                     headers=merged)
    try:
        with OPENER.open(request, timeout=10) as response:
            raw = response.read(200_000)
            return (int(response.status), {
                k.lower(): v for k, v in response.headers.items()
            }, raw.decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(200_000) if exc.fp else b""
            return (int(exc.code), {
                k.lower(): v for k, v in (exc.headers or {}).items()
            }, raw.decode("utf-8", "replace"))
        finally:
            exc.close()


def login(base: str, level: int, username: str) -> str:
    path, field = LOGIN_PATHS[level]
    status, _, body = http_json(
        "POST", base + path,
        {"username": username, "password": PASSWORDS[username]})
    if status != 200:
        raise RuntimeError(f"login {username} on {base} -> {status}: {body[:200]}")
    token = json.loads(body).get(field)
    if not token:
        raise RuntimeError(f"login {username} on {base} returned no {field}")
    return str(token)


def load_profile(level: int, base: str) -> dict:
    path = Path(__file__).with_name("profiles") / f"level{level}.capabilities.json"
    profile = json.loads(path.read_text(encoding="utf-8"))
    profile["base_url"] = base
    return profile


def build_context(base: str, profile: dict, owner_token: str,
                  peer_token: str) -> Context:
    owner = {"Authorization": f"Bearer {owner_token}",
             "Accept": "application/json"}
    peer = {"Authorization": f"Bearer {peer_token}",
            "Accept": "application/json"}
    profile = json.loads(json.dumps(profile))
    profile.setdefault("objects", {})["token"] = owner_token
    object_values = [
        {"object_type": key, "value": str(value), "field": ""}
        for key, value in (profile.get("objects") or {}).items()
        if key in ("vehicle", "report", "order", "video", "share", "product_id")
        and value
    ]
    return Context(
        base_url=base, profile=profile,
        routes=[{"method": "GET",
                 "path": profile["routes"]["unauth"],
                 "url": base + profile["routes"]["unauth"]}],
        headers=owner, peer_headers=peer, opener=open_http,
        object_values=object_values, project=None,
        allow_state_change=False, allow_critical=False,
        max_requests=80,
    )


def _rank(verdict: str) -> int:
    return {"confirmed": 5, "candidate": 4, "negative": 3,
            "dossier": 2, "blocked": 1}.get(verdict, 0)


def _normalise(verdict: str) -> str:
    if verdict == "negative":
        return "not detected"
    if verdict == "blocked":
        return "blocked"
    if verdict == "dossier":
        return "dossier"
    if verdict in ("confirmed", "candidate"):
        return verdict
    return "failed"


def capability_cell(name: str, ctx: Context) -> dict:
    try:
        module = importlib.import_module(f"app.capabilities.{name}")
        results = module.run(ctx) or []
    except Exception as exc:  # one module must not stop the table
        return {"family": name, "label": FAMILY_LABELS[name],
                "verdict": "failed",
                "detail": f"{type(exc).__name__}: {exc}", "raw": []}
    if not results:
        return {"family": name, "label": FAMILY_LABELS[name],
                "verdict": "failed", "detail": "module returned no result",
                "raw": []}
    results = sorted(results, key=lambda item: _rank(item.verdict), reverse=True)
    top = results[0]
    return {
        "family": name, "label": FAMILY_LABELS[name],
        "verdict": _normalise(top.verdict),
        "capability_verdict": top.verdict,
        "title": top.title,
        "detail": top.evidence,
        "url": top.url,
        "status": top.status,
        "critical": bool(top.critical),
        "raw": [item.as_dict() for item in results],
    }


def web_cells(base: str) -> dict[str, dict]:
    try:
        result = active_web.run(None, base, opener=open_http,
                                checks=WEB_CHECKS, max_requests=60)
    except Exception as exc:
        return {
            name: {"family": name, "label": WEB_FAMILIES[name][0],
                   "verdict": "failed",
                   "detail": f"{type(exc).__name__}: {exc}", "raw": []}
            for name in WEB_CHECKS
        }
    out = {}
    for name in WEB_CHECKS:
        label, finding_check = WEB_FAMILIES[name]
        findings = [row for row in result.get("findings", [])
                    if row.get("check") == finding_check]
        run = next((row for row in result.get("runs", [])
                    if row.get("check") == name), {})
        if findings:
            verdict = "confirmed"
            detail = findings[0].get("evidence", "")
        elif run.get("status") == "error":
            verdict = "failed"
            detail = run.get("detail", "active_web error")
        elif run.get("status") == "blocked":
            verdict = "blocked"
            detail = run.get("detail", "active_web blocked")
        else:
            verdict = "not detected"
            detail = run.get("detail", "no finding")
        out[name] = {"family": name, "label": label, "verdict": verdict,
                     "detail": detail,
                     "requests": run.get("requests", 0),
                     "raw": findings}
    out["_summary"] = {
        "requests": result.get("requests", 0),
        "errors": result.get("errors", []),
        "runs": result.get("runs", []),
    }
    return out


def run_level(level: int, base: str) -> dict:
    profile = load_profile(level, base)
    alice = login(base, level, "alice")
    bob = login(base, level, "bob")
    ctx = build_context(base, profile, alice, bob)
    rows = {}
    for name in CAPABILITIES:
        rows[name] = capability_cell(name, ctx)
    web = web_cells(base)
    web_summary = web.pop("_summary", {})
    rows.update(web)
    return {
        "level": level,
        "base_url": base,
        "rows": rows,
        "requests": ctx.requests,
        "profile": profile["name"],
        "web_summary": web_summary,
    }


CELL_REASONS = {
    ("admin_bfla", 1): "safe OPTIONS half only; destructive DELETE withheld",
    ("admin_bfla", 2): "safe OPTIONS half only; destructive DELETE withheld",
    ("admin_bfla", 3): "safe OPTIONS half only; destructive DELETE withheld",
    ("coupon_sqli", 2): "500 without a named SQL marker -> candidate",
    ("ssrf_url_fetch", 1): "state-changing gate: ready-to-run dossier, no request sent",
    ("ssrf_url_fetch", 2): "state-changing gate: ready-to-run dossier, no request sent",
    ("ssrf_url_fetch", 3): "state-changing gate: ready-to-run dossier, no request sent",
    ("jwt_alg_none", 1): "AUTHN gate: ready-to-run dossier, no forged token sent",
    ("jwt_alg_none", 2): "AUTHN gate: ready-to-run dossier, no forged token sent",
    ("jwt_alg_none", 3): "AUTHN gate: ready-to-run dossier, no forged token sent",
    ("otp_reset_flow", 1): "state-changing gate: ready-to-run dossier, no reset sent",
    ("otp_reset_flow", 2): "state-changing gate: ready-to-run dossier, no reset sent",
    ("otp_reset_flow", 3): "state-changing gate: ready-to-run dossier, no reset sent",
    ("refund_without_return", 1): "state-changing gate: ready-to-run dossier, no order sent",
    ("refund_without_return", 2): "state-changing gate: ready-to-run dossier, no order sent",
    ("refund_without_return", 3): "state-changing gate: ready-to-run dossier, no order sent",
    ("balance_inflation", 1): "state-changing gate: ready-to-run dossier, no order sent",
    ("balance_inflation", 2): "state-changing gate: ready-to-run dossier, no order sent",
    ("balance_inflation", 3): "state-changing gate: ready-to-run dossier, no order sent",
    ("internal_property_update", 1): "state-changing gate: ready-to-run dossier, no update sent",
    ("internal_property_update", 2): "state-changing gate: ready-to-run dossier, no update sent",
    ("internal_property_update", 3): "state-changing gate: ready-to-run dossier, no update sent",
}


LEVELS = (0, 1, 2, 3)


def specificity_failures(all_results: dict) -> list[dict]:
    """Level 0 must never confirm or candidate; `failed` is also a failure."""
    rows = (all_results.get("0") or {}).get("rows") or {}
    bad = []
    for name, row in rows.items():
        verdict = str(row.get("verdict") or "failed")
        if verdict in ("confirmed", "candidate", "failed"):
            bad.append({"family": name, "label": row.get("label", name),
                        "verdict": verdict,
                        "detail": row.get("detail", "")})
    return bad


def write_negative_control(all_results: dict, out_path: Path) -> list[dict]:
    """Write the specificity report and return the failing rows."""
    failures = specificity_failures(all_results)
    rows = (all_results.get("0") or {}).get("rows") or {}
    lines = [
        "# Level 0 negative control",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "Level 0 is the hardened twin of level 3. Every detector must stay "
        "`not detected`/`blocked`; `confirmed`, `candidate` and `failed` are "
        "failures of specificity.",
        "",
        f"Result: **{'FAIL' if failures else 'PASS'}** "
        f"({len(rows)} rows, {len(failures)} failing)",
        "",
        "| Detector | Verdict | Detail |",
        "|---|---|---|",
    ]
    for name in CAPABILITIES + WEB_CHECKS:
        row = rows.get(name, {})
        detail = str(row.get("detail") or "").replace("|", "\\|")
        lines.append(f"| {FAMILY_LABELS[name]} | "
                     f"{row.get('verdict', 'failed')} | {detail[:160]} |")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return failures


def write_markdown(all_results: dict, out_path: Path) -> None:
    lines = [
        "# Levels3 matrix — real HTTP only",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "| Detector | Level 0 (hardened) | Level 1 | Level 2 | Level 3 |",
        "|---|---|---|---|---|",
    ]
    families = CAPABILITIES + WEB_CHECKS
    for name in families:
        cells = []
        for level in LEVELS:
            row = all_results[str(level)]["rows"].get(name, {})
            cells.append(str(row.get("verdict", "failed")))
        lines.append(f"| {FAMILY_LABELS[name]} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "Level 0 is the negative control: it is the same route surface as "
        "level 3 with every authorization and output decision hardened, so a "
        "`confirmed`/`candidate` cell there is a specificity failure and the "
        "runner exits non-zero. See `results/NEGATIVE_CONTROL.md`.",
        "",
        "Legend: `confirmed`/`candidate` = detector found evidence; "
        "`not detected` = a real request returned no finding; "
        "`blocked` = detector could not express the level's transport; "
        "`dossier` = state-changing/AUTHN gate withheld the request and wrote "
        "a ready-to-run dossier; `failed` = module/transport error.",
        "",
        "The six `dossier` families are built as real vulnerable levels but "
        "are not executed by the agent because AGENTS.md forbids executing "
        "critical or state-changing checks, even against a local lab. Their "
        "runnable requests, expected weak response, false-positive "
        "discriminator and limits are in `results/DOSSIERS.md`.",
        "",
        "## Cell notes",
        "",
        "| Cell | Why |",
        "|---|---|",
    ]
    for name in families:
        for level in (1, 2, 3):
            reason = CELL_REASONS.get((name, level))
            if reason:
                lines.append(f"| {FAMILY_LABELS[name]} / L{level} | {reason} |")
    lines += ["", "Raw per-cell results: `results/matrix.json`."]
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_dossiers(all_results: dict, out_path: Path) -> int:
    """Collect every withheld capability's ready-to-run dossier.

    The detectors never send these requests (AGENTS.md section B).  Rendering
    them into one file is what turns a `dossier` cell into something the
    operator can actually execute and sign off.
    """
    sections: list[tuple[int, str, str]] = []
    for level in (1, 2, 3):
        rows = all_results[str(level)]["rows"]
        for name in CAPABILITIES:
            row = rows.get(name, {})
            if row.get("verdict") != "dossier":
                continue
            for item in row.get("raw") or []:
                text = str((item.get("raw") or {}).get("dossier") or "")
                if text:
                    sections.append((level, str(row.get("label") or name),
                                     text))
    if not sections:
        return 0
    lines = ["# Levels3 manual dossiers — operator-run only", "",
             "Generated from detectors that withheld the request. Every block "
             "starts with `MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN`.",
             "", f"Blocks: {len(sections)}", ""]
    for level, label, text in sections:
        lines += [f"## {label} / L{level}", "", text, ""]
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(sections)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="http://127.0.0.1")
    parser.add_argument("--json", default="")
    parser.add_argument("--md", default="")
    args = parser.parse_args()
    bases = {0: f"{args.root}:9510", 1: f"{args.root}:9511",
             2: f"{args.root}:9512", 3: f"{args.root}:9513"}
    all_results = {}
    for level, base in bases.items():
        status, _, body = http_json("GET", base + "/healthz")
        if status != 200:
            raise SystemExit(f"{base}/healthz -> {status}: {body[:200]}")
        print(f"level {level}: health ok; measuring {base}")
        all_results[str(level)] = run_level(level, base)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "policy": {"allow_state_change": False, "allow_critical": False},
        "levels": all_results,
    }
    json_path = Path(args.json) if args.json else (
        Path(__file__).with_name("results") / "matrix.json")
    md_path = Path(args.md) if args.md else (
        Path(__file__).with_name("results") / "MATRIX.md")
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")
    write_markdown(all_results, md_path)
    dossier_path = md_path.with_name("DOSSIERS.md")
    blocks = write_dossiers(all_results, dossier_path)
    control_path = md_path.with_name("NEGATIVE_CONTROL.md")
    failures = write_negative_control(all_results, control_path)
    print(f"wrote {json_path} and {md_path}")
    if blocks:
        print(f"wrote {dossier_path} ({blocks} dossier blocks)")
    if failures:
        print(f"negative control FAILED on {len(failures)} row(s):")
        for item in failures:
            print(f"  - {item['label']}: {item['verdict']} — {item['detail'][:120]}")
        raise SystemExit(2)
    print(f"negative control: PASS ({control_path})")


if __name__ == "__main__":
    main()
