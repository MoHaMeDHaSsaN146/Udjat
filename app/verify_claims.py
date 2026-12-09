"""verify_claims: one independent re-request per recorded claim ([11]).

A collector that says "the body carries X" writes a ``claim`` block into the
finding's ``raw_json``::

    {"url": "https://host/api/status", "method": "GET", "status": 200,
     "signature": "portainer",
     "json_keys": ["Edition", "Version"],
     "header": {"name": "access-control-allow-origin", "value": "*"}}

This pass re-requests the claim ONCE, under the shared scope gate and the
shared request budget, and compares the new response with the recorded
evidence.  A mismatch appends an ``unverified`` lifecycle row.  The finding
stays: its class changes, its evidence does not disappear.

Limits:
* a status code alone is never evidence, so a status-only claim is skipped
  with a reason instead of being "confirmed";
* a transport failure is ``unverified``, not a pass (the same rule that fixed
  SSRF transport failures in checks.py);
* at most ``MAX_CLAIMS`` requests per scan.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request

from app import db, scope

log = logging.getLogger(__name__)

CLAIM_KEY = "claim"
MAX_CLAIMS = 50
TIMEOUT = 15
UA = "Mozilla/5.0 (Udjat verify-claims)"
MAX_BODY = 200_000


def claim(url: str, signature: str = "", json_keys=None,
          header: tuple[str, str] | None = None,
          status: int | None = None, method: str = "GET") -> dict:
    """Build the block a collector stores.  Only observed facts go in."""
    block: dict = {"url": str(url or "")[:1000],
                   "method": str(method or "GET").upper()[:8]}
    if status is not None:
        block["status"] = int(status)
    if signature:
        block["signature"] = str(signature)[:300]
    if json_keys:
        block["json_keys"] = [str(k)[:80] for k in json_keys][:20]
    if header:
        block["header"] = {"name": str(header[0])[:120],
                           "value": str(header[1])[:300]}
    return block


def compare_claim(block: dict, status_code: int, headers: dict,
                  body: str) -> tuple[str, str]:
    """('confirmed'|'unverified'|'skip', reason).  Pure and unit-testable."""
    if not isinstance(block, dict):
        return "skip", "claim is not an object"
    if not str(block.get("url") or "").startswith(("http://", "https://")):
        return "skip", "claim has no absolute URL"
    checks = 0
    recorded_status = block.get("status")
    if recorded_status is not None:
        try:
            if int(recorded_status) != int(status_code):
                return "unverified", (
                    f"status changed: recorded {recorded_status}, "
                    f"re-request {status_code}")
        except (TypeError, ValueError):
            return "skip", "recorded status is not a number"
    signature = str(block.get("signature") or "").strip()
    if signature:
        checks += 1
        if signature.lower() not in str(body or "").lower():
            return "unverified", f"signature {signature[:60]!r} is absent now"
    keys = block.get("json_keys") or []
    if keys:
        checks += 1
        try:
            payload = json.loads(body or "")
        except ValueError:
            return "unverified", "response is no longer JSON"
        if not isinstance(payload, dict):
            return "unverified", "response JSON is not an object"
        missing = [str(k) for k in keys if str(k) not in payload]
        if missing:
            return "unverified", f"JSON keys absent now: {', '.join(missing[:5])}"
    header = block.get("header")
    if isinstance(header, dict) and header.get("name"):
        checks += 1
        name = str(header["name"]).strip().lower()
        wanted = str(header.get("value") or "").strip().lower()
        actual = str((headers or {}).get(name) or "").strip().lower()
        if not actual:
            return "unverified", f"header {name} is absent now"
        if wanted and wanted != "*" and actual != wanted:
            return "unverified", (
                f"header {name} changed: recorded {wanted[:60]!r}, "
                f"re-request {actual[:60]!r}")
    if not checks:
        return "skip", "status-only claim is not evidence"
    return "confirmed", "recorded evidence re-observed"


def _request(block: dict) -> tuple[int, dict, str]:
    url = str(block.get("url") or "")
    method = str(block.get("method") or "GET").upper()
    if method not in ("GET", "HEAD"):
        raise ValueError(f"claim method {method} is not read-only")
    req = urllib.request.Request(url, headers={"User-Agent": UA},
                                 method=method)
    try:
        with scope.urlopen(req, timeout=TIMEOUT) as resp:
            headers = {str(k).lower(): v for k, v in resp.headers.items()}
            body = b"" if method == "HEAD" else resp.read(MAX_BODY)
            return int(resp.status), headers, body.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        headers = {str(k).lower(): v for k, v in (exc.headers or {}).items()}
        try:
            body = exc.read(MAX_BODY)
        except OSError:
            body = b""
        return int(exc.code), headers, body.decode("utf-8", "replace")


def run(project, scan_id: int, on_progress=None) -> dict:
    """Re-check every recorded claim in this scan.  Bounded, never raises."""
    summary = {"checked": 0, "confirmed": 0, "unverified": 0, "skipped": 0}
    try:
        rows = db.query_findings(project.db_path, scan_id=scan_id, limit=5000)
    except (OSError, ValueError):
        return summary
    for row in rows:
        if summary["checked"] >= MAX_CLAIMS:
            break
        try:
            payload = json.loads(row.get("raw_json") or "{}")
        except ValueError:
            continue
        block = payload.get(CLAIM_KEY) if isinstance(payload, dict) else None
        if not isinstance(block, dict):
            continue
        summary["checked"] += 1
        try:
            status_code, headers, body = _request(block)
        except PermissionError as exc:
            summary["skipped"] += 1
            log.info("verify_claims: %s skipped by the gate: %s",
                     row.get("id"), exc)
            continue
        except (OSError, ValueError, TimeoutError) as exc:
            verdict, reason = "unverified", (
                f"re-request failed at transport level: "
                f"{type(exc).__name__}")
        else:
            verdict, reason = compare_claim(block, status_code, headers, body)
        if verdict == "skip":
            summary["skipped"] += 1
            continue
        payload["verification"] = {
            "status": verdict,
            "checked_at": db.now_iso(),
            "reason": reason[:300],
        }
        try:
            db.update_finding_raw_json(project.db_path, int(row["id"]),
                                       json.dumps(payload))
            if verdict == "unverified":
                db.add_lifecycle_row(
                    project.db_path, int(row["id"]), "unverified",
                    "verify_claims", reason[:500], str(block.get("url"))[:500])
        except (OSError, ValueError) as exc:
            log.warning("verify_claims: cannot store verdict for %s: %s",
                        row.get("id"), exc)
            continue
        summary[verdict] += 1
    if summary["checked"]:
        from app.runtime import mark_outcome

        mark_outcome(
            "note",
            f"verify_claims: {summary['confirmed']} confirmed, "
            f"{summary['unverified']} unverified, {summary['skipped']} skipped "
            f"of {summary['checked']} claim(s)")
    log.info("verify_claims: %s", summary)
    return summary
