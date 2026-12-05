"""Drive the technique runner over the local lab, card by card.

Each promoted card names a JSON fixture in ``labs/techniques/fixtures/`` with
the route it needs and the verdict the runner must reach.  A card whose lab
result differs from its fixture fails here: that is what makes ``tier: tested``
an observation instead of a claim.

    python3 labs/techniques/run_lab.py            # table, exit 1 on mismatch
    python3 labs/techniques/run_lab.py --json     # machine-readable evidence

Loopback only.  The transport here is ``urllib`` because this is a lab driver,
not ``app/techniques`` (that package is transport-free by test).
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.technique_runner import (  # noqa: E402
    ControlSpec,
    TargetContext,
    TechniqueRunner,
)
from app.techniques import load_packs  # noqa: E402
from app.techniques.target_model import query_parameter  # noqa: E402
from labs.techniques import oob_listener  # noqa: E402
from labs.techniques import server as lab_server  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@dataclass(frozen=True)
class LabResponse:
    status: int
    headers: object
    body: bytes
    url: str
    elapsed_ms: float = 0.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is evidence, not a route to follow."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetcher(timeout: float = 5.0):
    opener = urllib.request.build_opener(_NoRedirect)

    def fetch(request) -> LabResponse | None:
        body = request.body.encode("utf-8") if request.body else None
        req = urllib.request.Request(
            request.endpoint, data=body,
            headers={str(k): str(v) for k, v in (request.headers or {}).items()},
            method=str(request.method or "GET").upper())
        try:
            raw = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            raw = exc
        except (urllib.error.URLError, OSError, ValueError):
            return None
        try:
            payload = b"" if request.method == "HEAD" else raw.read()
            status = int(getattr(raw, "status", None)
                         or getattr(raw, "code", 0) or 0)
            return LabResponse(
                status=status,
                headers=getattr(raw, "headers", {}),
                body=payload or b"",
                url=str(getattr(raw, "url", request.endpoint)))
        finally:
            close = getattr(raw, "close", None)
            if callable(close):
                close()

    return fetch


class _Browser:
    """Playwright transport for ``probe.type: browser`` (lab only)."""

    def __init__(self) -> None:
        self._playwright = None
        self._browser = None

    def start(self) -> None:
        from playwright.sync_api import sync_playwright
        self._playwright = sync_playwright().start()
        self._browser = self._playwright.chromium.launch(args=["--no-sandbox"])

    def close(self) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            if self._playwright is not None:
                self._playwright.stop()

    def fetch(self, request) -> LabResponse | None:
        if not request.script:
            return None
        page = self._browser.new_page()
        try:
            page.goto(request.endpoint, wait_until="domcontentloaded",
                      timeout=5000)
            value = page.evaluate(request.script)
        except Exception:
            return None
        finally:
            page.close()
        body = json.dumps(value).encode("utf-8")
        return LabResponse(status=200,
                           headers={"Content-Type": "application/json"},
                           body=body, url=request.endpoint)


def browser_fetcher():
    """Start Chromium on first use; close it with the returned callable."""
    holder: dict[str, _Browser | None] = {"browser": None}

    def fetch(request) -> LabResponse | None:
        if holder["browser"] is None:
            browser = _Browser()
            browser.start()
            holder["browser"] = browser
        return holder["browser"].fetch(request)

    def close() -> None:
        if holder["browser"] is not None:
            holder["browser"].close()
            holder["browser"] = None

    return fetch, close


def run_all(*, fixtures: Path = FIXTURES) -> list[dict]:
    """Start the lab, run every fixture's card, stop the lab."""
    packs = load_packs(root=ROOT)
    if packs.errors:
        raise SystemExit("invalid packs: "
                         + "; ".join(f"{p}: {m}" for p, m in packs.errors))
    by_id = packs.by_id()
    lab, base = lab_server.start()
    oob, oob_base = oob_listener.start()
    browser, close_browser = browser_fetcher()
    try:
        rows: list[dict] = []
        for path in sorted(fixtures.glob("*.json")):
            spec = json.loads(path.read_text(encoding="utf-8"))
            card_id = str(spec["card"])
            pack = by_id.get(card_id)
            if pack is None:
                rows.append({"card": card_id, "expected": spec["expect"],
                             "verdict": "missing", "reason": f"no pack {card_id}",
                             "ok": False, "requests": 0})
                continue
            endpoint = base + str(spec["endpoint"])
            controls = tuple(
                ControlSpec(
                    identity=str(row["identity"]),
                    object_id=str(row["object"]),
                    expected=str(row["expected"]),
                    label=str(row.get("label") or ""),
                    method=(str(row["method"])
                            if row.get("method") else None))
                for row in (spec.get("controls") or ())
            ) or (ControlSpec(
                identity="default", object_id=endpoint,
                expected="allow", label="plain request baseline"),)
            callback = (oob_base + "/hit"
                        if spec.get("callback") else None)
            if callback:
                with oob.lock:
                    oob.hits = 0
            context = TargetContext(
                target="technique-lab",
                endpoint=endpoint,
                facts={name: True for name in pack.preconditions},
                object_ids={str(key): str(value) for key, value
                            in (spec.get("objects") or {}).items()},
                identity_headers={
                    str(name): {str(key): str(value)
                                for key, value in (headers or {}).items()}
                    for name, headers in (spec.get("identities") or {}).items()
                },
                controls=controls,
                owner_identity=spec.get("owner"),
                parameter=(str(spec["parameter"])
                           if spec.get("parameter")
                           else query_parameter(endpoint)),
                callback_url=callback,
                oob_count=(lambda: oob.hits) if callback else None,
                lab=True,
                run_id=f"lab-{card_id}",
            )
            result = TechniqueRunner(pack, context, fetcher(),
                                     browser=browser).run()
            rows.append({
                "card": card_id,
                "endpoint": str(spec["endpoint"]),
                "expected": spec["expect"],
                "verdict": result.verdict,
                "reason": result.reason,
                "requests": len(result.requests),
                "ok": result.verdict == spec["expect"],
            })
        return rows
    finally:
        close_browser()
        lab.shutdown()
        lab.server_close()
        oob.shutdown()
        oob.server_close()


def render(rows: list[dict]) -> str:
    lines = [f"{'card':<28}{'expected':<12}{'verdict':<12}{'req':>4}  ok"]
    for row in rows:
        lines.append(
            f"{row['card']:<28}{row['expected']:<12}{row['verdict']:<12}"
            f"{row['requests']:>4}  {'yes' if row['ok'] else 'NO'}")
    failed = [row["card"] for row in rows if not row["ok"]]
    lines.append("")
    lines.append(f"{len(rows)} card(s); "
                 + ("all match their fixture" if not failed
                    else f"mismatch: {', '.join(failed)}"))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the technique cards against the local lab fixtures.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    rows = run_all()
    if args.json:
        print(json.dumps({"rows": rows,
                          "ok": all(row["ok"] for row in rows)},
                         indent=2, ensure_ascii=False))
    else:
        print(render(rows))
    return 0 if all(row["ok"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
