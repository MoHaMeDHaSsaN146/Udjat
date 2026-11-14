"""Harvest every lab's fixtures into one class registry (build step, no scan).

For each source lab this collects the fixture that earned its detection:

  * labs that keep their bodies in a module table (cybergym-round3,
    cybergym-broad, cybergym-batch, error-evidence, hackbot-review) are read
    straight from that table;
  * labs whose handler builds the body inline (known-class-recall,
    exposure-library-lab, lookalike-lab, multi-vuln-pilot-lab,
    cache-csrf-hostheader-lab) are started on loopback and fetched over HTTP,
    which is the only faithful copy of what they serve.

Every candidate is then scored once IN MEMORY against the live matcher to name
the drafts it earns; candidates that earn the same top draft are the same
vulnerability class and are merged (the highest-priority source is kept). The
registry this writes is only the fixture list — the matrix run itself is a real
scan of a real server.

    python labs/matrix-all/build_fixtures.py
"""

from __future__ import annotations

import base64
import importlib.util
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402

HERE = Path(__file__).resolve().parent
LABS = ROOT / "labs"
OUT = HERE / "fixtures.json"
PORT = 80


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def load_module(name: str, path: Path, extra_syspath: bool = False):
    if extra_syspath:
        sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def b64(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return base64.b64encode(data).decode("ascii")


def header_map(raw) -> dict[str, str]:
    out = {}
    for key, value in (raw or {}).items():
        out[str(key)] = str(value)
    return out


# Real services always answer these documents with their own headers; a fixture
# that serves only the body is less realistic than the service it imitates and
# the format guard (correctly) refuses it. Kept here, in the LAB, so the guard
# stays strict and the matrix measures detection, not fixture shortcuts.
SERVICE_HEADERS = {
    "azure-blob-listing": {"x-ms-request-id": "a1b2c3d4-0000-0000-0000-000000000000",
                          "x-ms-version": "2021-12-02"},
    "gcs-listing": {"x-goog-generation": "1728000000000000",
                    "x-goog-metageneration": "1",
                    "x-goog-storage-class": "STANDARD"},
    "s3-listing": {"x-amz-request-id": "4442587FB7D0A2F9",
                   "x-amz-id-2": "a2V5LWlkLWV4YW1wbGU="},
}


def candidate(source: str, cid: str, fmt: str | None, path: str, ctype: str,
              headers, body, *, note: str = "", expect=None,
              behavioral: bool = False) -> dict:
    merged_headers = header_map(SERVICE_HEADERS.get(str(fmt or ""))) | header_map(headers)
    return {
        "source": source,
        "id": cid,
        "format": fmt,
        "path": path.split("?")[0] or "/",
        "query": ("?" + path.split("?", 1)[1]) if "?" in path else "",
        "content_type": ctype,
        "headers": merged_headers,
        "body_b64": b64(body),
        "note": note,
        # The draft the source itself says should detect this fixture. Empty
        # means the class is not matcher-decidable (a probe/behaviour class).
        "expect": list(expect or []),
        "behavioral": bool(behavioral),
    }


def port_free() -> bool:
    with socket.socket() as sock:
        return sock.connect_ex(("127.0.0.1", PORT)) != 0


def http_get(path: str, timeout: float = 5.0, host: str = "127.0.0.1"):
    url = f"http://{host}:{PORT}{path}"
    request = urllib.request.Request(url, headers={"User-Agent": "matrix-build"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers or {}), error.read()
    except OSError:
        return 0, {}, b""


def serve_and_harvest(label: str, argv: list[str], routes: list,
                      env: dict | None = None) -> dict:
    """routes: list of str or (host, path). Returns path (or tuple) -> entry."""
    """Start one lab, fetch every route, stop it. Returns path -> (status, headers, body)."""
    if not port_free():
        raise SystemExit(f"{label}: port {PORT} is busy; stop the other lab first")
    proc = None
    try:
        environ = None
        if env:
            import os
            environ = dict(os.environ)
            environ.update(env)
        proc = subprocess.Popen([sys.executable, *argv],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, env=environ)
        deadline = time.time() + 20
        while time.time() < deadline:
            status, _, _ = http_get("/")
            if status:
                break
            time.sleep(0.2)
        else:
            raise SystemExit(f"{label}: lab never answered")
        out = {}
        for route in routes:
            host, path = route if isinstance(route, tuple) else ("127.0.0.1", route)
            status, headers, body = http_get(path, host=host)
            out[route] = (status, headers, body)
        return out
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        time.sleep(0.5)


# --------------------------------------------------------------------------
# per-source harvest
# --------------------------------------------------------------------------

def from_round3() -> list[dict]:
    module = load_module("r3_scenarios", LABS / "cybergym-round3" / "scenarios.py")
    out = []
    for row in module.SCENARIOS:
        out.append(candidate("cybergym-round3", row["id"], row.get("format"),
                             row["path"], row.get("content_type", ""), {},
                             row["body"], note=row.get("category", ""),
                             expect=[row["id"]]))
        for extra in row.get("extra_paths") or []:
            out.append(candidate("cybergym-round3", row["id"], row.get("format"),
                                 extra, row.get("content_type", ""), {},
                                 row["body"], note=row.get("category", ""),
                                 expect=[row["id"]]))
    return out


def from_broad() -> list[dict]:
    """Read from the lab's own per-host route table, which keeps the response
    headers several classes are keyed on (a body-only table loses them)."""
    scenarios = load_module("broad_scenarios",
                            LABS / "cybergym-broad" / "scenarios.py")
    app = load_module("broad_lab", LABS / "cybergym-broad" / "lab_app.py")
    by_route = {row["route"]: row for row in scenarios.SCENARIOS}
    out = []
    for _host, routes in app.TABLE.items():
        for path, entry in routes.items():
            row = by_route.get(path.split("?")[0])
            if not row:
                continue
            out.append(candidate("cybergym-broad", row["id"], row.get("fmt"),
                                 path, entry.get("ctype", ""),
                                 entry.get("headers"), entry["body"],
                                 note=row.get("cls", ""),
                                 expect=[row["id"]]))
    return out


def from_batch() -> list[dict]:
    ground = load_module("batch_ground", LABS / "cybergym-batch" / "ground_truth.py")
    app = load_module("batch_lab", LABS / "cybergym-batch" / "lab_app.py")
    routes = app.ROUTES
    out = []
    for case in ground.CASES:
        entry = routes.get(case["route"])
        if not entry:
            continue
        status, headers, body = entry
        out.append(candidate("cybergym-batch", case["id"], case.get("format"),
                             case["route"], headers.get("Content-Type", ""),
                             headers, body, expect=[case["id"]]))
    return out


def from_error_evidence() -> list[dict]:
    ground = load_module("err_ground", LABS / "error-evidence-lab" / "ground_truth.py")
    app = load_module("err_lab", LABS / "error-evidence-lab" / "lab_app.py")
    out = []
    for case in ground.CASES:
        entry = app.ROUTES.get(case["route"])
        if not entry:
            continue
        status, headers, body = entry
        out.append(candidate("error-evidence-lab", case.get("playbook") or case["route"],
                             case.get("format"), case["route"],
                             headers.get("Content-Type", ""), headers, body,
                             note=case.get("kind", ""), behavioral=True))
    return out


HACKBOT_EXPECT = {
    "/static/js/app.4f2a.js.map": ["js-sourcemap-publicly-served",
                                   "sourcemap-sourcescontent-source-disclosure"],
    "/.well-known/oauth-authorization-server": ["oauth-dynamic-client-registration-open"],
    "/assets/firebase-config.json": ["firebase-client-config-disclosure"],
    "/api/login/validateOtp": ["otp-verification-hash-in-response"],
    "/.git/config": ["exposed-git-config"],
    "/team/orders": ["gitea-instance-public"],
    "/gitea/acme/orders": ["gitea-instance-public"],
}


def from_hackbot() -> list[dict]:
    app = load_module("hb_lab", LABS / "hackbot-review" / "lab_app.py")
    out = []
    # The lab also serves the documentation-copy decoys; those are not classes.
    decoy_prefixes = ("/blog/", "/tutorial/", "/docs/", "/download/")
    for path, (status, headers, body) in app.ROUTES.items():
        if path in ("/", "/robots.txt", "/__lab_id__"):
            continue
        if path.startswith(decoy_prefixes):
            continue
        out.append(candidate("hackbot-review", path, None, path,
                             headers.get("Content-Type", ""), headers, body,
                             expect=HACKBOT_EXPECT.get(path, []),
                             behavioral=path not in HACKBOT_EXPECT))
    return out


def from_recall() -> list[dict]:
    ground = load_module("recall_ground", LABS / "known-class-recall" / "ground_truth.py")
    routes = [case["route"] for case in ground.CASES]
    fetched = serve_and_harvest(
        "known-class-recall",
        [str(LABS / "known-class-recall" / "lab_app.py"), "--port", str(PORT)],
        routes)
    out = []
    by_route = {case["route"]: case for case in ground.CASES}
    for path, (status, headers, body) in fetched.items():
        case = by_route.get(path)
        if not case:
            continue
        ctype = headers.get("Content-Type", "")
        behavioral = case.get("mechanism") in ("behavior", "absence")
        out.append(candidate("known-class-recall", case["id"], None, path, ctype,
                             headers, body, note=case.get("mechanism", ""),
                             expect=[] if behavioral else [case["id"]],
                             behavioral=behavioral))
    return out


def from_exposure() -> list[dict]:
    app = load_module("exposure_app", LABS / "exposure-library-lab" / "app.py")
    ground = load_module("exposure_ground", LABS / "exposure-library-lab" / "ground_truth.py")
    routes = [path for path, _label in app.ROUTES]
    fetched = serve_and_harvest(
        "exposure-library-lab",
        [str(LABS / "exposure-library-lab" / "app.py")],
        routes, env={"LAB_PORT": str(PORT)})
    out = []
    for path, (status, headers, body) in fetched.items():
        if path in ground.NEGATIVE:
            continue
        expect = ground.EXPECTED.get(path.split("?")[0])
        drafts = list(expect[1]) if expect else []
        cid = drafts[0] if drafts else path
        out.append(candidate("exposure-library-lab", cid, None, path,
                             headers.get("Content-Type", ""), headers, body,
                             note=",".join(drafts), expect=drafts,
                             behavioral=not drafts))
    return out


LOOKALIKE_EXPECT = {
    "phpinfo": ["phpinfo-page-exposed"],
    "autoindex": ["directory-listing-exposure"],
    "git-config": ["exposed-git-config"],
    "prometheus": ["prometheus-metrics-exposed"],
    "openapi": ["opencode2-api-doc-exposure", "swagger-ui-exposed"],
    "login-wall": ["unauth-protected-endpoint"],
}


def from_lookalike() -> list[dict]:
    pairs = load_module("lookalike_pairs", LABS / "lookalike-lab" / "run_scan.py")
    routes = []
    for pair in pairs.PAIRS:
        for key in ("real", "renamed", "decoy"):
            if pair.get(key):
                routes.append(pair[key])
    fetched = serve_and_harvest(
        "lookalike-lab",
        [str(LABS / "lookalike-lab" / "app.py")],
        routes, env={"LOOKALIKE_PORT": str(PORT)})
    out = []
    for pair in pairs.PAIRS:
        real = pair.get("real")
        if not real or real not in fetched:
            continue
        status, headers, body = fetched[real]
        expect = LOOKALIKE_EXPECT.get(pair["id"], [])
        out.append(candidate("lookalike-lab", pair["id"], None, real,
                             headers.get("Content-Type", ""), headers, body,
                             note=pair.get("layer", ""), expect=expect,
                             behavioral=not expect))
    return out


def from_multi_vuln() -> list[dict]:
    """Its index page is the route list; the cases are the pilot write-up set."""
    fetched = serve_and_harvest(
        "multi-vuln-pilot-lab",
        [str(LABS / "multi-vuln-pilot-lab" / "app.py")],
        ["/"], env={"LAB_PORT": str(PORT)})
    page = fetched.get("/", (0, {}, b""))[2].decode("utf-8", "replace")
    import re
    routes = sorted(set(re.findall(r'href="(/[^"#]*)"', page)))
    more = serve_and_harvest(
        "multi-vuln-pilot-lab",
        [str(LABS / "multi-vuln-pilot-lab" / "app.py")],
        routes, env={"LAB_PORT": str(PORT)})
    out = []
    for path, (status, headers, body) in more.items():
        if status >= 400:
            continue
        out.append(candidate("multi-vuln-pilot-lab", path, None, path,
                             headers.get("Content-Type", ""), headers, body,
                             note="pilot (probe-decided)", behavioral=True))
    return out


# --------------------------------------------------------------------------
# class naming / dedupe
# --------------------------------------------------------------------------

_PLAYBOOKS: list | None = None


def playbooks() -> list:
    """Loaded once: scoring 250 fixtures must not re-read 313 YAML files."""
    global _PLAYBOOKS
    if _PLAYBOOKS is None:
        _PLAYBOOKS = list(pe.load_playbooks())
    return _PLAYBOOKS


def _score_at(fixture: dict, path: str) -> float:
    """Score of the fixture's own top draft when it is served at `path`."""
    block = {
        "status": 200,
        "content_type": fixture["content_type"],
        "formats": pe.detect_body_formats(
            base64.b64decode(fixture["body_b64"])),
        "json_keys": [],
        "forms": [],
        "params": [],
        "headers": fixture["headers"],
        "final_url": f"http://127.0.0.1{path}{fixture['query']}",
    }
    finding = {
        "id": 1, "hostname": "127.0.0.1", "kind": "endpoint",
        "value": f"127.0.0.1{path}", "endpoint_path": path,
        "category": "INFO",
        "raw_json": json.dumps({"response": {"anon": block}}),
    }
    playbook = {p.id: p for p in playbooks()}.get(fixture["top_draft"])
    if playbook is None:
        return 0.0
    return pe.match_score(playbook, finding)[0]


def signature(fixture: dict) -> tuple[str, tuple[str, ...]]:
    """The draft this fixture earns, measured in memory (build-time only)."""
    block = {
        "status": 200,
        "content_type": fixture["content_type"],
        "formats": pe.detect_body_formats(
            base64.b64decode(fixture["body_b64"])),
        "json_keys": [],
        "forms": [],
        "params": [],
        "headers": fixture["headers"],
        "final_url": f"http://127.0.0.1{fixture['path']}{fixture['query']}",
    }
    finding = {
        "id": 1, "hostname": "127.0.0.1", "kind": "endpoint",
        "value": f"127.0.0.1{fixture['path']}",
        "endpoint_path": fixture["path"],
        "category": "INFO",
        "raw_json": json.dumps({"response": {"anon": block}}),
    }
    fired = []
    for playbook in playbooks():
        score, matched = pe.match_score(playbook, finding)
        if score > 0:
            fired.append((round(score, 4), playbook.id, matched))
    fired.sort(reverse=True)
    top = fired[0][1] if fired else ""
    return top, tuple(sorted(item[1] for item in fired))


PRIORITY = ["cybergym-round3", "cybergym-broad", "cybergym-batch",
            "known-class-recall", "exposure-library-lab", "hackbot-review",
            "error-evidence-lab", "lookalike-lab", "multi-vuln-pilot-lab"]


def main() -> int:
    builders = [
        ("cybergym-round3", from_round3),
        ("cybergym-broad", from_broad),
        ("cybergym-batch", from_batch),
        ("error-evidence-lab", from_error_evidence),
        ("hackbot-review", from_hackbot),
        ("known-class-recall", from_recall),
        ("exposure-library-lab", from_exposure),
        ("lookalike-lab", from_lookalike),
        ("multi-vuln-pilot-lab", from_multi_vuln),
    ]
    candidates: list[dict] = []
    for label, builder in builders:
        try:
            rows = builder()
        except Exception as error:  # noqa: BLE001 - one lab must not kill the build
            print(f"!! {label}: {type(error).__name__}: {error}")
            continue
        print(f"{label}: {len(rows)} fixtures")
        candidates.extend(rows)

    seen_paths = set()
    for row in candidates:
        key = (row["path"], row["query"])
        row["duplicate_path"] = key in seen_paths
        seen_paths.add(key)

    for row in candidates:
        top, fired = signature(row)
        row["top_draft"] = top
        row["signature"] = list(fired)
        row["class_key"] = top or f"{row['source']}:{row['id']}"

    # The same scenario id can be served by more than one host in its own lab
    # (cybergym-broad serves /health with and without X-Backend-Server). Only
    # the evidence-bearing one is the class; the bare one is the lab's own
    # negative twin and must not become a second, permanently-missing class.
    best: dict[tuple[str, str], dict] = {}
    for row in candidates:
        key = (row["source"], row["id"])
        current = best.get(key)
        if current is None:
            best[key] = row
            continue
        new_rank = (bool(row["top_draft"]), len(row["signature"]))
        old_rank = (bool(current["top_draft"]), len(current["signature"]))
        if new_rank > old_rank:
            best[key] = row
    deduped = list(best.values())
    dropped = len(candidates) - len(deduped)
    candidates = deduped
    print(f"deduped same-scenario twins: -{dropped}")

    ids = {playbook.id for playbook in playbooks()}
    for row in candidates:
        # A lab's scenario id is occasionally not the draft id: cybergym-broad
        # writes scenario `allow-header-methods` and draft
        # `broad-allow-header-methods`. Expectation must name the DRAFT.
        fixed = []
        for name in row["expect"]:
            if name in ids:
                fixed.append(name)
            elif f"broad-{name}" in ids:
                fixed.append(f"broad-{name}")
            elif f"r3-{name}" in ids:
                fixed.append(f"r3-{name}")
            else:
                fixed.append(name)
        row["expect"] = sorted(set(fixed))

    # One representative per class: the highest-priority source wins, then the
    # shortest path (the canonical route a draft was written against).
    order = {name: index for index, name in enumerate(PRIORITY)}
    candidates.sort(key=lambda row: (order.get(row["source"], 99),
                                     len(row["path"]), row["path"]))
    # A path-named class (.env, /server-status, /phpinfo.php) is detected BY its
    # name; renaming it to an opaque token would delete the vulnerability, not
    # disguise it. Such a class is renamed in shape (same basename, other
    # directory) so the test stays a test. Content-named classes get the opaque
    # path the lookalike-lab uses.
    by_id = {playbook.id: playbook for playbook in playbooks()}
    for row in candidates:
        top = row["top_draft"]
        path_only = False
        if top in by_id:
            real = _score_at(row, row["path"])
            opaque = _score_at(row, f"/x/999/{'qzkvbn' * 4}")
            path_only = (real >= pe.SUGGEST_THRESHOLD
                         and opaque < pe.SUGGEST_THRESHOLD)
        row["path_evidence"] = bool(path_only)
        stem = row["path"].rstrip("/").rsplit("/", 1)[-1] or "root"
        # WEB-INF is not a label: a deployment descriptor moved out of
        # WEB-INF/ is a different artifact (the container only serves it from
        # inside that directory), so an "identical but renamed" fixture keeps
        # the directory and changes what precedes it. Measured: /alt/129/web.xml
        # still fired at 0.374, so the class was never a fair rename test.
        parent = row["path"].rstrip("/").rsplit("/", 2)[-2:-1]
        semantic = next((name for name in ("WEB-INF", "META-INF")
                         if name in parent), None)
        if semantic:
            row["rename_path"] = f"/alt/{{index}}/{semantic}/{stem}"
        else:
            row["rename_path"] = (f"/alt/{{index}}/{stem}" if path_only
                                  else "/x/{index}/" + "qzkvbnmrtx" * 6)

    classes: dict[str, dict] = {}
    for row in candidates:
        kept = classes.get(row["class_key"])
        if kept is None:
            classes[row["class_key"]] = row
            continue
        # The same class harvested from three labs was written for three
        # drafts; keep the winner's fixture but accept ANY of their drafts.
        merged = sorted(set(kept["expect"]) | set(row["expect"]))
        kept["expect"] = merged
        kept.setdefault("merged_expect", []).append(
            {"source": row["source"], "id": row["id"], "expect": row["expect"]})
    print(f"candidates: {len(candidates)}  classes: {len(classes)}")
    OUT.write_text(json.dumps({
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "classes": list(classes.values()),
    }, indent=1), encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
