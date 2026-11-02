"""Five measured scan rounds against demo.testfire.net on the current Kali box.

Honest measurement rules:
  * every round is a fresh scan (new scan_id => no checkpoint reuse)
  * a round's value is the findings/endpoints it reports that no earlier round
    in this run had reported
  * the loop stops early only when a complete round adds nothing new
  * a failed/timed-out round is recorded as such, never counted as progress
"""
import base64, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE = "http://192.168.8.57:8000"
PROJECT = "testfire-auth6"
TARGET = "demo.testfire.net"
START = int(os.environ.get("ROUND_START", "1"))
ROUNDS = int(os.environ.get("ROUND_END", "5"))
EARLY_STOP = os.environ.get("EARLY_STOP", "1") == "1"
ROUND_CAP = 75 * 60
OUT = Path(__file__).with_name("rounds-2026-11-02.jsonl")
LOG = Path(__file__).with_name("rounds-2026-11-02.log")

TOKEN = (Path(__file__).resolve().parents[3] / ".kali-token").read_text(encoding="utf-8").strip()
AUTH = {"Authorization": "Basic " + base64.b64encode(f"operator:{TOKEN}".encode()).decode()}

def log(msg):
    line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")

def request(path, data=None, timeout=30):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    headers = dict(AUTH)
    if body is not None:
        headers.update({"Origin": BASE, "Referer": BASE + "/projects/" + PROJECT,
                        "Content-Type": "application/x-www-form-urlencoded"})
    req = urllib.request.Request(BASE + path, data=body, headers=headers)
    return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "replace")

def get_json(path, timeout=45):
    return json.loads(request(path, timeout=timeout))

def start_scan():
    html = request(f"/projects/{PROJECT}/scan", {
        "target": TARGET, "scope_mode": "auto", "perf_profile": "balanced",
        "fuzz_mode": "off", "approved_by": "operator", "session_name": "operator",
    }, timeout=120)
    m = re.search(r"scans/(\d+)/status", html)
    if not m:
        raise RuntimeError("scan id not found in response")
    return int(m.group(1))

def finding_key(row):
    kind = str(row.get("kind") or row.get("category") or "?")
    where = (row.get("endpoint_path") or row.get("path") or row.get("url")
             or row.get("value") or row.get("title") or "")
    host = row.get("hostname") or ""
    return f"{kind}|{host}|{str(where)[:180]}"

def main():
    seen_findings, seen_endpoints = set(), set()
    history = []
    # Baseline = the last completed scan before this run, so round 1 reports
    # what it adds beyond it instead of re-counting the whole inventory.
    try:
        base_ids = [s for s in (5, 6, 7) if s < 100]
        for base_id in base_ids:
            base = get_json(f"/api/projects/{PROJECT}/scans/{base_id}/findings")
            rows = base.get("findings") or []
            seen_findings |= {finding_key(r) for r in rows}
            seen_endpoints |= {str(r.get("endpoint_path") or "").split("?")[0]
                               for r in rows if r.get("kind") == "endpoint"}
        seen_endpoints.discard("")
        log(f"baseline scans {base_ids}: {len(seen_findings)} findings, "
            f"{len(seen_endpoints)} endpoints already known")
    except Exception as exc:
        log(f"baseline unavailable ({type(exc).__name__}); counting from zero")
    for rnd in range(START, ROUNDS + 1):
        log(f"=== round {rnd}/{ROUNDS} starting ===")
        try:
            sid = start_scan()
        except urllib.error.HTTPError as exc:
            log(f"round {rnd} START FAILED http {exc.code}: {exc.read()[:300]!r}")
            break
        log(f"round {rnd} scan id {sid}")
        started = time.time()
        status, counts, last_sig = "running", {}, None
        while True:
            time.sleep(20)
            try:
                snap = get_json(f"/api/projects/{PROJECT}/scans/{sid}/status")
            except Exception as exc:
                log(f"round {rnd} poll error {type(exc).__name__}")
                continue
            scan = snap.get("scan") or {}
            status = scan.get("status") or "?"
            counts = snap.get("counts") or {}
            sig = (status, tuple(sorted(counts.items())))
            if sig != last_sig:
                log(f"round {rnd} {status} {counts}")
                last_sig = sig
            if status in ("done", "partial", "failed", "completed", "error"):
                break
            if time.time() - started > ROUND_CAP:
                status = "timeout"
                log(f"round {rnd} TIMEOUT after {ROUND_CAP}s")
                break
        duration = int(time.time() - started)
        rec = {"round": rnd, "scan_id": sid, "status": status,
               "duration_s": duration, "counts": counts,
               "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        try:
            data = get_json(f"/api/projects/{PROJECT}/scans/{sid}/findings")
        except Exception as exc:
            data = {"findings": [], "endpoints": []}
            log(f"round {rnd} findings fetch failed {type(exc).__name__}")
        frows = data.get("findings") or []
        erows = data.get("endpoints") or []
        fkeys = {finding_key(r) for r in frows}
        # The /findings payload redacts endpoint url/path/query, so endpoint
        # coverage is taken from the per-endpoint findings rows instead.
        ekeys = {str(r.get("endpoint_path") or "").split("?")[0]
                 for r in frows if r.get("kind") == "endpoint"}
        ekeys.discard("")
        new_f = sorted(fkeys - seen_findings)
        new_e = sorted(ekeys - seen_endpoints)
        seen_findings |= fkeys
        seen_endpoints |= ekeys
        rec.update({"findings_total": len(fkeys), "endpoints_total": len(ekeys),
                    "new_findings": len(new_f), "new_endpoints": len(new_e),
                    "new_finding_sample": new_f[:12], "new_endpoint_sample": new_e[:12]})
        history.append(rec)
        with OUT.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        log(f"round {rnd} {status} in {duration}s | findings {len(fkeys)} (+{len(new_f)}) "
            f"endpoints {len(ekeys)} (+{len(new_e)})")
        if status in ("failed", "error", "timeout"):
            log(f"round {rnd} did not complete; stopping rather than claiming progress")
            break
        if EARLY_STOP and not new_f and not new_e:
            log(f"converged: round {rnd} added nothing new; stopping")
            break
    log("RUN COMPLETE")
    log(json.dumps({"rounds": history}, ensure_ascii=False)[:4000])

if __name__ == "__main__":
    main()
