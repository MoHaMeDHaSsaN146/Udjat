"""Fetch agent-2's PAT half, classify text vs binary, write a manifest."""
from __future__ import annotations

import json
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "pat"
OUT.mkdir(parents=True, exist_ok=True)
API = ("https://api.github.com/repos/swisskyrepo/PayloadsAllTheThings/"
       "git/trees/master?recursive=1")
FOLDERS = {"Tabnabbing", "Type Juggling", "Upload Insecure Files", "Virtual Hosts",
           "Web Cache Deception", "Web Sockets", "XPATH Injection", "XS-Leak",
           "XSLT Injection", "XSS Injection", "XXE Injection", "Zip Slip"}
MAX = 400_000


def main() -> int:
    req = urllib.request.Request(API, headers={"User-Agent": "Udjat/pat-read"})
    tree = json.load(urllib.request.urlopen(req, timeout=40))["tree"]
    paths = [n["path"] for n in tree if n.get("type") == "blob"
             and "/" in n["path"] and n["path"].split("/")[0] in FOLDERS]
    rows = []
    for path in sorted(paths):
        url = ("https://raw.githubusercontent.com/swisskyrepo/"
               f"PayloadsAllTheThings/master/{urllib.parse.quote(path)}")
        try:
            with urllib.request.urlopen(
                    urllib.request.Request(url, headers={"User-Agent": "Udjat"}), timeout=30) as r:
                raw = r.read(MAX)
        except Exception as exc:
            rows.append({"path": path, "status": "unread", "error": str(exc)[:60]})
            continue
        try:
            text = raw.decode("utf-8")
            kind = "text"
        except UnicodeDecodeError:
            text, kind = "", "binary"
        heading = next((l.strip("# ").strip() for l in text.splitlines()
                        if l.strip().startswith("#")), "")
        rows.append({"path": path, "status": "read", "kind": kind,
                     "bytes": len(raw), "heading": heading[:100],
                     "lines": text.count("\n") + (1 if text else 0)})
    (ROOT / "data" / "pat-manifest.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8")
    text = sum(1 for r in rows if r.get("kind") == "text")
    print(json.dumps({"files": len(rows), "text": text,
                      "binary": len(rows) - text,
                      "unread": sum(1 for r in rows if r["status"] != "read")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
