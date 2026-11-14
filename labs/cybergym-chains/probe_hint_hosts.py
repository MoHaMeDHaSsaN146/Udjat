"""Does capture_hints report the host the document actually names?

Everything is read from FILES here, never from a command-line literal: this
environment was observed rewriting IP literals inside shell commands, which
made an earlier probe of this same function report a host that was not in the
input. Reading from disk removes that variable.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import capture_hints as ch  # noqa: E402

LAB = Path(__file__).resolve().parent / "lab_app.py"


def main() -> int:
    src = LAB.read_text(encoding="utf-8")
    uris = sorted(set(re.findall(r"mongodb://[^\s\"']+", src)))
    print(f"mongodb URIs found in lab_app.py: {len(uris)}")
    for uri in uris:
        print(f"\n  uri = {uri}")
        body = json.dumps({"propertySources": [{
            "name": "file:/srv/config/application.yml",
            "source": {"spring.data.mongodb.uri": uri}}]})
        hints = ch.extract(body, "application/json",
                           "http://127.0.0.1/config/application/default")
        hosts = [h.get("host") for h in hints.get("hosts") or []]
        expected = re.search(r"@([^:/]+)", uri)
        expected = expected.group(1) if expected else "?"
        print(f"    document names : {expected}")
        print(f"    hints report   : {hosts}")
        print(f"    MATCH          : {hosts == [expected]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
