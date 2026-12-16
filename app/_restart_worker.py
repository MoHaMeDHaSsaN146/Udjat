"""One-shot restart worker: sleeps briefly, launches the new server, exits.

Started as `python -m app._restart_worker <config.json>` by app/restart.py
and deliberately never imported by the server itself — it only ever runs as
its own short-lived process. Popen (not exec) launches the new server
because os.execv on Windows does not quote argv elements, which mangles any
launch path containing spaces; Popen with a proper argument list quotes
correctly on every platform.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time


def main(argv: list[str] | None = None) -> int:
    args = sys.argv if argv is None else argv
    if len(args) < 2:
        print("usage: python -m app._restart_worker <config.json>",
              file=sys.stderr)
        return 2
    cfg_path = args[1]
    try:
        with open(cfg_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        cmd = [str(part) for part in cfg["cmd"]]
        cwd = str(cfg.get("cwd") or os.getcwd())
        delay = max(float(cfg.get("delay", 2.0)), 0.0)
        marker = str(cfg.get("marker") or "")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"restart worker: bad config {cfg_path}: {exc}", file=sys.stderr)
        return 2
    time.sleep(delay)
    print("restart worker: launching " + " ".join(cmd)
          + (f" ({marker})" if marker else ""), flush=True)
    try:
        subprocess.Popen(cmd, cwd=cwd, close_fds=True)
    except OSError as exc:
        print(f"restart worker: relaunch failed: {exc}", file=sys.stderr)
        return 1
    try:
        os.remove(cfg_path)
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
