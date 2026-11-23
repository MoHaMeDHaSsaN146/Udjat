"""Run both detectors against the loopback lab and print the verdict table.

Kali only::

    ~/udjat-venv/bin/python labs/cspt-alias-lab/run_detectors.py

The test suite asserts the same table; this script is the operator-readable
reproducer used for the evidence report.
"""
from __future__ import annotations

import importlib.util
import json
import urllib.request
from pathlib import Path

from app.capabilities import (client_side_path_traversal_probe as cspt,
                              static_alias_traversal_probe as alias)
from app.capabilities.base import Context

HERE = Path(__file__).resolve().parent


def _load_lab():
    spec = importlib.util.spec_from_file_location(
        "udjat_cspt_alias_lab", HERE / "lab_app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _opener(req, timeout=10):
    return urllib.request.urlopen(req, timeout=timeout)


def main() -> int:
    lab = _load_lab()
    server, base = lab.start_in_thread()
    rows = []
    try:
        for route, level in (("/l1", "exact"), ("/l2", "renamed"),
                             ("/l3", "structural"), ("/inline", "inline"),
                             ("/negative", "control")):
            context = Context(base, profile={"routes": {"cspt": route}},
                              routes=[], opener=_opener, max_requests=16)
            result = cspt.run(context)[0]
            rows.append({"class": "cspt", "case": route, "level": level,
                         "verdict": result.verdict,
                         "sink": result.raw.get("sink"),
                         "source": result.raw.get("source"),
                         "script": result.raw.get("script")})
        for prefix, level in (("/static", "l1"), ("/assets", "l2"),
                              ("/media", "l3"), ("/safe", "control")):
            routes = [{"method": "GET", "path": f"{prefix}/a.css"}]
            context = Context(base, routes=routes, opener=_opener,
                              max_requests=16)
            result = alias.run(context)[0]
            rows.append({"class": "alias", "case": prefix, "level": level,
                         "verdict": result.verdict,
                         "prefix": result.raw.get("prefix"),
                         "variant": result.raw.get("variant")})
    finally:
        server.shutdown()
        server.server_close()
    print(json.dumps({"base": base, "rows": rows}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
