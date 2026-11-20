"""Start one level as a real loopback HTTP application."""
from __future__ import annotations

import argparse
from pathlib import Path

import uvicorn

from .core import create_app


def main() -> None:
    parser = argparse.ArgumentParser(description="Udjat levels3 lab")
    parser.add_argument("--level", type=int, choices=(0, 1, 2, 3), required=True)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--db", default="")
    args = parser.parse_args()
    port = args.port or {0: 9510, 1: 9511, 2: 9512, 3: 9513}[args.level]
    db = args.db or str(Path("/tmp") / f"udjat-levels3-{args.level}.db")
    app = create_app(args.level, db)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="info")


if __name__ == "__main__":
    main()
