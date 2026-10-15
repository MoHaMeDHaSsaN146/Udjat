"""Allows `python -m app` from the repo root."""

from app.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
