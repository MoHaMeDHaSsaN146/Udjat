"""Shared paths + constants. Single place for every filesystem location."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECTS_DIR = ROOT / "projects"
PLAYBOOKS_DIR = ROOT / "playbooks"
# 16.1: machine-generated drafts live here (global, like playbooks/).
# Machine-owned: miners/extractor may overwrite; operator edits belong in
# playbooks/ via save/promote. NOT auto-created (missing dir = no drafts).
PLAYBOOKS_DRAFTS_DIR = ROOT / "playbooks_drafts"
WATCHLIST_DIR = ROOT / "watchlist"
WORDLISTS_DIR = ROOT / "wordlists"
# 17.6: runtime state that is never committed (adapter snapshots, live notes).
DATA_DIR = ROOT / "data"
# Lookup-only root: does not install tools or change PATH.
TOOLS_ROOT = Path(os.environ.get("UDJAT_TOOLS_ROOT") or Path.home() / "tools").expanduser()

for _d in (PROJECTS_DIR, PLAYBOOKS_DIR, WATCHLIST_DIR, WORDLISTS_DIR, DATA_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# Fixed OWASP WSTG taxonomy shared by findings / playbooks / report.
WSTG_CATEGORIES = [
    "INFO", "CONFIG", "IDENT", "AUTHN", "AUTHZ", "SESS",
    "INPVAL", "ERR", "CRYPST", "BUSLOGIC", "CLIENT",
]

# One unified LLM config (only used by Phase 7 ingestion + Phase 8 chat).
LLM_API_BASE = os.environ.get("LLM_API_BASE", "")
LLM_API_KEY = os.environ.get("LLM_API_KEY", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "")

DEFAULT_SUBPROCESS_TIMEOUT = 180
# Single source for the two values that used to be copied around the codebase.
HTTP_TIMEOUT = 20          # one request to a scanned host
PROVIDER_TIMEOUT = 900     # a whole external tool/provider call
CLOSE_WAIT_SECONDS = 600   # how long a capture may drain before it is cut
