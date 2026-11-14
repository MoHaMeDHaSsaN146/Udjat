"""Headless-browser verification layer (Playwright).

The browser is a *verifier*, never the crawler.  It receives candidates from
the recon pipeline, performs one isolated observation per probe and reports a
finding only when the run canary is observed at a named sink in every
confirmation run.  All behaviour is controlled by ``config/browser-verify.yaml``.
"""

from app.browser.config import Config, ConfigError, load_config
from app.browser.detectors import Candidate, Finding
from app.browser.guard import NetworkGuard
from app.browser.manager import BrowserManager, Observation
from app.browser.runner import Runner

__all__ = [
    "Config", "ConfigError", "load_config", "Candidate", "Finding",
    "NetworkGuard", "BrowserManager", "Observation", "Runner",
]
