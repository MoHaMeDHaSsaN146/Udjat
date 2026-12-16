"""Process-wide TLS verification, but only for as long as one scan needs it.

``insecure_tls`` exists for expired lab certificates.  It used to be applied by
assigning ``ssl._create_default_https_context`` once and never restoring it, so
a single scan silently disabled certificate verification for every other
project in the same dashboard process (``scope.urlopen`` uses that default
context).  This module keeps the same opt-in, scoped: the original callable is
captured on entry, a refcount keeps it in place while any scan that asked for
it is running, and the last exit restores it.

Nothing here touches the network; import it only where a scan starts.
"""
from __future__ import annotations

import os
import ssl
import threading
from contextlib import contextmanager

ENV_FLAG = "UDJAT_TLS_INSECURE"
TRUE_WORDS = frozenset({"1", "true", "yes", "on"})
_lock = threading.Lock()
_depth = 0
_original = None


def truthy(value) -> bool:
    """Strict boolean: only a real True or an explicit yes-word counts.

    A hand-edited ``settings.json`` may hold the string ``"false"``; the old
    ``bool(value)`` read that as enabled and turned verification off.
    """
    if value is True:
        return True
    if isinstance(value, str):
        return value.strip().lower() in TRUE_WORDS
    if isinstance(value, int):
        return value == 1
    return False


def insecure_requested(project) -> bool:
    """The operator's per-project flag, or the one-off environment override."""
    if truthy(os.environ.get(ENV_FLAG, "")):
        return True
    if project is None:
        return False
    from app import project_settings

    return truthy(project_settings.get(project, "insecure_tls"))


@contextmanager
def insecure_default_https(enabled: bool):
    """Disable verification for this block only; restore on every exit path."""
    global _depth, _original
    if not enabled:
        yield
        return
    with _lock:
        if _depth == 0:
            _original = ssl._create_default_https_context
            ssl._create_default_https_context = ssl._create_unverified_context
        _depth += 1
    try:
        yield
    finally:
        with _lock:
            _depth -= 1
            if _depth == 0 and _original is not None:
                ssl._create_default_https_context = _original
                _original = None


__all__ = ["ENV_FLAG", "TRUE_WORDS", "truthy", "insecure_requested",
           "insecure_default_https"]
