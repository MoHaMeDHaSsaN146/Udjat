"""Generic capability modules and their runner.

Modules are discovered from this package, so adding one file registers it — the
new module and its regression test land in the same commit without editing a
central list. ``base`` is the shared context and is never a capability.
"""
from __future__ import annotations

import importlib
import pkgutil


def available() -> list[str]:
    import app.capabilities as package
    return sorted(
        module.name for module in pkgutil.iter_modules(package.__path__)
        if module.name != "base" and not module.name.startswith("_")
    )


def run_all(context, names=None) -> list:
    """Run the selected capability modules; return their Result objects."""
    out = []
    for name in (names or available()):
        module = importlib.import_module(f"app.capabilities.{name}")
        out.extend(module.run(context))
    return out


__all__ = ["available", "run_all"]
