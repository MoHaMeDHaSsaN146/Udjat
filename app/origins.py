"""The origin (scheme + explicit port) a project declared for its root host.

Targets do not always listen on the default port. A scan of
``http://192.168.8.51:3000`` recorded endpoints on that host, then the capture
layer rebuilt each URL as ``https://192.168.8.51:443`` and every capture failed
with URLError while the crawl itself worked (measured 2026-11-03 on Juice
Shop). The declared origin is project state (``project_meta.base_url``); URL
builders ask this module before falling back to a scheme guess.
"""

from __future__ import annotations

from urllib.parse import urlsplit


def _authority(parts) -> str:
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    return host


def base_url(project) -> str | None:
    """The declared origin, normalized, or None when the project has none."""
    try:
        from app import db, project_settings
        value = (db.get_meta(project.db_path, "base_url")
                 or project_settings.get(project, "base_url"))
    except (AttributeError, OSError, ValueError):
        return None
    if not isinstance(value, str) or not value.strip():
        return None
    parts = urlsplit(value.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return f"{parts.scheme}://{_authority(parts)}"


def host_of(origin: str) -> str | None:
    try:
        return (urlsplit(origin).hostname or "").lower() or None
    except ValueError:
        return None


def origin_for(project, host: str) -> str | None:
    """The declared origin when it belongs to ``host``, else None."""
    base = base_url(project)
    if not base:
        return None
    return base if host_of(base) == (host or "").lower() else None


def target_url(project, host: str, path: str = "/") -> str | None:
    """A URL on the project's declared origin for ``host``, or None.

    This is the single builder collectors should use for the project's root
    host. It reads ``base_url`` on every call, so changing the project's IP or
    port takes effect without a restart or a collector-specific patch.
    """
    base = origin_for(project, host)
    if not base:
        return None
    suffix = "/" + str(path or "/").lstrip("/")
    return base.rstrip("/") + suffix


def seed_urls(project, host: str, path: str = "/") -> list[str]:
    """Crawl seeds for ``host``: declared origin first, else scheme probing."""
    target = target_url(project, host, path)
    if target:
        return [target]
    suffix = "/" + str(path or "/").lstrip("/")
    return [f"https://{host}{suffix}", f"http://{host}{suffix}"]
