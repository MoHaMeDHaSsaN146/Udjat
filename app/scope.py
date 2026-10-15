"""Scope enforcement (.scope file per project).

Hard Rule 1: every ACTIVE test must match .scope first. Passive recon
(Phase 1 collectors) may run without a scope match, but still needs an
operator-supplied target — enforced by the CLI requiring --target.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path


def load_scope_lines(project_dir: Path) -> list[str]:
    scope_file = project_dir / ".scope"
    if not scope_file.exists():
        return []
    lines: list[str] = []
    for raw in scope_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


def write_scope(project_dir: Path, lines: list[str]) -> None:
    scope_file = project_dir / ".scope"
    scope_file.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _matches_cidr(target: str, cidr: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    try:
        return ipaddress.ip_address(target) in net
    except ValueError:
        return False


def is_in_scope(target: str, scope_lines: list[str]) -> bool:
    """'*' alone means everything. A domain line covers itself + subdomains."""
    t = target.strip().lower().rstrip("/")
    # strip scheme/path if operator passed a URL by accident
    if "://" in t:
        t = t.split("://", 1)[1].split("/", 1)[0]
    t = t.split(":")[0]  # drop port
    for raw in scope_lines:
        s = raw.strip().lower()
        if s == "*":
            return True
        # strip scheme/path from scope lines too
        if "://" in s:
            s = s.split("://", 1)[1].split("/", 1)[0]
        s = s.split(":")[0]
        if "/" in s and not s.startswith("/"):
            # CIDR or domain+path; CIDR handled, path lines match by prefix
            if _matches_cidr(t, s.split("/")[0]):
                return True
            continue
        if "/" in s:
            continue
        try:
            # pure IP / CIDR scope
            if _matches_cidr(t, s) or t == s:
                return True
        except Exception:
            pass
        if t == s or t.endswith("." + s):
            return True
    return False


def check_or_raise(target: str, project_dir: Path) -> None:
    """Called before any ACTIVE test. Raises + logs on scope miss."""
    lines = load_scope_lines(project_dir)
    if not is_in_scope(target, lines):
        raise PermissionError(
            f"target {target!r} is NOT in scope ({project_dir / '.scope'}). "
            f"Refusing to run active test."
        )
