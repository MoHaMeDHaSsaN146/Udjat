"""Scope parsing and redirect-safe target HTTP. Bare domains include children; =host is exact."""
from __future__ import annotations
import ipaddress
import urllib.parse
import urllib.request
from pathlib import Path

def target_host(target: str) -> str:
    value = target.strip()
    if '://' in value:
        parts = urllib.parse.urlsplit(value)
        if parts.scheme not in ('http', 'https') or parts.username or parts.password:
            raise ValueError('target must be http(s), without credentials')
        value = parts.hostname or ''
    else:
        try:
            return str(ipaddress.ip_address(value.strip('[]')))
        except ValueError:
            value = urllib.parse.urlsplit('//' + value).hostname or ''
    if not value:
        raise ValueError('empty target host')
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value.rstrip('.').encode('idna').decode('ascii').lower()

def load_scope_lines(project_dir: Path) -> list[str]:
    path = project_dir / '.scope'
    return [line.strip() for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.lstrip().startswith('#')] if path.exists() else []

def validate_lines(lines: list[str]) -> list[str]:
    for line in lines:
        if line == '*':
            continue
        value = line.removeprefix('=').removeprefix('*.')
        if '/' in value and '://' not in value:
            ipaddress.ip_network(value, strict=False)
        else:
            target_host(value)
    return list(dict.fromkeys(lines))

def write_scope(project_dir: Path, lines: list[str]) -> None:
    (project_dir / '.scope').write_text('\n'.join(validate_lines(lines)) + '\n', encoding='utf-8')

def is_in_scope(target: str, scope_lines: list[str]) -> bool:
    try:
        host = target_host(target)
    except ValueError:
        return False
    for raw in scope_lines:
        value = raw.strip()
        if value == '*':
            return True
        exact, wildcard = value.startswith('='), value.startswith('*.')
        value = value.removeprefix('=').removeprefix('*.')
        try:
            if '/' in value and '://' not in value:
                if ipaddress.ip_address(host) in ipaddress.ip_network(value, strict=False):
                    return True
                continue
            allowed = target_host(value)
            if host == allowed and not wildcard:
                return True
            try:
                ipaddress.ip_address(allowed)
            except ValueError:
                if not exact and host.endswith('.' + allowed):
                    return True
        except ValueError:
            continue
    return False

def check_or_raise(target: str, project_dir: Path) -> None:
    from app.runtime import current
    ctx = current.get()
    lines = ctx['scope'] if ctx and ctx['project'].project_dir == project_dir else load_scope_lines(project_dir)
    if not is_in_scope(target, lines):
        raise PermissionError(f'target {target!r} is NOT in scope; active request refused')

def urlopen(url, *args, **kwargs):
    """Validate the destination before the first request and each redirect.

    Optional proxy="http(s)://host:port" (no credentials) routes the request
    through a local inspection proxy (e.g. Burp) for manual review — the
    DESTINATION is still scope-checked exactly as without a proxy.
    """
    from app.runtime import current
    ctx = current.get()
    if ctx is None:
        raise PermissionError('target HTTP requires an explicit run context')
    address = url.full_url if isinstance(url, urllib.request.Request) else url
    check_or_raise(address, ctx['project'].project_dir)
    class ScopedRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            check_or_raise(newurl, ctx['project'].project_dir)
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    from app.budget_http import handlers as budget_handlers
    handlers = [ScopedRedirect(), *budget_handlers(kwargs.get("context"))]
    context = kwargs.pop('context', None)
    if context is not None:
        pass  # SSL context is supplied to the budget HTTPS handler above.
    proxy = kwargs.pop('proxy', None)
    if proxy:
        try:
            parts = urllib.parse.urlsplit(proxy)
        except ValueError as exc:
            raise ValueError(f"bad proxy URL: {exc}")
        if (parts.scheme not in ('http', 'https') or not parts.hostname
                or parts.username or parts.password):
            raise ValueError("proxy must be http(s)://host:port with no credentials")
        handlers.append(urllib.request.ProxyHandler(
            {"http": proxy, "https": proxy}))
    return urllib.request.build_opener(*handlers).open(url, *args, **kwargs)
