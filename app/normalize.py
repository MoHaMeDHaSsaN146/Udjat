"""Conservative endpoint identities; preserve path case, query and trailing slash."""
from __future__ import annotations
import re
from urllib.parse import urlsplit, urlunsplit

def endpoint_path(value: str) -> str:
    parts = urlsplit(value)
    path = parts.path or '/'
    def decode(match):
        char = chr(int(match.group(1), 16))
        return char if char.isascii() and (char.isalnum() or char in '-._~') else '%' + match.group(1).upper()
    path = re.sub(r'%([0-9a-fA-F]{2})', decode, path)
    return urlunsplit(('', '', path, parts.query, ''))

def software_version(value: str) -> tuple[str, str | None]:
    value = value.removeprefix('server-header:').strip()
    match = re.fullmatch(r'([A-Za-z0-9_.+-]+)[/ :]+(\d[^\s]*)', value)
    if match:
        return match.group(1), match.group(2)
    name, _, version = value.partition(' ')
    return name, version or None
