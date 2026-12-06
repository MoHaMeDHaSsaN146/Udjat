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


_VERSION_TAIL = re.compile(r'^[vV]?\d')


def software_version(value: str) -> tuple[str, str | None]:
    """Split "Product/1.2.3" / "Product 1.2.3 (Ubuntu)" into name and version.

    The old fullmatch required the whole string to be the pair, so a banner
    carrying an OS suffix ("Apache/2.4.57 (Ubuntu)") or trailing punctuation
    ("nginx/1.24.0;") produced no version at all - and searchsploit was asked
    about "nginx" instead of "nginx 1.24.0". Version tokens always start with a
    digit (or a v-prefix), so a product name that merely has a second word
    ("Microsoft SQL Server") is never mistaken for one.
    """
    value = (value or '').removeprefix('server-header:').strip()
    value = re.sub(r'\s+', ' ', value)
    if not value:
        return '', None
    match = re.match(
        r'^([A-Za-z][A-Za-z0-9_.+!-]*)\s*[/: ]\s*[vV]?(\d[^\s,;)]*)', value)
    if match:
        return match.group(1), match.group(2).rstrip('.,;')
    name, _, rest = value.partition(' ')
    token = rest.split(' ', 1)[0].rstrip('.,;') if rest else ''
    if _VERSION_TAIL.match(token):
        return name.rstrip(':'), token[1:] if token[:1] in 'vV' else token
    return value.split('/', 1)[0].strip() or name, None
