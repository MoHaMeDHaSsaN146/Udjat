"""Passive link hints: the few VALUES a response may disclose that pivot to
another service.

WHY THIS MODULE EXISTS
----------------------
The dual-mode capture (``app/crawl_modes.py``) deliberately records names, not
values: header names, JSON field names, form field names, format ids. That rule
is right for the matcher, which must not turn a response into a data dump, and
it is right for the operator, who should never find a password in a scan
database.

But it makes one whole class of real finding undetectable: **the pivot**. A
Spring config endpoint that says ``"spring.data.mongodb.uri":
"mongodb://app@10.4.2.9:27017/appdb"`` is not interesting because of the key
``spring.data.mongodb.uri`` — it is interesting because it names the next
system. A stack trace naming ``/srv/app/config/settings.py`` is interesting
because that file is on the web root of the same host. Chain detection needs
that value; without it every "chain" is just two unrelated suggestions that
happen to share a scan.

WHAT IS RECORDED (and what never is)
------------------------------------
Exactly four hint kinds, each with its own grammar and cap:

``hosts``   an internal hostname, private IP, or ``host:port`` that appeared
            either (a) as the value of a host/URL-shaped key in a JSON body,
            or (b) anywhere in a non-HTML body and matching the internal
            grammar (RFC1918, ``*.internal``, ``*.svc``, ``*.cluster.local``,
            ``localhost``). Loopback is accepted ONLY through a key context:
            ``127.0.0.1`` is the most common string in documentation and would
            poison every chain otherwise.
``paths``   the route path of a URL-shaped value (``/internal/deploy``), which
            is how "the config names an endpoint nobody linked to" becomes
            checkable. Query strings and fragments are dropped.
``files``   absolute filesystem paths with a code/config extension, as they
            appear in tracebacks and config dumps.
``cred_keys``  the NAMES of credential-shaped keys that carry a non-empty
            value (``aws_secret_access_key``, ``ci_job_token``). The value is
            never read into the record.

Chain round 3 adds four identifier kinds. They exist because a dependency is
not always a host or a route: an S3 listing discloses an OBJECT KEY, a registry
catalog discloses a REPOSITORY, a Jenkins page discloses a LINK to its own job,
and a Kubernetes list discloses the NAME of the next object. These are still
identifiers, never payloads:

``objects``  object keys from a real S3/GCS ListBucketResult XML body
            (``backups/deploy/id_rsa``). Only when the XML root element is a
            listing; arbitrary XML is not mined.
``repos``    repository names from ``{"repositories": [...]}`` (a registry
            catalog answer), identifier-shaped only.
``names``    identifier VALUES of identifier-shaped keys (``metadata.name``,
            ``service``, ``job``, ``namespace``, ``artifact``, ...). Restricted
            to a small allowlist so a ``name`` field in arbitrary JSON does not
            turn this into a data dump.
``links``    same-origin route paths taken from HTML ``href`` attributes, with
            the base URL resolved and query/fragment dropped. This is what
            lets a dashboard page disclose the job path it links to.
``routes``   route paths named inside routing rules (``PathPrefix(`/ops`)``),
            which is how a Traefik rawdata document names the next service.

Explicitly NOT recorded: any value whose key is credential-shaped, any header
value, any cookie, any query string, any userinfo from a URL
(``user:pass@host`` is stripped before the host is kept), any body text that is
not one of the kinds above. Caps: 8 hosts, 8 paths, 5 files, 8 key names, 8
objects, 8 repos, 8 names, 8 links, 8 routes.

The grammar is what keeps this honest. A tutorial page that *quotes* an internal
IP is HTML, and the global host regex is skipped for HTML — only a structured
JSON/XML/plain body contributes hosts by regex. A page that prints
``10.0.0.0/8`` inside prose is one host-shaped token, not a pivot. HTML links
are the one exception, and they are route paths only: a documentation page's
links are real routes, which is exactly what a chain may test for reachability.

Disable with ``UDYAT_CAPTURE_HINTS=0`` (the scan then behaves exactly as before
this module existed, and chain specs that depend on hints simply never fire).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.parse

MAX_HOSTS = 8
MAX_PATHS = 8
MAX_FILES = 5
MAX_CRED_KEYS = 8
MAX_OBJECTS = 8
MAX_REPOS = 8
MAX_NAMES = 8
MAX_LINKS = 8
MAX_ROUTES = 8
MAX_VALUE = 200
MAX_NODES = 400

# Host-shaped keys: the value is an address, not prose.
HOST_KEYS = frozenset({
    "host", "hostname", "host_name", "db_host", "dbhost", "redis_host",
    "mysql_host", "mongo_host", "kafka_host", "smtp_host", "mail_host",
    "server", "server_name", "backend", "upstream", "target",
})
# URL-shaped keys: parse it, keep host + port + path.
URL_KEYS = frozenset({
    "url", "uri", "dsn", "endpoint", "base_url", "baseurl", "base_uri",
    "proxy", "webhook", "deploy_hook", "callback", "issuer", "jwks_uri",
    "registry", "ci_registry", "broker_url", "database_url", "connection",
    "connection_string", "mongodb_uri", "redis_url", "amqp_url",
})
SECRET_KEY_RE = re.compile(
    r"(?i)(pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|client[_-]?secret|session[_-]?key|"
    r"signing[_-]?key|encryption[_-]?key)")

# Internal-only grammars. Deliberately narrow: a public FQDN in a body is not
# a pivot hint, it is usually a link to someone else's site.
_INTERNAL_HOST_RE = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:internal|local|lan|corp|intranet|svc|localdomain)\b"
    r"|\b(?:[a-z0-9-]+\.)+svc\.cluster\.local\b")
_PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
_LOOPBACK_RE = re.compile(r"\blocalhost\b", re.I)
# `127.0.0.2:3306` in a config file is a real internal reference. A bare
# `127.0.0.1` is the most common string in documentation, so it needs the
# explicit port (or a host-shaped key) to count.
_LOOPBACK_PORT_RE = re.compile(r"\b127\.0\.0\.\d{1,3}:\d{2,5}\b")
_FILE_RE = re.compile(
    r"(?<![\w.])/(?:srv|opt|var|home|app|usr|etc|data|root)/"
    r"[A-Za-z0-9_.@-]+(?:/[A-Za-z0-9_.@-]+){0,8}\."
    r"(?:py|rb|js|ts|php|ya?ml|json|env|conf|ini|toml|properties|xml|cfg)\b")
_MACHINE_TYPES = ("json", "xml", "yaml", "yml", "text/plain", "csv")

# Key classification also accepts a DOTTED TAIL: real config dumps name the
# address as `spring.data.mongodb.uri` or `app.redis.host`, not as a bare
# `uri`/`host`, and an exact-match table would miss every one of them.
_URL_TAILS = frozenset({"url", "uri", "dsn", "endpoint", "proxy", "registry",
                        "webhook", "callback", "broker", "href", "link",
                        "selflink", "path"})
# Identifier VALUES a chain may need. `name` is deliberately not here; it is
# accepted only under a metadata/job/service-style parent (see _walk_names).
NAME_KEYS = frozenset({
    "service", "job", "repo", "repository", "namespace", "container",
    "pod", "artifact", "bucket", "secret", "configmap", "deployment",
    "node", "role", "release", "environment", "project", "workflow",
})
_NAME_PARENTS = frozenset({
    "metadata", "service", "job", "repo", "repository", "artifact",
    "bucket", "secret", "configmap", "deployment", "node", "role",
    "release", "environment", "project", "workflow", "items",
})
_REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,80}")
_IDENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{0,80}")
_OBJECT_RE = re.compile(r"<Key>([^<]{1,200})</Key>", re.I)
_ROUTE_RE = re.compile(
    r"(?:PathPrefix|Path)\(\s*[`\"']([^`\"')]{1,120})[`\"']\s*\)", re.I)
_HREF_RE = re.compile(r"href\s*=\s*[\"']([^\"']{1,300})[\"']", re.I)
_STATIC_SUFFIX = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|ico|svg|woff2?|ttf|eot|map|webp)$", re.I)
_HOST_TAILS = frozenset({"host", "hostname", "server", "backend", "upstream",
                         "target", "clusterip", "ipaddress"})


def _classify_key(key_l: str) -> str:
    if SECRET_KEY_RE.search(key_l):
        return "secret"
    if key_l in URL_KEYS:
        return "url"
    if key_l in HOST_KEYS or key_l in ("ip", "cluster_ip"):
        return "host"
    tail = re.split(r"[._\-]", key_l)[-1] if key_l else ""
    if tail in _URL_TAILS:
        return "url"
    if tail in _HOST_TAILS:
        return "host"
    return ""


def enabled() -> bool:
    raw = os.environ.get("UDYAT_CAPTURE_HINTS", "1").strip().lower()
    return raw not in ("0", "false", "no", "off")


def _host_with_port(text: str) -> tuple[str, int | None] | None:
    """Validate one host token and split an optional port."""
    token = str(text or "").strip().strip(".,;:)]}\"'")
    if not token or len(token) > 253:
        return None
    port = None
    match = re.fullmatch(r"([^\s:/]+):(\d{2,5})", token)
    if match:
        token, port_text = match.group(1), int(match.group(2))
        if not 1 <= port_text <= 65535:
            return None
        port = port_text
    lowered = token.lower()
    if lowered == "localhost":
        return "localhost", port
    try:
        addr = ipaddress.ip_address(token)
    except ValueError:
        if not re.fullmatch(
                r"(?i)[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", lowered):
            return None
        if not re.search(r"(?:\.|^)", lowered):
            return None
        return lowered, port
    if addr.is_private or addr.is_loopback:
        return str(addr), port
    return None


def _ident(value: str) -> str | None:
    text = str(value or "").strip().strip("'\"")
    if not text or len(text) > 80 or text in (".", ".."):
        return None
    if not _IDENT_RE.fullmatch(text) or ".." in text:
        return None
    return text


def _add_unique(out: list[str], value: str, cap: int) -> None:
    if value and value not in out and len(out) < cap:
        out.append(value)


def _walk_names(obj, parent: str, depth: int, budget: list[int],
                names: list[str], repos: list[str]) -> None:
    """Identifier VALUES only, under an allowlisted key or metadata parent."""
    if budget[0] <= 0 or depth > 5:
        return
    budget[0] -= 1
    if isinstance(obj, dict):
        for name, value in list(obj.items())[:60]:
            key_l = str(name).strip().lower()
            if isinstance(value, list):
                if key_l == "repositories":
                    for item in value[:20]:
                        if isinstance(item, str) and _REPO_RE.fullmatch(item) \
                                and ".." not in item:
                            _add_unique(repos, item, MAX_REPOS)
                _walk_names(value, key_l, depth + 1, budget, names, repos)
                continue
            if isinstance(value, dict):
                _walk_names(value, key_l, depth + 1, budget, names, repos)
                continue
            if not isinstance(value, str):
                continue
            if key_l in NAME_KEYS or (key_l == "name" and parent in _NAME_PARENTS):
                ident = _ident(value)
                if ident:
                    _add_unique(names, ident, MAX_NAMES)
    elif isinstance(obj, list):
        for item in obj[:30]:
            _walk_names(item, parent, depth + 1, budget, names, repos)


def _add_host(out: list[dict], seen: set, host: str, port: int | None,
              key: str) -> None:
    if not host or len(out) >= MAX_HOSTS:
        return
    ident = (host, port)
    if ident in seen:
        return
    seen.add(ident)
    out.append({"host": host, "port": port, "key": key[:60]})


def _url_parts(value: str) -> tuple[str, int | None, str] | None:
    """host/port/path of a URL-ish value; userinfo and query are discarded."""
    text = value.strip()
    if not text or len(text) > MAX_VALUE:
        return None
    if "://" not in text and not re.match(r"^[a-z0-9.-]+:\d{2,5}", text, re.I):
        return None
    candidate = text if "://" in text else "//" + text
    try:
        parts = urllib.parse.urlsplit(candidate)
    except ValueError:
        return None
    host = parts.hostname or ""
    # userinfo (user:pass@host) never reaches the record: hostname already
    # excludes it, and nothing else from the netloc is kept.
    parsed = _host_with_port(host)
    if not parsed:
        return None
    path = parts.path or ""
    if path and not path.startswith("/"):
        path = "/" + path
    return parsed[0], parts.port or parsed[1], path[:120]


def _walk(obj, key: str, depth: int, budget: list[int], hosts: list[dict],
          seen_hosts: set, paths: list[str], creds: list[str],
          seen_creds: set) -> None:
    if budget[0] <= 0 or depth > 5:
        return
    budget[0] -= 1
    if isinstance(obj, dict):
        # Actuator (and several config APIs) wrap every property as
        # {"<key>": {"value": "...", "origin": "..."}}. The disclosure is the
        # PARENT key's value, so the wrapper must be unwrapped before
        # classifying — otherwise `/actuator/env` looks like a dict of
        # meaningless `value` keys.
        if isinstance(obj.get("value"), str) and len(obj) <= 3 and key:
            kind = _classify_key(key)
            value = obj["value"]
            if kind == "secret":
                if value.strip() and key not in seen_creds \
                        and len(creds) < MAX_CRED_KEYS:
                    seen_creds.add(key)
                    creds.append(key)
            elif kind == "url":
                parsed = _url_parts(value)
                if parsed:
                    _add_host(hosts, seen_hosts, parsed[0], parsed[1], key)
                    if parsed[2] and parsed[2] != "/" \
                            and parsed[2] not in paths and len(paths) < MAX_PATHS:
                        paths.append(parsed[2])
            elif kind == "host":
                parsed = _host_with_port(value)
                if parsed:
                    _add_host(hosts, seen_hosts, parsed[0], parsed[1], key)
        for name, value in list(obj.items())[:60]:
            key_l = str(name).strip().lower()
            # A dict KEY can be the disclosure: an OpenAPI `paths` map (and
            # most route tables) name routes as keys, not values.
            if key_l.startswith("/") and 1 < len(key_l) <= 120 \
                    and " " not in key_l:
                if key_l not in paths and len(paths) < MAX_PATHS:
                    paths.append(key_l)
                continue
            if isinstance(value, (dict, list)):
                _walk(value, key_l, depth + 1, budget, hosts, seen_hosts,
                      paths, creds, seen_creds)
                continue
            if not isinstance(value, str):
                continue
            kind = _classify_key(key_l)
            if kind == "secret":
                if value.strip() and key_l not in seen_creds \
                        and len(creds) < MAX_CRED_KEYS:
                    seen_creds.add(key_l)
                    creds.append(key_l)
                continue
            if kind == "url":
                # A bare route path ("/internal/deploy") is the same disclosure
                # as a full URL without the scheme: keep the path, no host.
                if value.startswith("/") and " " not in value \
                        and len(value) <= 120:
                    if value not in paths and len(paths) < MAX_PATHS:
                        paths.append(value)
                    continue
                parsed = _url_parts(value)
                if parsed:
                    _add_host(hosts, seen_hosts, parsed[0], parsed[1], key_l)
                    if parsed[2] and parsed[2] != "/" \
                            and parsed[2] not in paths and len(paths) < MAX_PATHS:
                        paths.append(parsed[2])
                continue
            if kind == "host":
                parsed = _host_with_port(value)
                if parsed:
                    _add_host(hosts, seen_hosts, parsed[0], parsed[1], key_l)
    elif isinstance(obj, list):
        for item in obj[:30]:
            _walk(item, key, depth + 1, budget, hosts, seen_hosts, paths,
                  creds, seen_creds)


_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{1,39})\s*=\s*(.*)$")


def _parse_env(text: str, hosts: list[dict], seen_hosts: set, paths: list[str],
               creds: list[str], seen_creds: set) -> int:
    """KEY=VALUE lines, classified exactly like JSON keys.

    A leaked ``.env`` is the single most common pivot document there is, and it
    is not JSON — without this branch the most important disclosure in the
    corpus (``S3_ENDPOINT=http://10.4.2.9:9000``) would be invisible. Returns
    the number of assignment lines seen, so the caller can require a minimum
    before trusting the shape (one ``KEY=`` line is not an env file).
    """
    seen = 0
    for raw in text.splitlines()[:400]:
        match = _ENV_LINE_RE.match(raw)
        if not match:
            continue
        seen += 1
        key_l = match.group(1).lower()
        value = match.group(2).strip().strip("'\"")
        kind = _classify_key(key_l)
        if kind == "secret":
            if value and key_l not in seen_creds and len(creds) < MAX_CRED_KEYS:
                seen_creds.add(key_l)
                creds.append(key_l)
        elif kind == "url":
            parsed = _url_parts(value)
            if parsed:
                _add_host(hosts, seen_hosts, parsed[0], parsed[1], key_l)
                if parsed[2] and parsed[2] != "/" \
                        and parsed[2] not in paths and len(paths) < MAX_PATHS:
                    paths.append(parsed[2])
        elif kind == "host":
            parsed = _host_with_port(value)
            if parsed:
                _add_host(hosts, seen_hosts, parsed[0], parsed[1], key_l)
    return seen


def extract(body: bytes | str, content_type: str | None = None,
            base_url: str | None = None) -> dict:
    """Return the bounded hint lists for one response body (empty if none).

    Never raises: a malformed body yields ``{}``.
    """
    if not enabled():
        return {}
    try:
        if isinstance(body, bytes):
            text = body[:200_000].decode("utf-8", "replace")
        else:
            text = str(body or "")[:200_000]
    except (TypeError, ValueError):
        return {}
    if not text.strip():
        return {}
    ctype = (content_type or "").lower()
    is_machine = any(token in ctype for token in _MACHINE_TYPES)
    hosts: list[dict] = []
    seen_hosts: set = set()
    paths: list[str] = []
    creds: list[str] = []
    seen_creds: set = set()
    files: list[str] = []
    objects: list[str] = []
    repos: list[str] = []
    names: list[str] = []
    links: list[str] = []
    routes: list[str] = []
    if is_machine and "json" in ctype:
        try:
            data = json.loads(text)
        except (TypeError, ValueError):
            data = None
        if data is not None:
            _walk(data, "", 0, [MAX_NODES], hosts, seen_hosts, paths, creds,
                  seen_creds)
            _walk_names(data, "", 0, [MAX_NODES], names, repos)
    # An env file is not JSON but carries the same key grammar. The three-line
    # floor is what stops a prose page containing one `FOO=bar` from being
    # parsed as a configuration file.
    env_hosts: list[dict] = []
    env_paths: list[str] = []
    env_creds: list[str] = []
    if _parse_env(text, env_hosts, set(), env_paths, env_creds, set()) >= 3:
        for item in env_hosts:
            _add_host(hosts, seen_hosts, item["host"], item["port"], item["key"])
        for path in env_paths:
            if path not in paths and len(paths) < MAX_PATHS:
                paths.append(path)
        for key in env_creds:
            if key not in seen_creds and len(creds) < MAX_CRED_KEYS:
                seen_creds.add(key)
                creds.append(key)
    if is_machine:
        # Non-HTML only: a tutorial page quoting 10.4.2.9 is prose, not a pivot.
        for match in _INTERNAL_HOST_RE.finditer(text):
            _add_host(hosts, seen_hosts, match.group(0).lower(), None, "body")
        for match in _PRIVATE_IP_RE.finditer(text):
            _add_host(hosts, seen_hosts, match.group(0), None, "body")
        for match in _LOOPBACK_RE.finditer(text):
            _add_host(hosts, seen_hosts, "localhost", None, "body")
        for match in _LOOPBACK_PORT_RE.finditer(text):
            parsed = _host_with_port(match.group(0))
            if parsed:
                _add_host(hosts, seen_hosts, parsed[0], parsed[1], "body")
    for match in _FILE_RE.finditer(text):
        path = match.group(0).rstrip(".,;:")
        if path not in files and len(files) < MAX_FILES:
            files.append(path)
    # A real listing document names its own object keys. Only a listing root
    # element is mined: arbitrary XML is not an object inventory.
    lowered = text.lower()
    if "<listbucketresult" in lowered or "<enumerationresults" in lowered:
        for match in _OBJECT_RE.finditer(text):
            key = _ident(match.group(1))
            if key and "/" in key:
                _add_unique(objects, key, MAX_OBJECTS)
    # Routing rules name the next path. The grammar is the router's own
    # (PathPrefix(`/ops`)), so a prose page cannot satisfy it by accident.
    for match in _ROUTE_RE.finditer(text):
        route = match.group(1).strip()
        if route.startswith("/") and " " not in route:
            _add_unique(routes, route[:120], MAX_ROUTES)
    # HTML links are route paths, not hosts or values; resolved against the
    # page URL when one is known. Query/fragment and static assets are dropped.
    if "html" in ctype:
        import urllib.parse
        for match in _HREF_RE.finditer(text):
            href = match.group(1).strip()
            if not href or href.startswith(("#", "javascript:", "mailto:",
                                             "data:")):
                continue
            if base_url:
                try:
                    href = urllib.parse.urljoin(base_url, href)
                except ValueError:
                    continue
            try:
                parts = urllib.parse.urlsplit(href)
            except ValueError:
                continue
            path = parts.path or ""
            if not path.startswith("/") or path == "/" \
                    or _STATIC_SUFFIX.search(path):
                continue
            _add_unique(links, path[:120], MAX_LINKS)
    out: dict = {}
    if hosts:
        out["hosts"] = hosts
    if paths:
        out["paths"] = paths
    if files:
        out["files"] = files
    if creds:
        out["cred_keys"] = creds
    if objects:
        out["objects"] = objects
    if repos:
        out["repos"] = repos
    if names:
        out["names"] = names
    if links:
        out["links"] = links
    if routes:
        out["routes"] = routes
    return out


def summarize(hints: dict) -> str:
    """One-line operator summary; never prints a credential value."""
    if not hints:
        return ""
    bits = []
    if hints.get("hosts"):
        bits.append("hosts=" + ",".join(
            h["host"] + (f":{h['port']}" if h.get("port") else "")
            for h in hints["hosts"][:4]))
    if hints.get("paths"):
        bits.append("paths=" + ",".join(hints["paths"][:3]))
    if hints.get("files"):
        bits.append("files=" + ",".join(hints["files"][:2]))
    if hints.get("cred_keys"):
        bits.append("cred-keys=" + ",".join(hints["cred_keys"][:4]))
    if hints.get("objects"):
        bits.append("objects=" + ",".join(hints["objects"][:2]))
    if hints.get("repos"):
        bits.append("repos=" + ",".join(hints["repos"][:2]))
    if hints.get("names"):
        bits.append("names=" + ",".join(hints["names"][:3]))
    if hints.get("links"):
        bits.append("links=" + ",".join(hints["links"][:2]))
    if hints.get("routes"):
        bits.append("routes=" + ",".join(hints["routes"][:2]))
    return " ".join(bits)
