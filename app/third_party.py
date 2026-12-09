"""Third-party CNAME policy (round item [7], 2026-12-09).

A host whose CNAME points at a SaaS provider is not the target's own asset.
Until the operator decides, it must receive no active tests.

The collector records such a host in ``third_party_unverified.json`` inside
the project directory.  ``scope.check_or_raise`` refuses a target request to
a recorded host unless ``.scope`` carries an explicit affirmative rule that
names it.  Nothing writes a deny rule on its own: the dashboard appends the
line only after an operator click.

Deny-first is kept: a deny rule that already matches the host wins, and the
host stays out of active tests either way.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

log = logging.getLogger(__name__)

FILE_NAME = "third_party_unverified.json"

# suffix -> provider label.  Only hosted SaaS that serves customer content.
# CDN and load-balancer suffixes (cloudfront.net, elb.amazonaws.com,
# fastly.net, akamai*.net) are deliberately absent: those usually front the
# target's OWN origin, and denying them would remove real coverage.
SAAS_SUFFIXES: dict[str, str] = {
    "zendesk.com": "Zendesk",
    "github.io": "GitHub Pages",
    "hubspot.net": "HubSpot",
    "hubspot.com": "HubSpot",
    "hs-sites.com": "HubSpot",
    "auth0.com": "Auth0",
    "readme.io": "ReadMe",
    "incident.io": "Incident.io",
    "statuspage.io": "Statuspage",
    "googlehosted.com": "Google Sites",
    "helpscout.net": "Help Scout",
    "freshdesk.com": "Freshdesk",
    "intercom.help": "Intercom",
    "sendgrid.net": "SendGrid",
    "mailgun.org": "Mailgun",
    "herokudns.com": "Heroku",
    "netlify.app": "Netlify",
    "vercel.app": "Vercel",
    "pages.dev": "Cloudflare Pages",
    "wordpress.com": "WordPress.com",
    "myshopify.com": "Shopify",
    "shopify.com": "Shopify",
    "squarespace.com": "Squarespace",
    "unbounce.com": "Unbounce",
    "pantheonsite.io": "Pantheon",
    "surge.sh": "Surge.sh",
    "bitbucket.io": "Bitbucket",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure",
    "trafficmanager.net": "Azure Traffic Manager",
    "gitbook.io": "GitBook",
    "notion.site": "Notion",
    "webflow.io": "Webflow",
    "bubbleapps.io": "Bubble",
}

_LAST_PATH: str = ""
_LAST: dict[str, dict] = {}


def provider_for(cname: str) -> str | None:
    """Provider label for a CNAME target, or None.  Pure and unit-testable."""
    name = str(cname or "").strip().lower().rstrip(".")
    if not name:
        return None
    for suffix, provider in SAAS_SUFFIXES.items():
        if name == suffix or name.endswith("." + suffix):
            return provider
    return None


def unverified_path(project_dir) -> Path:
    return Path(project_dir) / FILE_NAME


def load(project_dir) -> dict[str, dict]:
    """{host: {cname, provider, recorded_at}}.  Missing/broken file = {}."""
    global _LAST_PATH, _LAST
    path = unverified_path(project_dir)
    try:
        stamp = f"{path}:{path.stat().st_mtime_ns}"
    except OSError:
        return {}
    if stamp == _LAST_PATH:
        return _LAST
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    cleaned = {str(k).strip().lower().rstrip("."): v
               for k, v in data.items() if isinstance(v, dict)}
    _LAST_PATH, _LAST = stamp, cleaned
    return cleaned


def _save(project_dir, data: dict[str, dict]) -> None:
    global _LAST_PATH, _LAST
    path = unverified_path(project_dir)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
    tmp.replace(path)
    _LAST_PATH, _LAST = "", {}


def record(project_dir, host: str, cname: str, provider: str,
           recorded_at: str = "") -> bool:
    """Add one host.  True = newly added; False = already present."""
    key = str(host or "").strip().lower().rstrip(".")
    if not key:
        return False
    data = dict(load(project_dir))
    if key in data:
        return False
    data[key] = {"cname": str(cname or "")[:255],
                 "provider": str(provider or "")[:80],
                 "recorded_at": str(recorded_at or "")[:40]}
    try:
        _save(project_dir, data)
    except OSError as exc:
        log.warning("third_party: cannot record %s: %s", key, exc)
        return False
    return True


def remove(project_dir, host: str) -> bool:
    """Drop one host after an operator decision.  True = removed."""
    key = str(host or "").strip().lower().rstrip(".")
    data = dict(load(project_dir))
    if key not in data:
        return False
    data.pop(key, None)
    try:
        _save(project_dir, data)
    except OSError as exc:
        log.warning("third_party: cannot update %s: %s", key, exc)
        return False
    return True


def scope_state(host: str, scope_lines) -> str:
    """'allow_exact' when .scope names this host affirmatively, else 'deny'
    when a deny rule matches it, else ''."""
    from app.scope import parse_rule, validate_lines

    name = str(host or "").strip().lower().rstrip(".")
    if not name:
        return ""
    try:
        rules = [parse_rule(line) for line in validate_lines(list(scope_lines))]
    except (ValueError, UnicodeError):
        return ""
    denied = False
    for rule in rules:
        if rule.network is not None or rule.universal or rule.wildcard:
            continue
        if rule.host != name:
            continue
        if rule.deny:
            denied = True
        else:
            return "allow_exact"
    return "deny" if denied else ""


def blocks(project_dir, target: str, scope_lines) -> bool:
    """True = refuse a target request to this host.

    Fail-closed: a recorded host stays blocked until .scope names it
    affirmatively.  A host that is not recorded is never affected, so the
    check costs one small JSON read per request and changes no other rule.
    """
    from app.scope import target_host

    try:
        host = target_host(str(target or "")).lower().rstrip(".")
    except (ValueError, UnicodeError):
        return False
    if not host or host not in load(project_dir):
        return False
    return scope_state(host, scope_lines) != "allow_exact"
