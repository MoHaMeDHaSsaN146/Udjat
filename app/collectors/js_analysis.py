"""js_analysis: fetch pages + same-domain JS, extract the attack-surface graph.

Populates `relationships` (calls_api | links_to | cors_allows) by pattern
matching over already-collected + freshly-fetched pages/JS — no LLM.

Hard Rule 6 respected strictly:
- Only same-root-domain URLs are ever FETCHED. Anything off-domain is
  recorded (unconfirmed host + edge) but never requested.
- Off-domain hosts enter `hosts` with status='unknown' plus an
  `external_ref` finding — flagged as unconfirmed assets, never silent.

Writes relationships + unconfirmed hosts directly (scan._persist only knows
hosts/endpoints/tech/findings). Returns findings for the rest.
"""

from __future__ import annotations

import json
import logging
import urllib.request
from pathlib import Path

from app import db
from app.collectors import _jsparse
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_PAGES = 40
MAX_JS = 15
MAX_BYTES = 300_000
REQ_TIMEOUT = 15
UA = "Mozilla/5.0 (Udjat phase4)"

# Well-known third-party SaaS/social/CDN/analytics domains. Virtually every
# site embeds a handful of these (share buttons, pixels, web fonts, JS
# CDNs) — they are not part of the target's attack surface, so recording
# them as "unconfirmed asset" findings is pure noise, not signal. Anything
# NOT in this list still gets recorded as before (Hard Rule 6 unaffected).
NOISE_DOMAINS = {
    "facebook.com", "facebook.net", "fbcdn.net", "instagram.com",
    "twitter.com", "x.com", "t.co", "linkedin.com", "licdn.com",
    "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com",
    "tiktok.com", "pinterest.com", "snapchat.com", "reddit.com",
    "google.com", "google-analytics.com", "googletagmanager.com",
    "googleapis.com", "gstatic.com", "doubleclick.net", "googlesyndication.com",
    "recaptcha.net", "gravatar.com", "wp.com", "disqus.com",
    "hotjar.com", "clarity.ms", "addthis.com", "addtoany.com",
    "sharethis.com", "vimeo.com", "cloudflare.com", "cdn-cgi",
    "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com", "bootstrapcdn.com",
    "fontawesome.com", "fonts.googleapis.com", "fonts.gstatic.com",
    "polyfill.io", "stripe.com", "paypal.com", "paypalobjects.com",
    "intercom.io", "zendesk.com", "crisp.chat", "tawk.to",
    "mailchimp.com", "hubspot.com", "segment.com", "amplitude.com",
    "sentry.io", "newrelic.com", "cloudfront.net", "akamai.net",
    "akamaihd.net", "wa.me", "whatsapp.com",
}


def _is_noise(hostname: str) -> bool:
    h = hostname.lower()
    return any(h == d or h.endswith("." + d) for d in NOISE_DOMAINS)


def _same_root(candidate: str, root: str) -> bool:
    c = candidate.lower()
    return c == root or c.endswith("." + root)


def _fetch(url: str) -> tuple[str, dict[str, str], str]:
    """Returns (final_url, lowercased headers, body head ≤ MAX_BYTES).

    Raises OSError / ValueError / TimeoutError on failure.
    """
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=REQ_TIMEOUT) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        final = resp.url
        body = resp.read(MAX_BYTES + 1)[:MAX_BYTES].decode("utf-8", "replace")
        return final, headers, body


def _base_for(host: str, cache: dict[str, str | None]) -> str | None:
    if host in cache:
        return cache[host]
    base: str | None = None
    for scheme in ("https", "http"):
        try:
            _fetch(f"{scheme}://{host}/")
            base = f"{scheme}://{host}"
            break
        except (OSError, ValueError, TimeoutError):
            continue
    cache[host] = base
    return base


def run(project: Project, workdir: Path) -> list[Finding]:
    root = project.root_target.lower()
    scan_id = db.current_scan_id(project.db_path)
    hosts = db.list_hostnames(project.db_path) or [root]
    endpoints = db.list_endpoints(project.db_path)

    findings: list[Finding] = []
    seen_edges: set[tuple[int, int | None, str]] = set()
    seen_unconfirmed: set[str] = set()
    base_cache: dict[str, str | None] = {}
    host_id_cache: dict[str, int] = {}

    def host_id(hostname: str) -> int:
        if hostname not in host_id_cache:
            # scan_id is set mid-scan; standalone runs fall back to the newest
            # scan row (documented; keeps first/last-seen honest).
            sid = scan_id
            if sid is None:
                sid = db.current_scan_id(project.db_path) or 0
            host_id_cache[hostname] = db.upsert_host(
                project.db_path, hostname, root if _same_root(hostname, root)
                else ".".join(hostname.split(".")[-2:]),
                sid, is_root=(hostname == root))
        return host_id_cache[hostname]

    def record(source_host: str, ref: _jsparse.Ref) -> None:
        target = _jsparse.host_of(ref.url)
        if not target or target == source_host:
            return  # skip self-edges — they add noise, not signal
        if not _same_root(target, root) and _is_noise(target):
            return  # known third-party SaaS/social/CDN embed — not attack surface
        sid = host_id(source_host)
        if _same_root(target, root):
            tid: int | None = host_id(target)
        else:
            tid = db.upsert_unconfirmed_host(project.db_path, target, scan_id)
            if target not in seen_unconfirmed:
                seen_unconfirmed.add(target)
                findings.append(Finding(
                    hostname=target, category="INFO", kind="external_ref",
                    value=f"{target} referenced by {source_host} (unconfirmed asset)",
                    raw_json=json.dumps({"referred_by": source_host,
                                         "evidence": ref.evidence[:300]})))
        key = (sid, tid, ref.kind)
        if key in seen_edges:
            return
        seen_edges.add(key)
        try:
            db.add_relationship(project.db_path, sid, tid, ref.kind,
                                ref.evidence[:500], scan_id)
        except (OSError, ValueError) as exc:
            log.debug("relationship insert failed: %s", exc)

    def handle_response(source_host: str, url: str, headers: dict, body: str) -> None:
        acao = headers.get("access-control-allow-origin", "")
        if acao:
            sid = host_id(source_host)
            skip_edge = False
            if acao.strip() == "*":
                tid = None
            else:
                origin_host = _jsparse.host_of(acao)
                if not origin_host:
                    tid = None
                elif _same_root(origin_host, root):
                    tid = host_id(origin_host)
                else:
                    if _is_noise(origin_host):
                        # Known tracker/social origin: the SOURCE's policy is
                        # still recorded below, but no misleading graph edge.
                        tid, skip_edge = None, True
                    else:
                        tid = db.upsert_unconfirmed_host(
                            project.db_path, origin_host, scan_id)
                        if origin_host not in seen_unconfirmed:
                            seen_unconfirmed.add(origin_host)
                            findings.append(Finding(
                                hostname=origin_host, category="INFO", kind="external_ref",
                                value=f"{origin_host} allowed by CORS on {source_host} "
                                      "(unconfirmed asset)",
                                raw_json=json.dumps({"referred_by": source_host,
                                                     "via": "cors",
                                                     "evidence": acao[:300]})))
            key = (sid, tid, "cors_allows")
            if not skip_edge and key not in seen_edges:
                seen_edges.add(key)
                try:
                    db.add_relationship(project.db_path, sid, tid, "cors_allows",
                                        f"Access-Control-Allow-Origin: {acao[:200]} "
                                        f"on {url[:200]}", scan_id)
                except (OSError, ValueError) as exc:
                    log.debug("cors relationship failed: %s", exc)
            findings.append(Finding(
                hostname=source_host, category="CONFIG", kind="cors_policy",
                value=f"CORS {acao[:120]} on {source_host}",
                raw_json=json.dumps({"url": url[:300], "acao": acao[:300]})))

    # ---- seed URLs: homepages + known endpoints (same-root only) ----
    seed_urls: list[tuple[str, str]] = []  # (serving_host, url)
    for h in hosts:
        if _same_root(h.lower(), root):
            base = _base_for(h.lower(), base_cache)
            if base:
                seed_urls.append((h.lower(), base + "/"))
    for ep in endpoints:
        if len(seed_urls) >= MAX_PAGES:
            break
        h = ep["hostname"].lower()
        if not _same_root(h, root):
            continue
        base = _base_for(h, base_cache)
        if base:
            seed_urls.append((h, base + ep["path"]))

    js_queue: list[tuple[str, str]] = []
    pages_done = 0
    for serving_host, url in seed_urls[:MAX_PAGES]:
        try:
            final, headers, body = _fetch(url)
        except (OSError, ValueError, TimeoutError) as exc:
            log.debug("js_analysis fetch failed %s: %s", url, exc)
            continue
        pages_done += 1
        ctype = headers.get("content-type", "")
        handle_response(serving_host, final, headers, body)
        if "html" not in ctype and "text" not in ctype and ctype:
            continue
        for ref in _jsparse.extract_refs(body, final, is_js=False):
            record(serving_host, ref)
            rh = _jsparse.host_of(ref.url)
            if (ref.url.lower().endswith(".js") and rh and _same_root(rh, root)
                    and len(js_queue) < MAX_JS * 3):
                js_queue.append((serving_host, ref.url))
        for secret in _jsparse.extract_secrets(body):
            findings.append(Finding(
                hostname=serving_host, category="CONFIG", kind="js_secret",
                value=f"possible {secret.label} in page {url[:120]}",
                raw_json=json.dumps({"label": secret.label,
                                     "preview": secret.preview,
                                     "url": url[:300]})))

    # ---- same-root JS files only; off-domain JS is referenced, never fetched ----
    js_done = 0
    for serving_host, js_url in js_queue:
        if js_done >= MAX_JS:
            break
        jhost = _jsparse.host_of(js_url)
        if not jhost or not _same_root(jhost, root):
            continue
        try:
            final, headers, body = _fetch(js_url)
        except (OSError, ValueError, TimeoutError) as exc:
            log.debug("js fetch failed %s: %s", js_url, exc)
            continue
        js_done += 1
        handle_response(jhost, final, headers, body)
        for ref in _jsparse.extract_refs(body, final, is_js=True):
            record(jhost, ref)
        for secret in _jsparse.extract_secrets(body):
            findings.append(Finding(
                hostname=jhost, category="CONFIG", kind="js_secret",
                value=f"possible {secret.label} in {js_url[:120]}",
                raw_json=json.dumps({"label": secret.label,
                                     "preview": secret.preview,
                                     "url": js_url[:300]})))

    (workdir / "js_analysis.txt").write_text(
        f"pages={pages_done} js_files={js_done} "
        f"edges={len(seen_edges)} unconfirmed={len(seen_unconfirmed)}\n",
        encoding="utf-8")
    log.info("js_analysis: %d pages, %d js files, %d edges, %d unconfirmed hosts, "
             "%d findings", pages_done, js_done, len(seen_edges),
             len(seen_unconfirmed), len(findings))
    return findings
