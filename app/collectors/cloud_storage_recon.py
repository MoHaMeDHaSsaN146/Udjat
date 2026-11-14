"""cloud_storage_recon: probe predictable bucket URLs for target-derived names.

Shapes: AWS S3 (virtual-hosted + path style), GCS, Azure Blob,
DigitalOcean Spaces, Linode Object Storage, Backblaze B2. The three new
providers are probed via their S3-COMPATIBLE endpoints (deliberate: same
ListBucketResult/NoSuchBucket/AccessDenied XML vocabulary as S3, so
classify() and the exact-name ownership discipline below apply unchanged —
no simplified second code path). B2's native f000.backblazeb2.com host
needs a file path, not a bucket root, so it is not probed. Regions are
pinned to each provider's most common ones; extend SHAPES freely.
Names come from the root + subdomain labels + common mutations.
Classification is explicit, never guessed:
- 200 with a bucket listing / object → EXPOSED (CONFIG finding, kind=bucket)
- 403 / AccessDenied → exists-but-private (INFO finding — still an asset,
  and ONLY when the name matches the target exactly; generic private names
  are skipped+counted, never reported — the iana lesson)
- NoSuchBucket / 404 / NXDOMAIN → nothing recorded at all
Hard-capped counts; pure GET recon.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from pathlib import Path

from app import db
from app.models import Finding, Project

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat gapfill9)"
TIMEOUT = 10
MAX_NAMES = 40
MAX_JOBS = 600  # safety rail: names x shapes must never explode a scan
MUTATIONS = ["", "-backup", "-backups", "-dev", "-prod", "-assets", "-static",
             "-media", "-logs", "-data", "-files", "-public", "-private",
             "-test", "-staging", "-old"]

# (provider, url-template). {name} only — regions pinned per shape above.
SHAPES: list[tuple[str, str]] = [
    ("s3", "https://{name}.s3.amazonaws.com/"),
    ("s3", "https://s3.amazonaws.com/{name}/"),
    ("s3", "https://{name}.s3.us-east-1.amazonaws.com/"),
    ("gcs", "https://storage.googleapis.com/{name}/"),
    ("azure", "https://{name}.blob.core.windows.net/"),
    ("do", "https://{name}.nyc3.digitaloceanspaces.com/"),
    ("do", "https://{name}.ams3.digitaloceanspaces.com/"),
    ("linode", "https://{name}.us-east-1.linodeobjects.com/"),
    ("linode", "https://{name}.eu-central-1.linodeobjects.com/"),
    ("b2", "https://{name}.s3.us-west-004.backblazeb2.com/"),
    ("b2", "https://{name}.s3.eu-central-003.backblazeb2.com/"),
]


def candidate_names(root: str, subdomains: list[str]) -> list[str]:
    """Target-derived bucket names (unit-testable, no I/O).

    Root-derived labels come first (most likely bucket owners), then
    subdomain labels, both sorted for determinism. Hard-capped.
    """
    root_labels: set[str] = set()
    sub_labels: set[str] = set()

    def add(host: str, bucket: set[str]) -> None:
        h = host.lower().rstrip(".")
        if h.endswith(".s3.amazonaws.com") or "." not in h:
            return
        bucket.add(h.split(".")[0])
        bucket.add(h.replace(".", "-"))
        bucket.add(h.replace(".", ""))

    add(root, root_labels)
    root_labels.add(root.lower().replace(".", "-"))
    for host in subdomains:
        add(host, sub_labels)
    sub_labels -= root_labels
    ordered = [l for l in sorted(root_labels) + sorted(sub_labels)
               if l and 3 <= len(l) <= 50]
    out: list[str] = []
    for mut in MUTATIONS:
        for label in ordered:
            name = (label + mut).strip("-")[:63]
            if name and name not in out:
                out.append(name)
            if len(out) >= MAX_NAMES:
                return out
    return out


def bucket_urls(name: str) -> list[tuple[str, str]]:
    """(provider, url) for one bucket name across all providers/regions."""
    return [(provider, tmpl.format(name=name)) for provider, tmpl in SHAPES]


def classify(status: int, body: str) -> str:
    """200-listing / private / absent — explicit S3/GCS/Azure signals."""
    low = body.lower()
    if status == 200 and ("listbucketresult" in low or "<key>" in low or
                          "enumerationresults" in low):
        return "exposed"
    if status == 200 and len(body.strip()) > 0 and (
            "nosuchbucket" not in low and "nosuchkey" not in low
            and "blobnotfound" not in low):
        return "absent"
    if status in (401, 403) or "accessdenied" in low or "authorization" in low:
        return "private"
    if "nosuchbucket" in low or "nosuchkey" in low or "blobnotfound" in low:
        return "absent"
    if status == 404:
        return "absent"
    return "absent"


def _get(url: str) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        from app.scope import urlopen
        with urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read(200_000).decode("utf-8", "replace")
        except (OSError, ValueError):
            return exc.code, ""
    except (OSError, ValueError, TimeoutError):
        return -1, ""


def run(project: Project, workdir: Path) -> list[Finding]:
    import concurrent.futures

    root = project.root_target.lower()
    hosts = db.list_hostnames(project.db_path) or [root]
    names = candidate_names(root, hosts)
    jobs = [(name, provider, url) for name in names
            for provider, url in bucket_urls(name)][:MAX_JOBS]
    if len(names) * len(SHAPES) > MAX_JOBS:
        log.warning("cloud_storage_recon: job list truncated to %d (names=%d shapes=%d)",
                    MAX_JOBS, len(names), len(SHAPES))
    probed = 0
    skipped_scope = 0
    # Ownership honesty: a 403 proves a bucket EXISTS, not that it's ours.
    # Generic names (api-backup, test-assets, …) exist all over the cloud and
    # mean nothing — flag those only when listable. Exact target names are
    # distinctive enough to merit a manual ownership check even when closed.
    exact = {root.replace(".", "-"), root.replace(".", ""),
             root.split(".")[0]} - {""}

    def fetch(job: tuple[str, str, str]) -> tuple[str, str, str, int, str]:
        name, provider, url = job
        from app import scope
        try:
            scope.check_or_raise(url, project.project_dir)
        except PermissionError:
            return name, provider, url, -1, ""
        code, body = _get(url)
        return name, provider, url, code, body

    seen: set[str] = set()
    skipped_private = 0
    findings: list[Finding] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        from contextvars import copy_context
        futures = [pool.submit(copy_context().run, fetch, job) for job in jobs]
        for future in futures:
            name, provider, url, code, body = future.result()
            if code == -1:
                skipped_scope += 1
                continue
            probed += 1
            verdict = classify(code, body)
            if verdict == "absent" or url in seen:
                continue
            seen.add(url)
            if verdict == "exposed":
                findings.append(Finding(
                    hostname=root, category="CONFIG", kind="bucket",
                    value=f"public storage candidate {url} (ownership unconfirmed)",
                    raw_json=json.dumps({"url": url, "provider": provider,
                                         "status": code,
                                         "snippet": body[:300]})))
            elif name in exact:
                findings.append(Finding(
                    hostname=root, category="INFO", kind="bucket",
                    value=f"closed storage bucket {url} (exists — verify "
                          f"ownership, name matches target)",
                    raw_json=json.dumps({"url": url, "provider": provider,
                                         "status": code})))
            else:
                skipped_private += 1
    findings.sort(key=lambda f: f.value)
    (workdir / "cloud_storage.txt").write_text(
        f"names={len(names)} probed={probed} hits={len(findings)} "
        f"skipped_private_generic={skipped_private} skipped_scope={skipped_scope}\n", encoding="utf-8")
    if skipped_scope:
        from app.runtime import mark_outcome
        # A single-host scope leaves every bucket candidate outside the policy;
        # that is the policy working, not lost coverage. Downgrading it keeps
        # 'partial' meaningful for real gaps.
        mark_outcome("note", f"{skipped_scope} storage candidates outside explicit scope were not probed")
    log.info("cloud_storage_recon: %d probed, %d hits (%d generic-private skipped)",
             probed, len(findings), skipped_private)
    return findings
