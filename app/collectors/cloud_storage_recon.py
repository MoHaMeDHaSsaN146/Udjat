"""cloud_storage_recon: probe predictable bucket URLs for target-derived names.

Shapes: AWS S3 (virtual-hosted + path style), GCS, Azure Blob. Names come
from the root + subdomain labels + common mutations (-backup/-dev/-assets…).
Classification is explicit, never guessed:
- 200 with a bucket listing / object → EXPOSED (CONFIG finding, kind=bucket)
- 403 / AccessDenied → exists-but-private (INFO finding — still an asset)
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
MUTATIONS = ["", "-backup", "-backups", "-dev", "-prod", "-assets", "-static",
             "-media", "-logs", "-data", "-files", "-public", "-private",
             "-test", "-staging", "-old"]

SHAPES = [
    "https://{name}.s3.amazonaws.com/",
    "https://s3.amazonaws.com/{name}/",
    "https://{name}.s3.{region}.amazonaws.com/",
    "https://storage.googleapis.com/{name}/",
    "https://{name}.blob.core.windows.net/",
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


def bucket_urls(name: str, region: str = "us-east-1") -> list[str]:
    return [s.format(name=name, region=region) for s in SHAPES]


def classify(status: int, body: str) -> str:
    """200-listing / private / absent — explicit S3/GCS/Azure signals."""
    low = body.lower()
    if status == 200 and ("listbucketresult" in low or "<key>" in low or
                          "enumerationresults" in low):
        return "exposed"
    if status == 200 and len(body.strip()) > 0 and (
            "nosuchbucket" not in low and "nosuchkey" not in low
            and "blobnotfound" not in low):
        return "exposed" if len(body) > 200 else "absent"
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
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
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
    jobs = [(name, url) for name in names for url in bucket_urls(name)]
    probed = len(jobs)
    # Ownership honesty: a 403 proves a bucket EXISTS, not that it's ours.
    # Generic names (api-backup, test-assets, …) exist all over the cloud and
    # mean nothing — flag those only when listable. Exact target names are
    # distinctive enough to merit a manual ownership check even when closed.
    exact = {root.replace(".", "-"), root.replace(".", ""),
             root.split(".")[0]} - {""}

    def fetch(job: tuple[str, str]) -> tuple[str, str, int, str]:
        name, url = job
        code, body = _get(url)
        return name, url, code, body

    seen: set[str] = set()
    skipped_private = 0
    findings: list[Finding] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for name, url, code, body in pool.map(fetch, jobs):
            if code == -1:
                continue
            verdict = classify(code, body)
            if verdict == "absent" or url in seen:
                continue
            seen.add(url)
            if verdict == "exposed":
                findings.append(Finding(
                    hostname=root, category="CONFIG", kind="bucket",
                    value=f"exposed storage bucket {url}",
                    raw_json=json.dumps({"url": url, "status": code,
                                         "snippet": body[:300]})))
            elif name in exact:
                findings.append(Finding(
                    hostname=root, category="INFO", kind="bucket",
                    value=f"closed storage bucket {url} (exists — verify "
                          f"ownership, name matches target)",
                    raw_json=json.dumps({"url": url, "status": code})))
            else:
                skipped_private += 1
    findings.sort(key=lambda f: f.value)
    (workdir / "cloud_storage.txt").write_text(
        f"names={len(names)} probed={probed} hits={len(findings)} "
        f"skipped_private_generic={skipped_private}\n", encoding="utf-8")
    log.info("cloud_storage_recon: %d probed, %d hits (%d generic-private skipped)",
             probed, len(findings), skipped_private)
    return findings
