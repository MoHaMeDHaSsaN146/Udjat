"""An object store that answers a listing request.

A bucket with ``ListBucket`` open to anonymous callers returns every key, which
is the difference between guessing object names and reading them.  The probe
asks for one listing page and looks for the provider-neutral markers: an S3
``ListBucketResult`` document, an Azure ``EnumerationResults`` document, or a
GCS JSON list with ``items``.  An access-denied or missing bucket is a negative,
not a finding — the point is the listing, not the bucket's existence.

GET only, two requests (the bare URL, then the list query).
"""
from __future__ import annotations

from app.capabilities.base import Context, Result, text

NAME = "bucket_listing_probe"
CATEGORY = "INFO"
MODE = "probe"

SIGNATURES = (
    ("<listbucketresult", "s3-style ListBucketResult"),
    ("<enumerationresults", "azure-style EnumerationResults"),
    ('"kind": "storage#objects"', "gcs-style object list"),
    ('"kind":"storage#objects"', "gcs-style object list"),
)


def run(ctx: Context) -> list[Result]:
    routes = ctx.profile.get("routes") or {}
    target = routes.get("bucket")
    if isinstance(target, dict):
        target = target.get("url") or target.get("path")
    if not target:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No object-store URL is available",
            "profile.routes.bucket (URL or {url}) is required: the bucket host "
            "comes from the target's own configuration, never from guessing")]
    url = ctx.url(str(target))
    separator = "&" if "?" in url else "?"
    seen: list[str] = []
    for probe_url in (url, f"{url}{separator}list-type=2"):
        response = ctx.get(probe_url)
        status = int(response.get("status") or 0)
        if status == 0:
            continue
        body = text(response)
        low = body.lower()
        seen.append(f"{probe_url.rsplit('?', 1)[-1][:18]}={status}/{len(body)}b")
        match = next(((sig, label) for sig, label in SIGNATURES if sig in low),
                     None)
        if not match:
            continue
        keys = low.count("<key>") + low.count('"name"')
        evidence = (f"{url}: status={status}, signature={match[1]}, "
                    f"keys={keys}, bytes={len(body)}")
        if keys:
            return [Result(
                NAME, CATEGORY, "confirmed",
                "The object store lists its keys to an anonymous caller",
                evidence + "; every object name is disclosed, so a guessed-key "
                "read is no longer needed",
                url=probe_url, status=status,
                raw={"keys": keys, "signature": match[1]})]
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "A listing document answered, but no keys were present",
            evidence + "; an empty bucket and a filtered listing look the same "
            "from here",
            url=probe_url, status=status)]
    if not seen:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The object store could not be reached",
            f"{url}: no response", url=url)]
    return [Result(
        NAME, CATEGORY, "negative",
        "The object store did not return a listing",
        f"{url}: " + "; ".join(seen) + "; no listing signature in either response",
        url=url)]
