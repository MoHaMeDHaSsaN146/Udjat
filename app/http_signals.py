"""Bounded HTTP response signals; a denial alone never proves throttling."""
from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import math
import re


def retry_after_seconds(value: str | None, now: float | None = None) -> float | None:
    """Parse Retry-After delta-seconds or an HTTP date, rejecting invalid values."""
    if not isinstance(value, str) or len(value) > 128:
        return None
    value = value.strip()
    if not value:
        return None
    if re.fullmatch(r"[0-9]+", value):
        delay = float(value)
        return delay if math.isfinite(delay) else None
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            return None
        timestamp = datetime.now(timezone.utc).timestamp() if now is None else now
        delay = date.timestamp() - timestamp
        return max(0.0, delay) if math.isfinite(delay) else None
    except (TypeError, ValueError, OverflowError):
        return None


def otp_throttle_signal(status: int, headers: dict, body: str) -> str | None:
    """Return the evidence *kind*, never raw headers/body or their secrets.

    403 can be CSRF or auth rejection. Only independent, explicit evidence
    establishes a throttle. Other HTTP statuses retain their existing verdict
    semantics; this helper does not classify arbitrary WAF blocks.
    """
    if status == 429:
        return "http_429"
    if status != 403:
        return None
    normalized = {str(k).lower(): v for k, v in headers.items()}
    if retry_after_seconds(normalized.get("retry-after")) is not None:
        return "retry_after"
    text = body[:8000].lower()
    if re.search(r"\b(?:too many (?:requests|attempts)|"
                 r"rate[ -]limit(?:ing)? (?:exceeded|reached)|"
                 r"request limit (?:exceeded|reached))\b", text):
        return "explicit_rate_limit"
    return None
