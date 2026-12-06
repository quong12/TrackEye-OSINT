"""Creation dates hidden in platform ids, computed offline.

Discord and X/Twitter use "snowflake" ids: the top bits are milliseconds since the platform's epoch.
TikTok ids carry Unix seconds in their top 32 bits. The result is a date computed from the id, so it is a
lead (status 'lead'), never read on a page. Only formats that are publicly documented and checked against
known ids are here."""
from __future__ import annotations

import datetime as dt
from typing import Optional

EPOCH_MS = {"discord": 1420070400000, "x": 1288834974657}
FIRST = dt.datetime(2006, 1, 1, tzinfo=dt.timezone.utc)


def _ok(t: dt.datetime) -> Optional[dt.datetime]:
    now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
    return t if FIRST <= t <= now else None


def from_id(platform: str, value) -> Optional[dt.datetime]:
    """UTC creation time encoded in a Discord, X/Twitter or TikTok id, or None if it does not look valid."""
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    p = platform.lower().replace("/", " ").split()[0] if platform else ""
    if p in ("discord",):
        ms = (n >> 22) + EPOCH_MS["discord"]
    elif p in ("x", "twitter"):
        if n < 30_000_000_000_000:                       # pre-snowflake sequential ids (before Nov 2010)
            return None
        ms = (n >> 22) + EPOCH_MS["x"]
    elif p == "tiktok":
        if n < 1 << 40:
            return None
        ms = (n >> 32) * 1000
    else:
        return None
    return _ok(dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc))


def date_from_id(platform: str, value) -> Optional[str]:
    t = from_id(platform, value)
    return t.strftime("%Y-%m-%d") if t else None
