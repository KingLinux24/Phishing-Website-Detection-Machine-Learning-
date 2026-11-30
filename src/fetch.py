"""Safe, minimal HTML downloader (static fetch only - JavaScript is never executed)."""
from __future__ import annotations

import urllib.request

from features import normalize_url

MAX_BYTES = 1_000_000


def fetch_html(url: str, timeout: float = 6.0) -> str | None:
    """Return page HTML (<=1 MB) or None on any failure."""
    req = urllib.request.Request(normalize_url(url), headers={"User-Agent": "Mozilla/5.0 (phishing-research)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw = resp.read(MAX_BYTES)
            charset = resp.headers.get_content_charset() or "utf-8"
            return raw.decode(charset, errors="replace")
    except Exception:
        return None

