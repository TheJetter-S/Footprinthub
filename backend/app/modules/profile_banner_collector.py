# =============================================================================
# FootprintHub — Public Profile Banner & Cover Image Collector
# =============================================================================
# Collects cover/banner URLs exposed by supported public APIs (e.g., Reddit
# banner_img, Gravatar profileBackground) with URL validation & provenance.
# =============================================================================

from typing import Any

from app.core.ssrf_guard import SSRFError, validate_url
from app.modules.identity_normalizer import utc_now_iso


def collect_profile_banners(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Extract unique public cover/banner URLs from normalized discovery records
    with source attribution and missing-banner tolerance.
    """
    banners: list[dict[str, Any]] = []
    seen_urls: set[str] = set()

    for rec in records:
        if not isinstance(rec, dict):
            continue
        url = rec.get("banner_url")
        if not isinstance(url, str):
            continue
        clean_url = url.strip()
        if not clean_url or clean_url.startswith("data:") or clean_url in seen_urls:
            continue
        try:
            validate_url(clean_url)
        except SSRFError:
            continue
        seen_urls.add(clean_url)
        banners.append(
            {
                "url": clean_url,
                "platform": rec.get("platform"),
                "username": rec.get("username"),
                "profile_url": rec.get("profile_url"),
                "source": rec.get("source"),
                "source_url": rec.get("source_url") or rec.get("profile_url"),
                "collected_at": rec.get("collected_at") or utc_now_iso(),
            }
        )

    return banners
