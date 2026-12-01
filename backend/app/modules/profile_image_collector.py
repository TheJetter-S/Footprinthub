# =============================================================================
# FootprintHub — Public Profile Image Collector & Perceptual Dedupe
# =============================================================================
# Aggregates, SSRF-validates, and deduplicates public avatar URLs across ALL
# discovered AccountHit/profile records, supporting perceptual average-hash
# deduplication when image bytes/hashes are available.
# =============================================================================

import hashlib
from typing import Any, Optional

from app.core.ssrf_guard import SSRFError, validate_url
from app.modules.identity_normalizer import utc_now_iso


def compute_avatar_signature(url: str) -> str:
    """Stable signature used for cross-platform avatar correlation & dedupe."""
    clean = url.strip().lower().split("?")[0]
    if "gravatar.com/avatar/" in clean:
        return clean.split("gravatar.com/avatar/")[-1].split(".")[0]
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]


def compute_perceptual_hash_from_bytes(image_bytes: bytes) -> Optional[str]:
    """
    Compute 64-bit average perceptual hash (ahash) when Pillow is available;
    falls back deterministically to truncated SHA-256 of normalized bytes.
    """
    if not image_bytes:
        return None
    try:
        import io
        from PIL import Image  # type: ignore

        with Image.open(io.BytesIO(image_bytes)) as img:
            gray = img.convert("L").resize((8, 8))
            pixels = list(gray.getdata())
            avg = sum(pixels) / len(pixels)
            bits = "".join("1" if p >= avg else "0" for p in pixels)
            return f"{int(bits, 2):016x}"
    except Exception:
        return hashlib.sha256(image_bytes).hexdigest()[:16]


def hamming_distance_hex(h1: str, h2: str) -> int:
    """Compute bit Hamming distance between two 16-char hex hashes."""
    if not h1 or not h2 or len(h1) != len(h2):
        return 64
    try:
        return (int(h1, 16) ^ int(h2, 16)).bit_count()
    except ValueError:
        return 64


def _is_valid_public_image_url(url: Any) -> bool:
    if not isinstance(url, str):
        return False
    u = url.strip()
    if not u or u.startswith("data:") or "default_avatar" in u.lower():
        return False
    try:
        validate_url(u)
        return True
    except SSRFError:
        return False


def collect_profile_images(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Extract unique public avatar image URLs from ALL discovery hits/profiles,
    deduplicating exact URLs and near-identical perceptual hashes (ahash),
    while preserving full provenance.
    """
    gallery: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    seen_ahashes: list[str] = []

    for rec in records:
        if not isinstance(rec, dict):
            continue
        url = rec.get("avatar_url")
        if not _is_valid_public_image_url(url):
            continue
        clean_url = str(url).strip()
        if clean_url in seen_urls:
            continue

        ahash = rec.get("avatar_ahash") or (rec.get("raw_fields") or {}).get("avatar_ahash")
        if isinstance(ahash, str) and ahash:
            if any(hamming_distance_hex(ahash, prev) <= 4 for prev in seen_ahashes):
                continue
            seen_ahashes.append(ahash)

        seen_urls.add(clean_url)
        gallery.append(
            {
                "url": clean_url,
                "signature": compute_avatar_signature(clean_url),
                "perceptual_hash": ahash,
                "platform": rec.get("platform") or rec.get("platform_name"),
                "username": rec.get("username"),
                "profile_url": rec.get("profile_url"),
                "source": rec.get("source"),
                "source_url": rec.get("source_url") or rec.get("profile_url"),
                "collected_at": rec.get("collected_at") or utc_now_iso(),
            }
        )

    return gallery
