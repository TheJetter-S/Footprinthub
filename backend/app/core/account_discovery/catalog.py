# =============================================================================
# FootprintHub — Platform Catalog Loader & Coverage Calculator
# =============================================================================

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from app.config import settings

PLATFORMS_CATALOG_PATH = Path(__file__).resolve().parents[2] / "data" / "platforms.json"


def _disabled_plugin_set() -> set[str]:
    raw = settings.IDENTITY_DISABLED_PLUGINS or ""
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _has_licensed_provider_key() -> bool:
    return bool(
        settings.OSINT_INDUSTRIES_API_KEY
        or settings.EPIEOS_API_KEY
        or settings.HUNTER_IO_API_KEY
        or (settings.PEOPLE_DATA_API_KEY and settings.PEOPLE_DATA_API_URL)
    )


def _has_social_search_key() -> bool:
    return bool(
        settings.BRAVE_API_KEY
        or settings.SERPAPI_KEY
        or settings.BING_SEARCH_API_KEY
    )


def _is_entry_enabled(entry: dict[str, Any], disabled_set: set[str]) -> bool:
    pid = str(entry.get("id") or "").strip().lower()
    if not pid or pid in disabled_set:
        return False
    method = str(entry.get("method") or "").strip().lower()

    if method == "registration_check":
        if entry.get("notifies_target") is not False:
            return False
        return bool(settings.ENABLE_REGISTRATION_CHECK_PROVIDER and entry.get("enabled", False))

    if method == "licensed_provider":
        if pid == "hibp":
            return bool(settings.HIBP_API_KEY)
        if pid == "hunter_io":
            return bool(settings.HUNTER_IO_API_KEY)
        if pid == "osint_industries":
            return bool(settings.OSINT_INDUSTRIES_API_KEY)
        if pid == "epieos":
            return bool(settings.EPIEOS_API_KEY)
        if pid in ("linkedin", "facebook", "instagram", "x_twitter", "youtube", "tiktok", "pinterest", "medium"):
            return _has_licensed_provider_key() or _has_social_search_key()
        return _has_licensed_provider_key()

    if entry.get("requires_key") and pid == "github":
        # GitHub search works without key (lower quota), key boosts quota
        return bool(entry.get("enabled", True))

    return bool(entry.get("enabled", False))


@lru_cache(maxsize=2)
def _load_raw_catalog(path_str: str) -> list[dict[str, Any]]:
    path = Path(path_str)
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        return []
    return [row for row in data if isinstance(row, dict) and row.get("id")]


def load_platform_catalog(catalog_path: Optional[Path] = None) -> list[dict[str, Any]]:
    """Return catalog entries annotated with live runtime `runtime_enabled` flag."""
    path = catalog_path or PLATFORMS_CATALOG_PATH
    raw = _load_raw_catalog(str(path))
    disabled = _disabled_plugin_set()
    enriched: list[dict[str, Any]] = []
    for row in raw:
        enabled_now = _is_entry_enabled(row, disabled)
        enriched.append({**row, "runtime_enabled": enabled_now})
    return enriched


def get_platform_coverage(catalog_path: Optional[Path] = None) -> dict[str, Any]:
    """
    Return honest coverage statistics matching only actually enabled platforms:
    {total, enabled, unavailable, by_method}.
    """
    entries = load_platform_catalog(catalog_path)
    total = len(entries)
    enabled_count = sum(1 for e in entries if e["runtime_enabled"])
    unavailable_count = total - enabled_count

    by_method: dict[str, dict[str, int]] = {}
    for e in entries:
        m = str(e.get("method") or "other")
        bucket = by_method.setdefault(m, {"total": 0, "enabled": 0, "unavailable": 0})
        bucket["total"] += 1
        if e["runtime_enabled"]:
            bucket["enabled"] += 1
        else:
            bucket["unavailable"] += 1

    return {
        "total": total,
        "enabled": enabled_count,
        "unavailable": unavailable_count,
        "by_method": by_method,
    }
