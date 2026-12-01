# =============================================================================
# FootprintHub — Stage 5 Public Profile Metadata Enricher
# =============================================================================
# Reads ONLY publicly served HTML/metadata without login: og:title,
# og:description, og:image, JSON-LD, <title>. If a platform serves an authwall
# or login gate (Instagram, Facebook, LinkedIn, X), NEVER logs in, sends
# cookies, or bypasses it — preserves provider fields and sets
# link_status="requires_login" with note "Account found - details require login".
# =============================================================================

import json
import re
from typing import Any, Optional

from bs4 import BeautifulSoup

from app.core.account_discovery.base import AccountHit
from app.core.account_discovery.engine import HostTokenBucket, fetch_with_policy

LOGIN_WALL_MARKERS = (
    "accounts/login",
    "/login/",
    "authwall",
    "checkpoint/challenge",
    "sign in to continue",
    "log in to continue",
    "join linkedin",
    "you must log in",
    "see photos and videos from",
)


def parse_public_html_metadata(html_text: str) -> dict[str, Any]:
    """Extract og:title, og:description, og:image, JSON-LD, and authwall detection."""
    if not html_text:
        return {"requires_login": False}

    lower = html_text[:120_000].lower()
    soup = BeautifulSoup(html_text[:150_000], "html.parser")

    def _meta(prop: str) -> Optional[str]:
        tag = soup.find("meta", attrs={"property": prop}) or soup.find("meta", attrs={"name": prop})
        if tag and tag.get("content"):
            val = str(tag["content"]).strip()
            return val or None
        return None

    og_title = _meta("og:title") or (soup.title.get_text(strip=True) if soup.title else None)
    og_desc = _meta("og:description") or _meta("description")
    og_image = _meta("og:image")

    jsonld_names: list[str] = []
    jsonld_same_as: list[str] = []
    for script in soup.find_all("script", attrs={"type": "application/ld+json"})[:5]:
        try:
            payload = json.loads(script.string or "{}")
            items = payload if isinstance(payload, list) else [payload]
            for it in items:
                if not isinstance(it, dict):
                    continue
                if it.get("name"):
                    jsonld_names.append(str(it["name"]).strip())
                same = it.get("sameAs")
                if isinstance(same, list):
                    jsonld_same_as.extend(str(u) for u in same if u)
                elif isinstance(same, str):
                    jsonld_same_as.append(same)
        except Exception:
            continue

    wall = any(marker in lower for marker in LOGIN_WALL_MARKERS) and not (og_desc and len(og_desc) > 25)
    return {
        "requires_login": wall,
        "og_title": og_title,
        "og_description": og_desc,
        "og_image": og_image,
        "jsonld_names": jsonld_names,
        "jsonld_same_as": jsonld_same_as,
        "page_text_sample": re.sub(r"\s+", " ", soup.get_text(" ", strip=True))[:15_000],
    }


async def enrich_hit_from_public_page(
    hit: AccountHit,
    *,
    rate_bucket: Optional[HostTokenBucket] = None,
    timeout: float = 5.0,
) -> AccountHit:
    """
    Safely fetch hit.profile_url (no cookies, no login) and enrich missing
    display_name/bio/avatar_url or mark `requires_login` if gated by an authwall.
    Never overwrites existing non-empty fields or downgrades existing link_status.
    """
    if not hit.profile_url:
        return hit
    resp, status_hint, _ = await fetch_with_policy(
        hit.profile_url,
        timeout=timeout,
        max_retries=0,
        rate_limiter_bucket=rate_bucket,
    )
    if resp is None or status_hint in ("rate_limited", "unknown", "error"):
        return hit

    try:
        resp_url = str(resp.url).lower()
    except RuntimeError:
        resp_url = (hit.profile_url or "").lower()

    if resp.status_code in (401, 403, 999) or "/login" in resp_url or "authwall" in resp_url:
        hit.link_status = "requires_login" if hit.link_status != "confirmed" else "confirmed"
        hit.raw_fields.setdefault("access_note", "Account found - details require login")
        if not any("requires_login" in s for s in hit.signals):
            hit.signals.append("requires_login: Account found - details require login")
        return hit

    if resp.status_code != 200 or not resp.text:
        return hit

    meta = parse_public_html_metadata(resp.text)
    if meta.get("requires_login"):
        if hit.link_status != "confirmed":
            hit.link_status = "requires_login"
        hit.raw_fields.setdefault("access_note", "Account found - details require login")
        if not any("requires_login" in s for s in hit.signals):
            hit.signals.append("requires_login: Account found - details require login")
    if not hit.display_name:
        cand_name = (meta.get("jsonld_names") or [None])[0] or meta.get("og_title")
        if cand_name:
            hit.display_name = str(cand_name)[:120]
    if not hit.bio and meta.get("og_description"):
        hit.bio = str(meta["og_description"])[:300]
    if not hit.avatar_url and meta.get("og_image"):
        hit.avatar_url = str(meta["og_image"])
    if meta.get("jsonld_same_as"):
        hit.raw_fields.setdefault("same_as", meta["jsonld_same_as"][:10])
    return hit
