# =============================================================================
# FootprintHub — Official-API Profile Enrichment & Confidence Scoring Module
# =============================================================================
# Enriches matched public usernames via official public APIs ONLY (GitHub,
# Reddit JSON, Stack Exchange API, Gravatar JSON) into a single normalized schema,
# then scores 0-100 confidence (Low/Medium/High) with transparent signals.
# =============================================================================

import asyncio
import hashlib
import re
import urllib.parse
from typing import Any, Optional

from app.config import settings
from app.core.safe_request import safe_get
from app.modules.base import BaseModule, ModuleMode, ModuleResult, ProgressCallback

STOPWORDS = {"the", "and", "for", "with", "from", "that", "this", "into", "about", "user"}


def normalize_profile_schema(
    *,
    platform: str,
    username: str,
    display_name: Optional[str] = None,
    bio: Optional[str] = None,
    avatar_url: Optional[str] = None,
    followers: Optional[int] = None,
    following: Optional[int] = None,
    posts: Optional[int] = None,
    location: Optional[str] = None,
    website: Optional[str] = None,
    joined_date: Optional[str] = None,
    last_active: Optional[str] = None,
    verified: bool = False,
    raw_fields: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Return canonical normalized profile structure consumed by frontend & exports."""
    return {
        "platform": platform,
        "username": username,
        "display_name": display_name,
        "bio": bio,
        "avatar_url": avatar_url,
        "followers": followers,
        "following": following,
        "posts": posts,
        "location": location,
        "website": website,
        "joined_date": joined_date,
        "last_active": last_active,
        "verified": bool(verified),
        "raw_fields": raw_fields or {},
    }


def _tokens(text: Optional[str]) -> set[str]:
    if not text:
        return set()
    words = re.findall(r"[a-z0-9]{3,}", text.lower())
    return {w for w in words if w not in STOPWORDS}


def _domain_of(url: Optional[str]) -> str:
    if not url:
        return ""
    u = url.strip()
    if not u.startswith(("http://", "https://")):
        u = f"https://{u}"
    parsed = urllib.parse.urlparse(u)
    return (parsed.hostname or "").lower().removeprefix("www.")


def _avatar_signature(avatar_url: Optional[str]) -> str:
    if not avatar_url:
        return ""
    clean = avatar_url.strip().lower().split("?")[0]
    if "gravatar.com/avatar/" in clean:
        return clean.split("gravatar.com/avatar/")[-1].split(".")[0]
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]


def compute_profile_confidence(
    profile: dict[str, Any],
    *,
    peer_profiles: Optional[list[dict[str, Any]]] = None,
    queried_handle: str = "",
) -> dict[str, Any]:
    """
    Score a single matched profile 0-100 using transparent identity correlation signals.
    Returns {"score": int, "level": "Low"|"Medium"|"High", "signals": list[str]}.
    """
    score = 0
    signals: list[str] = []

    uname = (profile.get("username") or "").lower()
    if queried_handle and uname == queried_handle.lower():
        score += 20
        signals.append("Exact handle match (lead only)")

    if profile.get("verified"):
        score += 10
        signals.append("Platform verified status")

    peers = [
        p for p in (peer_profiles or [])
        if p.get("platform") != profile.get("platform")
    ]

    dname = _tokens(profile.get("display_name"))
    bio_toks = _tokens(profile.get("bio"))
    av_sig = _avatar_signature(profile.get("avatar_url"))
    loc_toks = _tokens(profile.get("location"))
    web_dom = _domain_of(profile.get("website"))
    bio_lower = (profile.get("bio") or "").lower()

    matched_name = False
    matched_avatar = False
    matched_bio = False
    matched_crosslink = False
    matched_location = False
    matched_website = False

    for peer in peers:
        if not matched_name and dname and _tokens(peer.get("display_name")) & dname:
            matched_name = True
        if not matched_avatar and av_sig and av_sig == _avatar_signature(peer.get("avatar_url")):
            matched_avatar = True
        peer_bio_toks = _tokens(peer.get("bio"))
        if not matched_bio and bio_toks and peer_bio_toks:
            union = bio_toks | peer_bio_toks
            if union and (len(bio_toks & peer_bio_toks) / len(union)) >= 0.2:
                matched_bio = True
        if not matched_crosslink:
            peer_plat = (peer.get("platform") or "").lower()
            peer_user = (peer.get("username") or "").lower()
            raw_str = str(profile.get("raw_fields") or "").lower()
            if peer_user and (peer_plat in bio_lower or peer_user in bio_lower or peer_user in raw_str):
                matched_crosslink = True
        if not matched_location and loc_toks and (_tokens(peer.get("location")) & loc_toks):
            matched_location = True
        if not matched_website and web_dom and web_dom == _domain_of(peer.get("website")):
            matched_website = True

    if matched_name:
        score += 20
        signals.append("Display name corroborated across platforms")
    if matched_avatar:
        score += 20
        signals.append("Avatar signature matches another profile")
    if matched_bio:
        score += 15
        signals.append("Bio keywords overlap across platforms")
    if matched_crosslink:
        score += 15
        signals.append("Cross-linked handle or platform reference")
    if matched_location:
        score += 10
        signals.append("Location corroborated")
    if matched_website:
        score += 15
        signals.append(f"Matching website domain ({web_dom})")

    bounded = max(0, min(100, score))
    level = "High" if bounded >= 75 else "Medium" if bounded >= 40 else "Low"
    return {"score": bounded, "level": level, "signals": signals}


async def enrich_github_profile(handle: str) -> Optional[dict[str, Any]]:
    headers = {"Accept": "application/vnd.github+json"}
    if settings.GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {settings.GITHUB_TOKEN}"
    try:
        resp = await safe_get(
            f"https://api.github.com/users/{urllib.parse.quote(handle)}",
            headers=headers,
            timeout=6.0,
        )
        if resp.status_code != 200:
            return None
        d = resp.json()
        return normalize_profile_schema(
            platform="GitHub",
            username=d.get("login") or handle,
            display_name=d.get("name"),
            bio=d.get("bio"),
            avatar_url=d.get("avatar_url"),
            followers=d.get("followers"),
            following=d.get("following"),
            posts=d.get("public_repos"),
            location=d.get("location"),
            website=d.get("blog") or None,
            joined_date=d.get("created_at"),
            last_active=d.get("updated_at"),
            verified=bool(d.get("site_admin")),
            raw_fields={
                "company": d.get("company"),
                "twitter_username": d.get("twitter_username"),
                "public_gists": d.get("public_gists"),
                "html_url": d.get("html_url"),
            },
        )
    except Exception:
        return None


async def enrich_reddit_profile(handle: str) -> Optional[dict[str, Any]]:
    try:
        resp = await safe_get(
            f"https://www.reddit.com/user/{urllib.parse.quote(handle)}/about.json",
            timeout=6.0,
        )
        if resp.status_code != 200:
            return None
        d = (resp.json() or {}).get("data") or {}
        if not d.get("name"):
            return None
        sub = d.get("subreddit") or {}
        return normalize_profile_schema(
            platform="Reddit",
            username=d.get("name") or handle,
            display_name=sub.get("title") or d.get("name"),
            bio=sub.get("public_description") or None,
            avatar_url=d.get("icon_img") or d.get("snoovatar_img") or None,
            followers=sub.get("subscribers"),
            posts=d.get("total_karma"),
            joined_date=str(d.get("created_utc")) if d.get("created_utc") else None,
            verified=bool(d.get("verified") or d.get("has_verified_email")),
            raw_fields={
                "link_karma": d.get("link_karma"),
                "comment_karma": d.get("comment_karma"),
                "is_gold": d.get("is_gold"),
            },
        )
    except Exception:
        return None


async def enrich_stackexchange_profile(handle: str) -> Optional[dict[str, Any]]:
    try:
        resp = await safe_get(
            "https://api.stackexchange.com/2.3/users",
            params={"order": "desc", "sort": "reputation", "inname": handle, "site": "stackoverflow"},
            timeout=6.0,
        )
        if resp.status_code != 200:
            return None
        items = (resp.json() or {}).get("items") or []
        if not items:
            return None
        exact = next(
            (i for i in items if (i.get("display_name") or "").lower() == handle.lower()),
            items[0],
        )
        return normalize_profile_schema(
            platform="StackExchange",
            username=exact.get("display_name") or handle,
            display_name=exact.get("display_name"),
            avatar_url=exact.get("profile_image"),
            location=exact.get("location"),
            website=exact.get("website_url") or None,
            joined_date=str(exact.get("creation_date")) if exact.get("creation_date") else None,
            last_active=str(exact.get("last_access_date")) if exact.get("last_access_date") else None,
            posts=exact.get("reputation"),
            raw_fields={
                "account_id": exact.get("account_id"),
                "user_id": exact.get("user_id"),
                "badge_counts": exact.get("badge_counts"),
                "link": exact.get("link"),
            },
        )
    except Exception:
        return None


async def enrich_gravatar_profile(identifier: str) -> Optional[dict[str, Any]]:
    """Lookup public Gravatar JSON profile by email MD5 hash or Gravatar username."""
    clean = identifier.strip().lower()
    slug = hashlib.md5(clean.encode("utf-8")).hexdigest() if "@" in clean else urllib.parse.quote(clean)
    try:
        resp = await safe_get(f"https://en.gravatar.com/{slug}.json", timeout=6.0)
        if resp.status_code != 200:
            return None
        entries = (resp.json() or {}).get("entry") or []
        if not entries:
            return None
        e = entries[0]
        urls = e.get("urls") or []
        website = urls[0].get("value") if urls and isinstance(urls[0], dict) else None
        return normalize_profile_schema(
            platform="Gravatar",
            username=e.get("preferredUsername") or clean,
            display_name=e.get("displayName"),
            bio=e.get("aboutMe"),
            avatar_url=e.get("thumbnailUrl"),
            location=e.get("currentLocation"),
            website=website,
            raw_fields={
                "profileUrl": e.get("profileUrl"),
                "accounts": e.get("accounts") or [],
                "hash": e.get("hash"),
            },
        )
    except Exception:
        return None


class IdentityEnrichModule(BaseModule):
    """Enrich public profiles via official APIs and attach confidence scoring."""

    name = "identity_enrich"
    description = "Enriches identity leads from official APIs into a normalized schema"
    mode = ModuleMode.PASSIVE
    timeout = 20

    async def run(
        self,
        target: str,
        on_progress: Optional[ProgressCallback] = None,
    ) -> ModuleResult:
        handle = (target or "").strip().lstrip("@")
        if on_progress:
            on_progress(10, "Querying official public profile APIs...")

        raw_profiles = await asyncio.gather(
            enrich_github_profile(handle),
            enrich_reddit_profile(handle),
            enrich_stackexchange_profile(handle),
            enrich_gravatar_profile(handle),
            return_exceptions=True,
        )
        profiles = [p for p in raw_profiles if isinstance(p, dict)]

        scored: list[dict[str, Any]] = []
        for prof in profiles:
            conf = compute_profile_confidence(prof, peer_profiles=profiles, queried_handle=handle)
            scored.append({**prof, "confidence": conf})

        if on_progress:
            on_progress(100, f"Enriched {len(scored)} public profiles")

        return ModuleResult(
            module_name=self.name,
            mode=self.mode,
            status="success",
            data={"handle": handle, "profiles": scored},
            findings=[],
        )
