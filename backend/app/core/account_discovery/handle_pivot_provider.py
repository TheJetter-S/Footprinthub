# =============================================================================
# FootprintHub — Stage 4 Handle Pivot & Cross-Platform Correlation Provider
# =============================================================================
# Gated behind verified ownership AND ENABLE_DEEP_SOCIAL_ENRICHMENT=true.
# Uses WhatsMyName + random-handle FP control across prioritized social sites,
# fetches public page metadata safely, scores cross-platform correlation
# (name_match, avatar_match, email_on_page, bidirectional_link), and tags
# hits < 40 confidence cleanly for optional UI hiding.
# =============================================================================

import asyncio
import re
from typing import Any, Optional

from app.config import settings
from app.core.account_discovery.base import (
    AccountHit,
    DiscoveryContext,
    EmailAccountProvider,
    PlatformCheckOutcome,
    utc_now_iso,
)
from app.core.account_discovery.engine import HostTokenBucket, fetch_with_policy
from app.core.account_discovery.public_enrichment import enrich_hit_from_public_page, parse_public_html_metadata

_MAJOR_SOCIAL_SITES = {
    "instagram", "facebook", "x", "twitter", "linkedin", "github", "github (user)",
    "youtube", "youtube user", "youtube channel", "tiktok", "reddit", "pinterest",
    "snapchat", "telegram", "discord", "medium", "dev.to", "keybase", "twitch",
    "steam", "duolingo", "hackerrank", "figma", "dribbble", "behance", "etsy",
}


class HandlePivotSocialProvider(EmailAccountProvider):
    """Stage 4 handle-pivot correlation provider (disabled unless flag enabled)."""

    provider_id = "handle_pivot_social"
    display_name = "Deep Handle Pivot & Public Profile Enrichment"
    method = "public_signal"
    requires_verified_ownership = True

    def __init__(self, rate_bucket: Optional[HostTokenBucket] = None, max_sites: int = 35):
        self.rate_bucket = rate_bucket or HostTokenBucket()
        self.max_sites = max_sites

    def is_configured(self) -> bool:
        return bool(settings.ENABLE_DEEP_SOCIAL_ENRICHMENT)

    async def check(self, email: str, ctx: DiscoveryContext) -> list[AccountHit]:
        hits, _ = await self.check_with_outcomes(email, ctx)
        return hits

    async def check_with_outcomes(
        self,
        email: str,
        ctx: DiscoveryContext,
        *,
        seed_handles: Optional[list[str]] = None,
        confirmed_names: Optional[set[str]] = None,
        confirmed_avatar_sigs: Optional[set[str]] = None,
        confirmed_urls: Optional[set[str]] = None,
    ) -> tuple[list[AccountHit], list[PlatformCheckOutcome]]:
        if not self.is_configured():
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unavailable",
                    detail="ENABLE_DEEP_SOCIAL_ENRICHMENT=false",
                )
            ]

        from app.modules.identity_username_module import IdentityUsernameModule
        from app.modules.profile_image_collector import compute_avatar_signature

        local_part = email.split("@", 1)[0]
        handles: list[str] = []
        for h in [*(seed_handles or []), local_part]:
            clean = (h or "").strip().lstrip("@")
            if re.match(r"^[a-zA-Z0-9._-]{3,64}$", clean) and clean.lower() not in {x.lower() for x in handles}:
                handles.append(clean)
        handles = handles[:3]
        if not handles:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="not_found",
                    detail="No valid candidate handles",
                )
            ]

        u_mod = IdentityUsernameModule(concurrency=10, per_site_timeout=4.0, max_sites=self.max_sites)
        runs = await asyncio.gather(*[u_mod.run(h) for h in handles], return_exceptions=True)

        hits: list[AccountHit] = []
        seen_urls: set[str] = set()
        names_l = {n.strip().lower() for n in (confirmed_names or set()) if n}
        av_sigs = set(confirmed_avatar_sigs or set())
        conf_urls_l = {u.lower().rstrip("/") for u in (confirmed_urls or set()) if u}

        for h, res in zip(handles, runs):
            if isinstance(res, Exception) or not hasattr(res, "data"):
                continue
            for dm in (res.data.get("matches") or []):
                u = (dm.get("url") or "").strip()
                if not u or u.lower() in seen_urls:
                    continue
                seen_urls.add(u.lower())
                site = str(dm.get("site") or "Unknown")
                pid = re.sub(r"[^a-z0-9_]+", "_", site.lower()).strip("_")
                hit = AccountHit(
                    platform_id=pid,
                    platform_name=site,
                    category=str(dm.get("category") or "social").lower(),
                    icon=pid,
                    profile_url=u,
                    username=h,
                    source=f"Handle Pivot (@{h})",
                    source_url=u,
                    confidence=25,
                    signals=[f"username_pivot: Candidate handle @{h} resolved on {site}"],
                    link_status="possible",
                    verified=False,
                    collected_at=utc_now_iso(),
                    sources=[f"Handle Pivot (@{h})"],
                    evidence_items=[{"type": "username_pivot", "source": site, "url": u}],
                )
                await enrich_hit_from_public_page(hit, rate_bucket=self.rate_bucket, timeout=4.5)

                # Score correlation against confirmed Stage 1-3 signals
                score = 25
                if hit.display_name and hit.display_name.strip().lower() in names_l:
                    score += 25
                    hit.signals.append("name_match: Display name matches confirmed profile")
                    hit.evidence_items.append({"type": "name_match", "source": site, "url": u})
                if hit.avatar_url and compute_avatar_signature(hit.avatar_url) in av_sigs:
                    score += 25
                    hit.signals.append("avatar_match: Avatar matches confirmed profile")
                    hit.evidence_items.append({"type": "avatar_match", "source": site, "url": u})

                page_hay = f"{hit.bio or ''} {' '.join(hit.raw_fields.get('same_as', []))}".lower()
                if email.lower() in page_hay:
                    score = max(score, 85)
                    hit.link_status = "confirmed"
                    hit.verified = True
                    hit.email = email
                    hit.signals.append("email_on_page: Public page mentions target email")
                    hit.evidence_items.append({"type": "email_on_page", "source": site, "url": u})
                elif any(cu in page_hay for cu in conf_urls_l):
                    score = max(score, 70)
                    hit.signals.append("bidirectional_link: Links to confirmed profile")
                    hit.evidence_items.append({"type": "bidirectional_link", "source": site, "url": u})

                hit.confidence = min(100, score)
                hits.append(hit)

        return hits, [
            PlatformCheckOutcome(
                platform_id=self.provider_id,
                platform_name=self.display_name,
                method=self.method,
                status="found" if hits else "not_found",
                detail=f"{len(hits)} handle pivot hit(s)",
                hits=hits,
            )
        ]
