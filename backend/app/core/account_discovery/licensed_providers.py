# =============================================================================
# FootprintHub — Env-Gated Licensed Email-Intelligence Providers
# =============================================================================
# Wrappers for subscribed third-party email-intelligence APIs (OSINT Industries,
# Epieos, Hunter.io). Silently skipped when API keys are not configured.
# Require verified email ownership or Admin Organization Mode.
# =============================================================================

import re
from typing import Any

from app.config import settings
from app.core.account_discovery.base import (
    AccountHit,
    DiscoveryContext,
    EmailAccountProvider,
    PlatformCheckOutcome,
    utc_now_iso,
)
from app.core.account_discovery.engine import HostTokenBucket, fetch_with_policy


class OsintIndustriesProvider(EmailAccountProvider):
    """Wrapper for OSINT Industries API (400+ platforms when key configured)."""

    provider_id = "osint_industries"
    display_name = "OSINT Industries"
    method = "licensed_provider"
    requires_verified_ownership = True

    def __init__(self, rate_bucket: HostTokenBucket | None = None):
        self.rate_bucket = rate_bucket or HostTokenBucket()

    def is_configured(self) -> bool:
        return bool(settings.OSINT_INDUSTRIES_API_KEY)

    async def check(self, email: str, ctx: DiscoveryContext) -> list[AccountHit]:
        hits, _ = await self.check_with_outcomes(email, ctx)
        return hits

    async def check_with_outcomes(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], list[PlatformCheckOutcome]]:
        if not self.is_configured():
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unavailable",
                    detail="OSINT_INDUSTRIES_API_KEY not configured",
                )
            ]

        resp, status_hint, detail = await fetch_with_policy(
            "https://api.osint.industries/v2/request",
            params={"type": "email", "query": email},
            headers={"api-key": settings.OSINT_INDUSTRIES_API_KEY or "", "Accept": "application/json"},
            timeout=ctx.timeout,
            max_retries=ctx.max_retries,
            rate_limiter_bucket=self.rate_bucket,
        )
        if resp is None or status_hint in ("rate_limited", "unknown", "error"):
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status=status_hint,
                    detail=detail or "OSINT Industries incomplete",
                )
            ]
        if resp.status_code != 200:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unknown" if resp.status_code >= 500 else "error",
                    detail=f"OSINT Industries HTTP {resp.status_code}",
                )
            ]

        payload = resp.json()
        modules = payload if isinstance(payload, list) else (payload.get("data") or payload.get("results") or [])
        hits: list[AccountHit] = []
        for item in modules:
            if not isinstance(item, dict):
                continue
            mod_name = str(item.get("module") or item.get("platform") or "").strip()
            if not mod_name or item.get("status") == "not_found":
                continue
            spec = item.get("spec_format") or [{}]
            front = (spec[0] if isinstance(spec, list) and spec and isinstance(spec[0], dict) else item) or {}
            pid = re.sub(r"[^a-z0-9_]+", "_", mod_name.lower()).strip("_") or "licensed"
            hits.append(
                AccountHit(
                    platform_id=pid,
                    platform_name=mod_name,
                    category=str(item.get("category") or "social").lower(),
                    icon=pid,
                    profile_url=front.get("profile_url") or front.get("url"),
                    display_name=front.get("name") or front.get("display_name"),
                    username=front.get("username") or front.get("handle"),
                    avatar_url=front.get("picture_url") or front.get("avatar_url"),
                    banner_url=front.get("banner_url"),
                    bio=front.get("bio"),
                    location=front.get("location"),
                    last_active=front.get("last_active"),
                    created_at=front.get("created_at"),
                    raw_fields={k: v for k, v in front.items() if k not in ("password", "token")},
                    source="OSINT Industries API",
                    confidence=90,
                    signals=[f"Matched via subscribed OSINT Industries module ({mod_name})"],
                    verified=True,
                    email=email,
                    collected_at=utc_now_iso(),
                )
            )
        return hits, [
            PlatformCheckOutcome(
                platform_id=self.provider_id,
                platform_name=self.display_name,
                method=self.method,
                status="found" if hits else "not_found",
                detail=f"{len(hits)} account hit(s)",
                hits=hits,
            )
        ]


class EpieosProvider(EmailAccountProvider):
    """Wrapper for Epieos Email Lookup API when EPIEOS_API_KEY is configured."""

    provider_id = "epieos"
    display_name = "Epieos"
    method = "licensed_provider"
    requires_verified_ownership = True

    def __init__(self, rate_bucket: HostTokenBucket | None = None):
        self.rate_bucket = rate_bucket or HostTokenBucket()

    def is_configured(self) -> bool:
        return bool(settings.EPIEOS_API_KEY)

    async def check(self, email: str, ctx: DiscoveryContext) -> list[AccountHit]:
        hits, _ = await self.check_with_outcomes(email, ctx)
        return hits

    async def check_with_outcomes(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], list[PlatformCheckOutcome]]:
        if not self.is_configured():
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unavailable",
                    detail="EPIEOS_API_KEY not configured",
                )
            ]

        resp, status_hint, detail = await fetch_with_policy(
            "https://api.epieos.com/v1/email",
            params={"email": email},
            headers={"Authorization": f"Bearer {settings.EPIEOS_API_KEY}", "Accept": "application/json"},
            timeout=ctx.timeout,
            max_retries=ctx.max_retries,
            rate_limiter_bucket=self.rate_bucket,
        )
        if resp is None or status_hint in ("rate_limited", "unknown", "error"):
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status=status_hint,
                    detail=detail or "Epieos incomplete",
                )
            ]
        if resp.status_code != 200:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unknown" if resp.status_code >= 500 else "error",
                    detail=f"Epieos HTTP {resp.status_code}",
                )
            ]

        data = resp.json() or {}
        items = data.get("accounts") or data.get("results") or []
        hits: list[AccountHit] = []
        for item in items:
            if not isinstance(item, dict) or not item.get("platform"):
                continue
            pname = str(item["platform"]).strip()
            pid = re.sub(r"[^a-z0-9_]+", "_", pname.lower()).strip("_") or "epieos"
            hits.append(
                AccountHit(
                    platform_id=pid,
                    platform_name=pname,
                    category=str(item.get("category") or "social").lower(),
                    icon=pid,
                    profile_url=item.get("profile_url") or item.get("url"),
                    display_name=item.get("name"),
                    username=item.get("username"),
                    avatar_url=item.get("avatar_url"),
                    location=item.get("location"),
                    raw_fields={k: v for k, v in item.items() if k != "password"},
                    source="Epieos API",
                    confidence=88,
                    signals=[f"Matched via subscribed Epieos lookup ({pname})"],
                    verified=True,
                    email=email,
                    collected_at=utc_now_iso(),
                )
            )
        return hits, [
            PlatformCheckOutcome(
                platform_id=self.provider_id,
                platform_name=self.display_name,
                method=self.method,
                status="found" if hits else "not_found",
                detail=f"{len(hits)} account hit(s)",
                hits=hits,
            )
        ]


class HunterProvider(EmailAccountProvider):
    """Wrapper for Hunter.io Email Verifier API when HUNTER_IO_API_KEY is configured."""

    provider_id = "hunter_io"
    display_name = "Hunter.io"
    method = "licensed_provider"
    requires_verified_ownership = True

    def __init__(self, rate_bucket: HostTokenBucket | None = None):
        self.rate_bucket = rate_bucket or HostTokenBucket()

    def is_configured(self) -> bool:
        return bool(settings.HUNTER_IO_API_KEY)

    async def check(self, email: str, ctx: DiscoveryContext) -> list[AccountHit]:
        hits, _ = await self.check_with_outcomes(email, ctx)
        return hits

    async def check_with_outcomes(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], list[PlatformCheckOutcome]]:
        if not self.is_configured():
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unavailable",
                    detail="HUNTER_IO_API_KEY not configured",
                )
            ]

        resp, status_hint, detail = await fetch_with_policy(
            "https://api.hunter.io/v2/email-verifier",
            params={"email": email, "api_key": settings.HUNTER_IO_API_KEY},
            timeout=ctx.timeout,
            max_retries=ctx.max_retries,
            rate_limiter_bucket=self.rate_bucket,
        )
        if resp is None or status_hint in ("rate_limited", "unknown", "error"):
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status=status_hint,
                    detail=detail or "Hunter.io incomplete",
                )
            ]
        if resp.status_code != 200:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unknown" if resp.status_code >= 500 else "error",
                    detail=f"Hunter.io HTTP {resp.status_code}",
                )
            ]

        d = (resp.json() or {}).get("data") or {}
        if not d:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="not_found",
                    detail="No Hunter.io data",
                )
            ]
        sources = d.get("sources") or []
        hits: list[AccountHit] = []
        for s in sources[:10]:
            if not isinstance(s, dict):
                continue
            dom = s.get("domain") or "web"
            hits.append(
                AccountHit(
                    platform_id=re.sub(r"[^a-z0-9_]+", "_", dom.lower()).strip("_"),
                    platform_name=dom,
                    category="productivity",
                    profile_url=s.get("uri"),
                    last_active=s.get("extracted_on"),
                    raw_fields={"status": d.get("status"), "score": d.get("score"), "still_on_page": s.get("still_on_page")},
                    source="Hunter.io API",
                    source_url=s.get("uri"),
                    confidence=75,
                    signals=[f"Public web source indexed by Hunter.io ({dom})"],
                    verified=True,
                    email=email,
                    collected_at=utc_now_iso(),
                )
            )
        return hits, [
            PlatformCheckOutcome(
                platform_id=self.provider_id,
                platform_name=self.display_name,
                method=self.method,
                status="found" if hits else "not_found",
                detail=f"{len(hits)} source hit(s)",
                hits=hits,
            )
        ]
