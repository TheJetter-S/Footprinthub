# =============================================================================
# FootprintHub — Pluggable Email Account Discovery Base Types & Interface
# =============================================================================

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Literal, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

from pydantic import BaseModel, Field

CheckStatus = Literal[
    "found",
    "not_found",
    "unknown",
    "rate_limited",
    "error",
    "unavailable",
]

EventCallback = Callable[[dict[str, Any]], Awaitable[None] | None]


class AccountHit(BaseModel):
    """Normalized account hit produced by every EmailAccountProvider."""

    platform_id: str
    platform_name: str
    category: str = "other"
    icon: str = ""
    profile_url: Optional[str] = None
    display_name: Optional[str] = None
    username: Optional[str] = None
    avatar_url: Optional[str] = None
    banner_url: Optional[str] = None
    bio: Optional[str] = None
    location: Optional[str] = None
    last_active: Optional[str] = None
    created_at: Optional[str] = None
    followers: Optional[int] = None
    raw_fields: dict[str, Any] = Field(default_factory=dict)
    source: str
    source_url: Optional[str] = None
    confidence: int = Field(default=50, ge=0, le=100)
    signals: list[str] = Field(default_factory=list)
    verified: bool = False
    email: Optional[str] = None
    phone: Optional[str] = None
    collected_at: Optional[str] = None
    link_status: Optional[Literal["confirmed", "possible", "requires_login"]] = None
    sources: list[str] = Field(default_factory=list)
    evidence_items: list[dict[str, str]] = Field(default_factory=list)

    def to_profile_dict(self, *, redacted: bool = False) -> dict[str, Any]:
        """Convert AccountHit into UI/export dictionary respecting unverified redaction."""
        raw = dict(self.raw_fields)
        if redacted and len(raw) > 2:
            raw_out = {"_redacted_count": len(raw), "_locked": True}
        else:
            raw_out = raw
        inferred_link = self.link_status or ("confirmed" if self.confidence >= 80 else "possible")
        src_list = list(dict.fromkeys(self.sources or [self.source]))
        ev_items = list(self.evidence_items) if self.evidence_items else [
            {"type": s, "source": self.source, "url": self.source_url or self.profile_url or ""}
            for s in (self.signals or [])
        ]
        return {
            "platform_id": self.platform_id,
            "platform": self.platform_name,
            "platform_name": self.platform_name,
            "platform_category": self.category,
            "category": self.category,
            "icon": self.icon or self.platform_id,
            "username": self.username,
            "display_name": self.display_name,
            "email": self.email,
            "phone": self.phone,
            "profile_url": self.profile_url,
            "avatar_url": self.avatar_url,
            "banner_url": self.banner_url,
            "bio": None if redacted else self.bio,
            "location": None if redacted else self.location,
            "followers": self.followers,
            "joined_at": self.created_at,
            "created_at": self.created_at,
            "last_active_at": self.last_active,
            "last_active": self.last_active,
            "source": self.source,
            "sources": src_list,
            "source_url": self.source_url or self.profile_url,
            "match_type": "explicit_public_email" if self.confidence >= 80 else "derived_username_lead",
            "link_status": inferred_link,
            "confidence": self.confidence,
            "confidence_level": (
                "High" if self.confidence >= 75 else "Medium" if self.confidence >= 40 else "Low"
            ),
            "verified": self.verified,
            "evidence": list(self.signals),
            "evidence_items": ev_items,
            "signals": list(self.signals),
            "collected_at": self.collected_at,
            "additional_fields": raw_out,
            "raw_fields": raw_out,
            "fields_locked": bool(redacted and len(raw) > 0),
        }


@dataclass
class PlatformCheckOutcome:
    """Result telemetry for a single platform or provider check."""

    platform_id: str
    platform_name: str
    method: str
    status: CheckStatus
    detail: Optional[str] = None
    hits: list[AccountHit] = field(default_factory=list)
    cached: bool = False


@dataclass
class DiscoveryContext:
    """Execution context passed to EmailAccountProvider implementations."""

    email_hmac: str
    verified_ownership: bool = False
    timeout: float = 8.0
    max_retries: int = 2
    on_event: Optional[EventCallback] = None
    extra_emails: list[dict[str, str]] = field(default_factory=list)


class EmailAccountProvider(ABC):
    """Pluggable provider interface for multi-source email account discovery."""

    provider_id: str = "base"
    display_name: str = "Base Provider"
    method: str = "public_signal"
    requires_verified_ownership: bool = False

    def is_configured(self) -> bool:
        return True

    @abstractmethod
    async def check(self, email: str, ctx: DiscoveryContext) -> list[AccountHit]:
        """Execute lookup for email and return normalized AccountHit records."""
        ...

    async def check_with_outcomes(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], list[PlatformCheckOutcome]]:
        """
        Optional rich execution returning per-platform CheckStatus telemetry alongside hits.
        Defaults to wrapping check() output cleanly.
        """
        hits = await self.check(email, ctx)
        outcome = PlatformCheckOutcome(
            platform_id=self.provider_id,
            platform_name=self.display_name,
            method=self.method,
            status="found" if hits else "not_found",
            detail=f"{len(hits)} account hit(s)" if hits else "No match",
            hits=hits,
        )
        return hits, [outcome]
