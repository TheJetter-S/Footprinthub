# =============================================================================
# FootprintHub — Opt-In Safe Registration-Check Plugin Registry
# =============================================================================
# OFF by default (ENABLE_REGISTRATION_CHECK_PROVIDER=false).
# Every plugin MUST declare notifies_target=False (verified by CI test) and
# NEVER send email/SMS, mutate accounts, or bypass CAPTCHA/rate limits.
# Any individual plugin can be killed at runtime via IDENTITY_DISABLED_PLUGINS.
# =============================================================================

import asyncio
import hashlib
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional

from app.config import settings
from app.core.account_discovery.base import (
    AccountHit,
    DiscoveryContext,
    EmailAccountProvider,
    PlatformCheckOutcome,
    utc_now_iso,
)
from app.core.account_discovery.catalog import _disabled_plugin_set
from app.core.account_discovery.engine import HostTokenBucket, fetch_with_policy


@dataclass(frozen=True)
class RegistrationCheckPlugin:
    """Declarative non-notifying endpoint plugin specification."""

    platform_id: str
    platform_name: str
    category: str
    icon: str
    url_builder: Callable[[str], str]
    response_evaluator: Callable[[int, str], Optional[dict[str, Any]]]
    notifies_target: bool
    domain: str


def validate_plugin_safety(plugin: RegistrationCheckPlugin) -> None:
    """Reject any plugin missing explicit notifies_target=False."""
    if getattr(plugin, "notifies_target", None) is not False:
        raise ValueError(
            f"Plugin '{plugin.platform_id}' violates non-notification invariant (notifies_target must be False)."
        )


# Safe, read-only lookup endpoints ONLY (zero emails/SMS/account creation)
BUILTIN_SAFE_PLUGINS: list[RegistrationCheckPlugin] = [
    RegistrationCheckPlugin(
        platform_id="gravatar_reg",
        platform_name="Gravatar Directory",
        category="social",
        icon="gravatar",
        domain="en.gravatar.com",
        notifies_target=False,
        url_builder=lambda em: f"https://en.gravatar.com/{hashlib.md5(em.encode('utf-8')).hexdigest()}.json",
        response_evaluator=lambda code, text: (
            {"profile_url": "https://gravatar.com"} if code == 200 and '"entry"' in text else None
        ),
    ),
    RegistrationCheckPlugin(
        platform_id="openpgp_vks_reg",
        platform_name="OpenPGP Key Directory",
        category="security",
        icon="openpgp",
        domain="keys.openpgp.org",
        notifies_target=False,
        url_builder=lambda em: f"https://keys.openpgp.org/vks/v1/by-email/{em}",
        response_evaluator=lambda code, text: (
            {"profile_url": "https://keys.openpgp.org"} if code == 200 and "BEGIN PGP" in text else None
        ),
    ),
]


class RegistrationCheckProvider(EmailAccountProvider):
    """
    Opt-in plugin runner (OFF by default). Requires verified email ownership
    AND ENABLE_REGISTRATION_CHECK_PROVIDER=true.
    """

    provider_id = "registration_check"
    display_name = "Registration Check Plugins"
    method = "registration_check"
    requires_verified_ownership = True

    def __init__(
        self,
        plugins: Optional[list[RegistrationCheckPlugin]] = None,
        rate_bucket: Optional[HostTokenBucket] = None,
    ):
        self.plugins = plugins if plugins is not None else list(BUILTIN_SAFE_PLUGINS)
        for p in self.plugins:
            validate_plugin_safety(p)
        self.rate_bucket = rate_bucket or HostTokenBucket()

    def is_configured(self) -> bool:
        return bool(settings.ENABLE_REGISTRATION_CHECK_PROVIDER)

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
                    detail="RegistrationCheckProvider disabled by default",
                )
            ]

        disabled = _disabled_plugin_set()
        hits: list[AccountHit] = []
        outcomes: list[PlatformCheckOutcome] = []

        async def _run_one(plg: RegistrationCheckPlugin) -> None:
            if plg.platform_id.lower() in disabled:
                outcomes.append(
                    PlatformCheckOutcome(
                        platform_id=plg.platform_id,
                        platform_name=plg.platform_name,
                        method=self.method,
                        status="unavailable",
                        detail="Disabled by runtime kill-switch",
                    )
                )
                return
            validate_plugin_safety(plg)
            target_url = plg.url_builder(email)
            resp, status_hint, detail = await fetch_with_policy(
                target_url,
                timeout=ctx.timeout,
                max_retries=ctx.max_retries,
                rate_limiter_bucket=self.rate_bucket,
            )
            if resp is None or status_hint in ("rate_limited", "unknown", "error"):
                outcomes.append(
                    PlatformCheckOutcome(
                        platform_id=plg.platform_id,
                        platform_name=plg.platform_name,
                        method=self.method,
                        status=status_hint,
                        detail=detail,
                    )
                )
                return
            matched = plg.response_evaluator(resp.status_code, resp.text[:50_000])
            if matched:
                hit = AccountHit(
                    platform_id=plg.platform_id,
                    platform_name=plg.platform_name,
                    category=plg.category,
                    icon=plg.icon,
                    profile_url=matched.get("profile_url"),
                    username=matched.get("username"),
                    display_name=matched.get("display_name"),
                    raw_fields={k: v for k, v in matched.items() if k not in ("profile_url",)},
                    source="Safe Registration Plugin",
                    source_url=target_url,
                    confidence=75,
                    signals=[f"Non-notifying read-only check matched {plg.platform_name}"],
                    verified=True,
                    email=email,
                    collected_at=utc_now_iso(),
                )
                hits.append(hit)
                outcomes.append(
                    PlatformCheckOutcome(
                        platform_id=plg.platform_id,
                        platform_name=plg.platform_name,
                        method=self.method,
                        status="found",
                        detail="Matched",
                        hits=[hit],
                    )
                )
            else:
                outcomes.append(
                    PlatformCheckOutcome(
                        platform_id=plg.platform_id,
                        platform_name=plg.platform_name,
                        method=self.method,
                        status="not_found",
                        detail="No match",
                    )
                )

        await asyncio.gather(*[_run_one(p) for p in self.plugins])
        return hits, outcomes
