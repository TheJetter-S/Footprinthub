# =============================================================================
# FootprintHub — Email Account Discovery Package
# =============================================================================

from app.core.account_discovery.base import (
    AccountHit,
    CheckStatus,
    DiscoveryContext,
    EmailAccountProvider,
    PlatformCheckOutcome,
)
from app.core.account_discovery.catalog import get_platform_coverage, load_platform_catalog
from app.core.account_discovery.engine import (
    DiscoveryCache,
    DiscoveryEngineResult,
    EmailDiscoveryEngine,
    HostTokenBucket,
    ModuleCircuitBreaker,
)
from app.core.account_discovery.licensed_providers import (
    EpieosProvider,
    HunterProvider,
    OsintIndustriesProvider,
)
from app.core.account_discovery.public_signal_provider import PublicSignalProvider
from app.core.account_discovery.registration_plugins import (
    BUILTIN_SAFE_PLUGINS,
    RegistrationCheckPlugin,
    RegistrationCheckProvider,
    validate_plugin_safety,
)
from app.core.account_discovery.social_providers import (
    PeopleDataSocialProvider,
    SearchApiSocialProvider,
    build_social_dork_links,
    extract_social_hits_from_text_or_urls,
)
from app.core.account_discovery.web_mention_provider import WebMentionSocialProvider
from app.core.account_discovery.handle_pivot_provider import HandlePivotSocialProvider
from app.core.account_discovery.public_enrichment import (
    enrich_hit_from_public_page,
    parse_public_html_metadata,
)

__all__ = [
    "AccountHit",
    "CheckStatus",
    "DiscoveryContext",
    "EmailAccountProvider",
    "PlatformCheckOutcome",
    "load_platform_catalog",
    "get_platform_coverage",
    "DiscoveryCache",
    "DiscoveryEngineResult",
    "EmailDiscoveryEngine",
    "HostTokenBucket",
    "ModuleCircuitBreaker",
    "OsintIndustriesProvider",
    "EpieosProvider",
    "HunterProvider",
    "PublicSignalProvider",
    "BUILTIN_SAFE_PLUGINS",
    "RegistrationCheckPlugin",
    "RegistrationCheckProvider",
    "validate_plugin_safety",
    "PeopleDataSocialProvider",
    "SearchApiSocialProvider",
    "WebMentionSocialProvider",
    "HandlePivotSocialProvider",
    "enrich_hit_from_public_page",
    "parse_public_html_metadata",
    "build_social_dork_links",
    "extract_social_hits_from_text_or_urls",
]
