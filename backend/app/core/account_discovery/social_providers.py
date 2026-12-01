# =============================================================================
# FootprintHub — Social Media Discovery Providers (LinkedIn, Facebook,
# Instagram, X/Twitter, YouTube, TikTok, Reddit, Medium, Pinterest)
# =============================================================================
# Connects email addresses to social accounts ONLY through permitted channels:
#   1. Verified cross-links in public GitHub social_accounts / bio / Gravatar /
#      Keybase proofs.
#   2. Configured official Search APIs (Brave Search API, SerpAPI, Bing API)
#      finding publicly indexed profiles that mention the email.
#   3. Configured People Data / Social Enrichment API (PEOPLE_DATA_API_KEY +
#      PEOPLE_DATA_API_URL) gated behind verified ownership.
# Never probes login/recovery forms or scrapes auth-walled sites.
# =============================================================================

import re
import urllib.parse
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

_EXCLUDED_SLUGS = {
    "share", "sharer", "sharer.php", "intent", "login", "signup", "help",
    "about", "privacy", "terms", "policy", "legal", "home", "explore",
    "settings", "search", "hashtag", "watch", "feed", "notifications",
    "messages", "jobs", "learning", "events", "groups", "marketplace",
    "features", "download", "status", "blog", "press", "developers",
    "security", "trending", "topics", "company", "in", "school", "pub",
    "channel", "user", "c", "r", "follow", "profile", "people", "pages",
    "tr", "embed", "plugins", "p", "reel", "reels", "stories",
}

SOCIAL_PATTERNS: list[tuple[str, str, str, str, str]] = [
    (
        "linkedin",
        "LinkedIn",
        "social",
        "linkedin",
        r"https?://(?:[a-z0-9-]+\.)?linkedin\.com/in/([a-zA-Z0-9_.-]+)",
    ),
    (
        "facebook",
        "Facebook",
        "social",
        "facebook",
        r"https?://(?:[a-z0-9-]+\.)?(?:facebook\.com|fb\.com)/([a-zA-Z0-9._-]+)",
    ),
    (
        "instagram",
        "Instagram",
        "social",
        "instagram",
        r"https?://(?:www\.)?instagram\.com/([a-zA-Z0-9._-]+)",
    ),
    (
        "x_twitter",
        "X (Twitter)",
        "social",
        "x",
        r"https?://(?:www\.)?(?:twitter\.com|x\.com)/([a-zA-Z0-9_]+)",
    ),
    (
        "youtube",
        "YouTube",
        "media",
        "youtube",
        r"https?://(?:www\.)?youtube\.com/(?:@|c/|channel/|user/)([a-zA-Z0-9_.-]+)",
    ),
    (
        "tiktok",
        "TikTok",
        "social",
        "tiktok",
        r"https?://(?:www\.)?tiktok\.com/@([a-zA-Z0-9._]+)",
    ),
    (
        "pinterest",
        "Pinterest",
        "social",
        "pinterest",
        r"https?://(?:[a-z0-9-]+\.)?pinterest\.(?:com|in|co\.uk|ca|de|fr|au)/([a-zA-Z0-9_.-]+)",
    ),
    (
        "medium",
        "Medium",
        "social",
        "medium",
        r"https?://(?:www\.)?medium\.com/@([a-zA-Z0-9._-]+)",
    ),
    (
        "reddit",
        "Reddit",
        "social",
        "reddit",
        r"https?://(?:www\.)?reddit\.com/(?:u|user)/([a-zA-Z0-9_-]+)",
    ),
    (
        "threads",
        "Threads",
        "social",
        "threads",
        r"https?://(?:www\.)?threads\.net/@([a-zA-Z0-9._]+)",
    ),
    (
        "bluesky",
        "Bluesky",
        "social",
        "bluesky",
        r"https?://(?:www\.)?bsky\.app/profile/([a-zA-Z0-9._:-]+)",
    ),
]


def extract_social_hits_from_text_or_urls(
    texts_or_urls: list[str],
    *,
    source: str,
    source_url: Optional[str] = None,
    email: Optional[str] = None,
    confidence: int = 85,
    signal_note: str = "Explicitly linked from verified public profile",
) -> list[AccountHit]:
    """Extract real social profile URLs (LinkedIn/Facebook/Instagram/X/etc.) cleanly."""
    hits: list[AccountHit] = []
    seen_urls: set[str] = set()
    joined = "\n".join(t for t in texts_or_urls if isinstance(t, str) and t.strip())
    if not joined:
        return hits

    for pid, pname, cat, icon, pattern in SOCIAL_PATTERNS:
        for m in re.finditer(pattern, joined, re.IGNORECASE):
            full_url = m.group(0).rstrip(".,;)\"'")
            handle = m.group(1).strip("/")
            if not handle or handle.lower() in _EXCLUDED_SLUGS:
                continue
            norm_u = full_url.lower()
            if norm_u in seen_urls:
                continue
            seen_urls.add(norm_u)
            hits.append(
                AccountHit(
                    platform_id=pid,
                    platform_name=pname,
                    category=cat,
                    icon=icon,
                    profile_url=full_url,
                    username=handle,
                    source=source,
                    source_url=source_url or full_url,
                    confidence=confidence,
                    signals=[f"{signal_note} ({full_url})"],
                    verified=confidence >= 80,
                    email=email,
                    collected_at=utc_now_iso(),
                )
            )
    return hits


class SearchApiSocialProvider(EmailAccountProvider):
    """
    Uses configured Search APIs (Brave Search API, SerpAPI, Bing Search API)
    to locate publicly indexed LinkedIn, Facebook, Instagram, X, YouTube profiles
    explicitly associated with the email address. Skipped silently when unconfigured.
    """

    provider_id = "social_search_api"
    display_name = "Social Search API (Brave/SerpAPI/Bing)"
    method = "api"
    requires_verified_ownership = False

    def __init__(self, rate_bucket: HostTokenBucket | None = None):
        self.rate_bucket = rate_bucket or HostTokenBucket()

    def _active_backend(self) -> Optional[tuple[str, str]]:
        pref = (settings.SEARCH_PROVIDER or "auto").strip().lower()
        if pref in ("auto", "brave") and settings.BRAVE_API_KEY:
            return ("brave", settings.BRAVE_API_KEY)
        if pref in ("auto", "serpapi") and settings.SERPAPI_KEY:
            return ("serpapi", settings.SERPAPI_KEY)
        if pref in ("auto", "bing") and settings.BING_SEARCH_API_KEY:
            return ("bing", settings.BING_SEARCH_API_KEY)
        return None

    def is_configured(self) -> bool:
        return self._active_backend() is not None

    async def check(self, email: str, ctx: DiscoveryContext) -> list[AccountHit]:
        hits, _ = await self.check_with_outcomes(email, ctx)
        return hits

    async def check_with_outcomes(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], list[PlatformCheckOutcome]]:
        backend = self._active_backend()
        if backend is None:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unavailable",
                    detail="No Search API key configured (BRAVE_API_KEY / SERPAPI_KEY / BING_SEARCH_API_KEY)",
                )
            ]

        kind, api_key = backend
        query = (
            f'"{email}" (site:linkedin.com/in OR site:facebook.com OR site:instagram.com '
            f'OR site:x.com OR site:twitter.com OR site:youtube.com OR site:medium.com)'
        )

        if kind == "brave":
            url = "https://api.search.brave.com/res/v1/web/search"
            headers = {"X-Subscription-Token": api_key, "Accept": "application/json"}
            params = {"q": query, "count": 15}
        elif kind == "serpapi":
            url = "https://serpapi.com/search.json"
            headers = {"Accept": "application/json"}
            params = {"q": query, "api_key": api_key, "num": 15}
        else:
            url = "https://api.bing.microsoft.com/v7.0/search"
            headers = {"Ocp-Apim-Subscription-Key": api_key}
            params = {"q": query, "count": 15}

        resp, status_hint, detail = await fetch_with_policy(
            url,
            params=params,
            headers=headers,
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
                    detail=detail or f"{kind} search incomplete",
                )
            ]
        if resp.status_code != 200:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unknown" if resp.status_code >= 500 else "error",
                    detail=f"{kind} HTTP {resp.status_code}",
                )
            ]

        data = resp.json() or {}
        if kind == "brave":
            raw_items = (data.get("web") or {}).get("results") or []
            norm_items = [
                {"url": it.get("url", ""), "title": it.get("title", ""), "snippet": it.get("description", "")}
                for it in raw_items
            ]
        elif kind == "serpapi":
            raw_items = data.get("organic_results") or []
            norm_items = [
                {"url": it.get("link", ""), "title": it.get("title", ""), "snippet": it.get("snippet", "")}
                for it in raw_items
            ]
        else:
            raw_items = (data.get("webPages") or {}).get("value") or []
            norm_items = [
                {"url": it.get("url", ""), "title": it.get("name", ""), "snippet": it.get("snippet", "")}
                for it in raw_items
            ]

        hits: list[AccountHit] = []
        seen_urls: set[str] = set()
        for item in norm_items:
            res_url = item.get("url") or ""
            title = item.get("title") or ""
            snippet = item.get("snippet") or ""
            # Confirm the search result actually references the target email in title/snippet/url
            combined_l = f"{res_url} {title} {snippet}".lower()
            if email.lower() not in combined_l:
                continue
            extracted = extract_social_hits_from_text_or_urls(
                [res_url],
                source=f"{kind.title()} Social Search API",
                source_url=res_url,
                email=email,
                confidence=82,
                signal_note=f"Public search index ({kind}) matched '{email}' with social profile",
            )
            for h in extracted:
                if h.profile_url and h.profile_url.lower() not in seen_urls:
                    seen_urls.add(h.profile_url.lower())
                    if title:
                        h.display_name = title.split("|")[0].split("•")[0].split("-")[0].strip()[:80]
                    if snippet:
                        h.bio = snippet[:260]
                    h.raw_fields = {"search_title": title, "search_provider": kind}
                    hits.append(h)

        return hits, [
            PlatformCheckOutcome(
                platform_id=self.provider_id,
                platform_name=self.display_name,
                method=self.method,
                status="found" if hits else "not_found",
                detail=f"{len(hits)} indexed social profile(s)" if hits else "0 indexed social matches",
                hits=hits,
            )
        ]


class PeopleDataSocialProvider(EmailAccountProvider):
    """
    Optional subscribed People Data / Social Enrichment API hook
    (PEOPLE_DATA_API_KEY + PEOPLE_DATA_API_URL). Returns LinkedIn, Facebook,
    Instagram, Twitter, GitHub social links tied to the verified email.
    """

    provider_id = "people_data_social"
    display_name = "People Data / Social Enrichment API"
    method = "licensed_provider"
    requires_verified_ownership = True

    def __init__(self, rate_bucket: HostTokenBucket | None = None):
        self.rate_bucket = rate_bucket or HostTokenBucket()

    def is_configured(self) -> bool:
        return bool(settings.PEOPLE_DATA_API_KEY and settings.PEOPLE_DATA_API_URL)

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
                    detail="PEOPLE_DATA_API_KEY / PEOPLE_DATA_API_URL not configured",
                )
            ]

        resp, status_hint, detail = await fetch_with_policy(
            settings.PEOPLE_DATA_API_URL or "",
            params={"email": email},
            headers={"X-Api-Key": settings.PEOPLE_DATA_API_KEY or "", "Accept": "application/json"},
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
                    detail=detail or "People Data API incomplete",
                )
            ]
        if resp.status_code == 404:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="not_found",
                    detail="No enrichment record",
                )
            ]
        if resp.status_code != 200:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unknown" if resp.status_code >= 500 else "error",
                    detail=f"People Data HTTP {resp.status_code}",
                )
            ]

        payload = resp.json() or {}
        d = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        if not isinstance(d, dict):
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="not_found",
                    detail="Empty enrichment payload",
                )
            ]

        candidate_urls: list[str] = []
        for k in ("linkedin_url", "facebook_url", "instagram_url", "twitter_url", "github_url", "youtube_url"):
            val = d.get(k)
            if isinstance(val, str) and val.strip():
                candidate_urls.append(val.strip())
        for prof in d.get("profiles") or []:
            if isinstance(prof, dict) and prof.get("url"):
                candidate_urls.append(str(prof["url"]).strip())

        hits = extract_social_hits_from_text_or_urls(
            candidate_urls,
            source="People Data / Social API",
            source_url=settings.PEOPLE_DATA_API_URL,
            email=email,
            confidence=90,
            signal_note="Subscribed People Data API linked social profile to verified email",
        )
        full_name = d.get("full_name") or d.get("name")
        loc = d.get("location_name") or d.get("location")
        job_title = d.get("job_title")
        company = d.get("job_company_name") or d.get("company")
        avatar = d.get("photo_url") or d.get("avatar_url")
        for h in hits:
            if full_name and not h.display_name:
                h.display_name = str(full_name)
            if loc and not h.location:
                h.location = str(loc)
            if avatar and not h.avatar_url:
                h.avatar_url = str(avatar)
            if job_title or company:
                h.raw_fields.update({k: v for k, v in (("job_title", job_title), ("company", company)) if v})

        return hits, [
            PlatformCheckOutcome(
                platform_id=self.provider_id,
                platform_name=self.display_name,
                method=self.method,
                status="found" if hits else "not_found",
                detail=f"{len(hits)} social profile(s)" if hits else "0 social profiles returned",
                hits=hits,
            )
        ]


def build_social_dork_links(email: str) -> list[dict[str, str]]:
    """Generate passive manual social lookup dork links (zero automated scraping)."""
    q_email = f'"{email}"'
    return [
        {
            "platform": "LinkedIn",
            "platform_id": "linkedin",
            "query": f'site:linkedin.com/in {q_email}',
            "url": f"https://www.google.com/search?q={urllib.parse.quote(f'site:linkedin.com/in {q_email}')}",
        },
        {
            "platform": "Facebook",
            "platform_id": "facebook",
            "query": f'site:facebook.com {q_email}',
            "url": f"https://www.google.com/search?q={urllib.parse.quote(f'site:facebook.com {q_email}')}",
        },
        {
            "platform": "Instagram",
            "platform_id": "instagram",
            "query": f'site:instagram.com {q_email}',
            "url": f"https://www.google.com/search?q={urllib.parse.quote(f'site:instagram.com {q_email}')}",
        },
        {
            "platform": "X (Twitter)",
            "platform_id": "x_twitter",
            "query": f'(site:x.com OR site:twitter.com) {q_email}',
            "url": f"https://www.google.com/search?q={urllib.parse.quote(f'(site:x.com OR site:twitter.com) {q_email}')}",
        },
        {
            "platform": "Social & Public Web",
            "platform_id": "google",
            "query": q_email,
            "url": f"https://www.google.com/search?q={urllib.parse.quote(q_email)}",
        },
    ]
