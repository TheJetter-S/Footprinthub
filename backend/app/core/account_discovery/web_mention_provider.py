# =============================================================================
# FootprintHub — Stage 3 Public Web Mentions of Email Provider
# =============================================================================
# Queries configured official Search APIs (Brave / SerpAPI / Bing) for exact
# "<email>" and "<local-part>" social site mentions, fetches each result page
# through SSRF-safe HTTP, and accepts ONLY when the page text or structured
# metadata contains the exact email or links to an already-confirmed profile.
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
from app.core.account_discovery.public_enrichment import parse_public_html_metadata
from app.core.account_discovery.social_providers import extract_social_hits_from_text_or_urls


class WebMentionSocialProvider(EmailAccountProvider):
    """Stage 3 exact email web-mention verifier via configured Search APIs."""

    provider_id = "web_mention_verifier"
    display_name = "Public Web Email Mentions (Verified)"
    method = "api"
    requires_verified_ownership = True

    def __init__(self, rate_bucket: Optional[HostTokenBucket] = None):
        self.rate_bucket = rate_bucket or HostTokenBucket()

    def _active_search(self) -> Optional[tuple[str, str]]:
        pref = (settings.SEARCH_PROVIDER or "auto").strip().lower()
        if pref in ("auto", "brave") and settings.BRAVE_API_KEY:
            return ("brave", settings.BRAVE_API_KEY)
        if pref in ("auto", "serpapi") and settings.SERPAPI_KEY:
            return ("serpapi", settings.SERPAPI_KEY)
        if pref in ("auto", "bing") and settings.BING_SEARCH_API_KEY:
            return ("bing", settings.BING_SEARCH_API_KEY)
        return None

    def is_configured(self) -> bool:
        return self._active_search() is not None

    async def check(self, email: str, ctx: DiscoveryContext) -> list[AccountHit]:
        hits, _ = await self.check_with_outcomes(email, ctx)
        return hits

    async def _query_search_api(self, kind: str, api_key: str, query: str, ctx: DiscoveryContext) -> list[dict[str, str]]:
        if kind == "brave":
            url = "https://api.search.brave.com/res/v1/web/search"
            headers = {"X-Subscription-Token": api_key, "Accept": "application/json"}
            params = {"q": query, "count": 10}
        elif kind == "serpapi":
            url = "https://serpapi.com/search.json"
            headers = {"Accept": "application/json"}
            params = {"q": query, "api_key": api_key, "num": 10}
        else:
            url = "https://api.bing.microsoft.com/v7.0/search"
            headers = {"Ocp-Apim-Subscription-Key": api_key}
            params = {"q": query, "count": 10}

        resp, status_hint, _ = await fetch_with_policy(
            url, params=params, headers=headers, timeout=ctx.timeout, max_retries=ctx.max_retries, rate_limiter_bucket=self.rate_bucket
        )
        if resp is None or resp.status_code != 200 or status_hint in ("rate_limited", "unknown", "error"):
            return []
        data = resp.json() or {}
        if kind == "brave":
            return [
                {"url": it.get("url", ""), "title": it.get("title", ""), "snippet": it.get("description", "")}
                for it in ((data.get("web") or {}).get("results") or [])
            ]
        if kind == "serpapi":
            return [
                {"url": it.get("link", ""), "title": it.get("title", ""), "snippet": it.get("snippet", "")}
                for it in (data.get("organic_results") or [])
            ]
        return [
            {"url": it.get("url", ""), "title": it.get("name", ""), "snippet": it.get("snippet", "")}
            for it in ((data.get("webPages") or {}).get("value") or [])
        ]

    async def check_with_outcomes(
        self,
        email: str,
        ctx: DiscoveryContext,
        *,
        confirmed_profile_urls: Optional[set[str]] = None,
    ) -> tuple[list[AccountHit], list[PlatformCheckOutcome]]:
        backend = self._active_search()
        if backend is None:
            return [], [
                PlatformCheckOutcome(
                    platform_id=self.provider_id,
                    platform_name=self.display_name,
                    method=self.method,
                    status="unavailable",
                    detail="No Search API key configured",
                )
            ]

        kind, api_key = backend
        local = email.split("@", 1)[0]
        queries = [
            f'"{email}"',
            f'"{local}" (site:instagram.com OR site:facebook.com OR site:x.com OR site:linkedin.com/in OR site:github.com)',
        ]
        search_batches = await asyncio.gather(
            *[self._query_search_api(kind, api_key, q, ctx) for q in queries],
            return_exceptions=True,
        )

        candidates: list[dict[str, str]] = []
        seen_urls: set[str] = set()
        for batch in search_batches:
            if isinstance(batch, list):
                for item in batch:
                    u = (item.get("url") or "").strip()
                    if u and u.lower() not in seen_urls:
                        seen_urls.add(u.lower())
                        candidates.append(item)

        confirmed_l = {u.lower().rstrip("/") for u in (confirmed_profile_urls or set()) if u}
        hits: list[AccountHit] = []

        async def _verify_page(cand: dict[str, str]) -> None:
            page_url = cand["url"]
            resp, s_hint, _ = await fetch_with_policy(
                page_url, timeout=min(ctx.timeout, 6.0), max_retries=0, rate_limiter_bucket=self.rate_bucket
            )
            if resp is None or s_hint in ("rate_limited", "unknown", "error") or resp.status_code != 200:
                return
            html = resp.text or ""
            meta = parse_public_html_metadata(html)
            haystack = f"{html[:120_000]} {meta.get('page_text_sample', '')} {' '.join(meta.get('jsonld_same_as', []))}".lower()

            email_present = email.lower() in haystack
            links_confirmed = any(cu in haystack for cu in confirmed_l)
            if not (email_present or links_confirmed):
                return  # Drop pages that do NOT verify the email or a confirmed profile

            reason_sig = "email_on_page" if email_present else "bidirectional_link"
            sig_desc = (
                f"Page text/metadata contains exact email '{email}'"
                if email_present
                else "Page links to an already-confirmed profile"
            )
            extracted = extract_social_hits_from_text_or_urls(
                [page_url, *(meta.get("jsonld_same_as") or [])],
                source=f"Web Mention ({kind.title()})",
                source_url=page_url,
                email=email if email_present else None,
                confidence=88 if email_present else 82,
                signal_note=sig_desc,
            )
            if not extracted:
                # Non-social personal site/bio page mentioning the email -> emit social hits linked on page
                extracted = extract_social_hits_from_text_or_urls(
                    [html[:60_000]],
                    source=f"Web Mention ({kind.title()})",
                    source_url=page_url,
                    email=email if email_present else None,
                    confidence=84,
                    signal_note=sig_desc,
                )
            for h in extracted:
                if not h.display_name and meta.get("og_title"):
                    h.display_name = str(meta["og_title"])[:100]
                if not h.bio and meta.get("og_description"):
                    h.bio = str(meta["og_description"])[:250]
                if not h.avatar_url and meta.get("og_image"):
                    h.avatar_url = str(meta["og_image"])
                h.link_status = "confirmed"
                h.evidence_items.append({"type": reason_sig, "source": f"Web Mention ({kind})", "url": page_url})
                h.sources.append(f"Web Mention ({kind.title()})")
                hits.append(h)

        await asyncio.gather(*[_verify_page(c) for c in candidates[:12]])
        return hits, [
            PlatformCheckOutcome(
                platform_id=self.provider_id,
                platform_name=self.display_name,
                method=self.method,
                status="found" if hits else "not_found",
                detail=f"{len(hits)} verified email-on-page hit(s)" if hits else "0 verified page mentions",
                hits=hits,
            )
        ]
