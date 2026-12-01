# =============================================================================
# FootprintHub — Phase 3 Official-API Enrichment & Confidence Scoring Tests
# =============================================================================

from unittest.mock import patch

import httpx
import pytest

from app.modules.identity_enrich_module import (
    IdentityEnrichModule,
    compute_profile_confidence,
)


@pytest.mark.asyncio
async def test_official_api_enrichment_and_confidence_scoring():
    async def mock_safe_get(url: str, **kwargs):
        if "api.github.com/users/alice_sec" in url:
            return httpx.Response(
                200,
                json={
                    "login": "alice_sec",
                    "name": "Alice Mercer",
                    "bio": "Security researcher & cloud defender @alicesec",
                    "avatar_url": "https://gravatar.com/avatar/abc123def456",
                    "followers": 340,
                    "following": 45,
                    "public_repos": 28,
                    "location": "Austin, TX",
                    "blog": "https://alice.example.com",
                    "created_at": "2019-03-01T00:00:00Z",
                    "updated_at": "2026-10-01T00:00:00Z",
                    "company": "AliceSec",
                    "twitter_username": "alice_sec",
                    "public_gists": 4,
                    "html_url": "https://github.com/alice_sec",
                },
            )
        if "reddit.com/user/alice_sec/about.json" in url:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "name": "alice_sec",
                        "icon_img": "https://gravatar.com/avatar/abc123def456",
                        "total_karma": 1200,
                        "verified": True,
                        "created_utc": 1580000000,
                        "subreddit": {
                            "title": "Alice Mercer",
                            "public_description": "Security researcher & cloud defender",
                            "subscribers": 15,
                        },
                    }
                },
            )
        if "api.stackexchange.com" in url:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "display_name": "alice_sec",
                            "profile_image": "https://gravatar.com/avatar/abc123def456",
                            "location": "Austin",
                            "website_url": "https://alice.example.com",
                            "reputation": 980,
                            "creation_date": 1550000000,
                            "last_access_date": 1760000000,
                            "badge_counts": {"gold": 1, "silver": 5, "bronze": 12},
                        }
                    ]
                },
            )
        if "gravatar.com" in url:
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "preferredUsername": "alice_sec",
                            "displayName": "Alice Mercer",
                            "aboutMe": "Security researcher & cloud defender",
                            "thumbnailUrl": "https://gravatar.com/avatar/abc123def456",
                            "currentLocation": "Austin, TX",
                            "urls": [{"value": "https://alice.example.com"}],
                            "accounts": [{"shortname": "github", "username": "alice_sec"}],
                        }
                    ]
                },
            )
        return httpx.Response(404, json={})

    with patch("app.modules.identity_enrich_module.safe_get", side_effect=mock_safe_get):
        mod = IdentityEnrichModule()
        res = await mod.execute("alice_sec")

    assert res.status == "success"
    profiles = res.data["profiles"]
    assert len(profiles) == 4
    by_plat = {p["platform"]: p for p in profiles}
    gh = by_plat["GitHub"]
    assert gh["display_name"] == "Alice Mercer"
    assert gh["followers"] == 340
    assert gh["posts"] == 28
    assert gh["raw_fields"]["company"] == "AliceSec"
    # Corroborated avatar + name + bio + location + website => High confidence (>=75)
    assert gh["confidence"]["level"] == "High"
    assert gh["confidence"]["score"] >= 75
    assert len(gh["confidence"]["signals"]) >= 4


def test_isolated_low_confidence_score():
    lone = {
        "platform": "Steam",
        "username": "random_handle",
        "display_name": "Player1",
        "bio": None,
        "avatar_url": None,
        "location": None,
        "website": None,
        "verified": False,
    }
    score = compute_profile_confidence(lone, peer_profiles=[], queried_handle="random_handle")
    assert score["score"] == 20
    assert score["level"] == "Low"
    assert score["signals"] == ["Exact handle match (lead only)"]
