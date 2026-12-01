# =============================================================================
# FootprintHub — Pluggable Email Account Discovery Engine Tests (Mocked HTTP)
# =============================================================================

import logging
import time
from unittest.mock import patch

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.core.account_discovery import (
    BUILTIN_SAFE_PLUGINS,
    AccountHit,
    DiscoveryCache,
    DiscoveryContext,
    EmailAccountProvider,
    EmailDiscoveryEngine,
    OsintIndustriesProvider,
    PlatformCheckOutcome,
    PublicSignalProvider,
    RegistrationCheckPlugin,
    RegistrationCheckProvider,
    get_platform_coverage,
    load_platform_catalog,
    validate_plugin_safety,
)
from app.core.identity_privacy import hash_identifier
from app.main import app
from app.modules.email_metadata import clear_metadata_cache
from app.modules.identity_email_phone_module import (
    IdentityEmailModule,
    clear_discovery_cache,
)
from app.modules.profile_image_collector import (
    collect_profile_images,
    hamming_distance_hex,
)


@pytest.mark.asyncio
async def test_unknown_never_coerced_to_not_found():
    async def mock_safe_get(url: str, **kwargs):
        if "en.gravatar.com" in url:
            return httpx.Response(503, text="Upstream down")
        if "duolingo.com" in url:
            raise httpx.TimeoutException("Timed out")
        return httpx.Response(404, json={})

    clear_discovery_cache()
    with patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        prov = PublicSignalProvider()
        ctx = DiscoveryContext(email_hmac=hash_identifier("email", "unk@example.com"), max_retries=0)
        _, outcomes = await prov.check_with_outcomes("unk@example.com", ctx)

    by_id = {o.platform_id: o for o in outcomes}
    assert by_id["gravatar"].status == "unknown"
    assert by_id["gravatar"].status != "not_found"
    assert by_id["duolingo"].status == "unknown"
    assert by_id["duolingo"].status != "not_found"


@pytest.mark.asyncio
async def test_rate_limited_retry_after_and_surface():
    calls = {"gravatar": 0, "duolingo": 0}

    async def mock_safe_get(url: str, **kwargs):
        if "en.gravatar.com" in url:
            calls["gravatar"] += 1
            if calls["gravatar"] == 1:
                return httpx.Response(429, headers={"Retry-After": "0.05"})
            return httpx.Response(200, json={"entry": [{"preferredUsername": "retried", "thumbnailUrl": "https://gravatar.com/avatar/r1"}]})
        if "duolingo.com" in url:
            calls["duolingo"] += 1
            return httpx.Response(429, headers={"Retry-After": "0.05"})
        return httpx.Response(404, json={})

    with patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        prov = PublicSignalProvider()
        ctx = DiscoveryContext(email_hmac=hash_identifier("email", "rl@example.com"), max_retries=1)
        hits, outcomes = await prov.check_with_outcomes("rl@example.com", ctx)

    by_id = {o.platform_id: o for o in outcomes}
    assert calls["gravatar"] == 2
    assert by_id["gravatar"].status == "found"
    assert len(hits) == 1
    assert calls["duolingo"] == 2
    assert by_id["duolingo"].status == "rate_limited"


@pytest.mark.asyncio
async def test_ownership_gate_blocks_deep_providers_when_unverified():
    class FakeDeepProvider(EmailAccountProvider):
        provider_id = "fake_deep"
        display_name = "Fake Deep Provider"
        method = "licensed_provider"
        requires_verified_ownership = True

        def __init__(self):
            self.called = 0

        async def check(self, email: str, ctx: DiscoveryContext) -> list[AccountHit]:
            self.called += 1
            return [
                AccountHit(
                    platform_id="spotify",
                    platform_name="Spotify",
                    category="media",
                    username="deepuser",
                    bio="Secret deep bio",
                    location="Berlin",
                    raw_fields={"plan": "family", "country": "DE", "extra": 1},
                    source="Fake Deep",
                    confidence=92,
                    verified=True,
                )
            ]

    async def mock_safe_get(url: str, **kwargs):
        if "en.gravatar.com" in url:
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "preferredUsername": "pubuser",
                            "displayName": "Pub User",
                            "thumbnailUrl": "https://gravatar.com/avatar/pub1",
                            "aboutMe": "Hello",
                            "currentLocation": "NYC",
                        }
                    ]
                },
            )
        return httpx.Response(404, json={})

    deep = FakeDeepProvider()
    cache = DiscoveryCache()
    with patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        eng = EmailDiscoveryEngine(providers=[PublicSignalProvider(), deep], cache=cache)
        unverified_res = await eng.run("gate@example.com", verified_ownership=False)
        assert deep.called == 0
        assert unverified_res.ownership_gate_notice is not None
        assert "Verify ownership" in unverified_res.ownership_gate_notice
        redacted_dict = unverified_res.hits[0].to_profile_dict(redacted=True)
        assert redacted_dict["fields_locked"] is True

        verified_res = await eng.run("gate@example.com", verified_ownership=True)
        assert deep.called == 1
        assert verified_res.ownership_gate_notice is None
        assert any(h.platform_id == "spotify" for h in verified_res.hits)
        expanded = next(h for h in verified_res.hits if h.platform_id == "spotify").to_profile_dict(redacted=False)
        assert expanded["fields_locked"] is False
        assert expanded["location"] == "Berlin"


@pytest.mark.asyncio
async def test_no_raw_email_in_logs_or_cache_keys(caplog):
    raw_secret_email = "sensitive.target.person@example.org"
    hmac_digest = hash_identifier("email", raw_secret_email)
    cache = DiscoveryCache()

    async def mock_safe_get(url: str, **kwargs):
        return httpx.Response(404, json={})

    caplog.set_level(logging.INFO)
    with patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        eng = EmailDiscoveryEngine(providers=[PublicSignalProvider()], cache=cache)
        await eng.run(raw_secret_email, verified_ownership=False)

    # Verify cache keys contain HMAC only, never raw email
    assert len(cache._mem) >= 1
    for cache_key in cache._mem.keys():
        assert raw_secret_email not in cache_key
        assert hmac_digest in cache_key

    # Verify log records never expose raw email
    for rec in caplog.records:
        msg = rec.getMessage()
        assert raw_secret_email not in msg


def test_registration_plugins_ci_notifies_target_false_and_kill_switch():
    # CI check: ALL catalog platforms and built-in plugins MUST declare notifies_target=False
    catalog = load_platform_catalog()
    assert len(catalog) >= 400
    for entry in catalog:
        assert entry.get("notifies_target") is False, f"{entry.get('id')} missing notifies_target=False"

    for plugin in BUILTIN_SAFE_PLUGINS:
        validate_plugin_safety(plugin)
        assert plugin.notifies_target is False

    # Reject any unsafe plugin missing notifies_target=False
    unsafe = RegistrationCheckPlugin(
        platform_id="unsafe_site",
        platform_name="Unsafe Site",
        category="social",
        icon="unsafe",
        domain="unsafe.example.com",
        notifies_target=True,  # MUST fail safety check!
        url_builder=lambda em: f"https://unsafe.example.com/{em}",
        response_evaluator=lambda c, t: None,
    )
    with pytest.raises(ValueError, match="notifies_target"):
        validate_plugin_safety(unsafe)
    with pytest.raises(ValueError, match="notifies_target"):
        RegistrationCheckProvider(plugins=[unsafe])

    # Kill-switch disables a plugin dynamically
    with patch.object(settings, "IDENTITY_DISABLED_PLUGINS", "gravatar_reg"):
        from app.core.account_discovery.catalog import _disabled_plugin_set
        assert "gravatar_reg" in _disabled_plugin_set()


@pytest.mark.asyncio
async def test_dedupe_and_counter_parity_including_perceptual_avatars():
    # Perceptual average-hash distance check
    assert hamming_distance_hex("ffffffffffffffff", "fffffffffffffffe") == 1
    imgs = collect_profile_images(
        [
            {"platform": "GitHub", "avatar_url": "https://avatars.example/1.png", "avatar_ahash": "ffffffffffffffff"},
            {"platform": "GitLab", "avatar_url": "https://avatars.example/1_copy.png", "avatar_ahash": "fffffffffffffffe"},
            {"platform": "Reddit", "avatar_url": "https://avatars.example/2.png", "avatar_ahash": "0000000000000000"},
        ]
    )
    assert len(imgs) == 2

    async def mock_safe_get(url: str, **kwargs):
        if "en.gravatar.com" in url:
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "preferredUsername": "alicedup",
                            "displayName": "Alice Dup",
                            "thumbnailUrl": "https://gravatar.com/avatar/a1",
                            "profileBackground": {"url": "https://gravatar.com/bg1.jpg"},
                            "currentLocation": "Austin, TX",
                        }
                    ]
                },
            )
        if "api.github.com/search/users" in url:
            return httpx.Response(200, json={"items": [{"login": "alicegh"}]})
        if "api.github.com/users/alicegh" in url and "/events" not in url:
            return httpx.Response(
                200,
                json={
                    "login": "alicegh",
                    "name": "Alice Dup",
                    "avatar_url": "https://avatars.githubusercontent.com/u/77",
                    "location": "Austin, TX",
                    "html_url": "https://github.com/alicegh",
                },
            )
        return httpx.Response(404, json={})

    clear_metadata_cache()
    clear_discovery_cache()
    with patch("app.modules.email_metadata.DNSModule._query_records", return_value={"MX": ["10 mx.google.com"], "TXT": []}), \
         patch("app.modules.email_metadata.DNSModule._audit_email_security", return_value={"spf": {"present": True}, "dmarc": {"present": True}}), \
         patch("app.modules.email_metadata.DNSModule._query_whois", return_value={}), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        mod = IdentityEmailModule(check_derived_usernames=False)
        res = await mod.run("parity@example.com", verified_ownership=True)

    d = res.data
    s = d["summary"]
    assert s["social_accounts_count"] == len(d["profiles"])
    assert s["profile_pictures_count"] == len(s["profile_picture_gallery"]) == 2
    assert s["banners_count"] == len(s["banners"]) == 1
    assert s["names_count"] == len(s["name_records"]) == 1
    assert s["locations_count"] == len(s["location_records"]) == 1
    assert s["usernames_count"] == len(s["username_records"]) == 2


@pytest.mark.asyncio
async def test_platform_coverage_endpoint_matches_catalog():
    cov_direct = get_platform_coverage()
    assert cov_direct["total"] >= 400
    assert cov_direct["enabled"] + cov_direct["unavailable"] == cov_direct["total"]
    assert sum(m["enabled"] for m in cov_direct["by_method"].values()) == cov_direct["enabled"]

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/v1/identity/platforms/coverage")
        assert resp.status_code == 200
        assert resp.json() == cov_direct


@pytest.mark.asyncio
async def test_100_mocked_platform_checks_finish_under_30s():
    plugins = [
        RegistrationCheckPlugin(
            platform_id=f"mock_plat_{i}",
            platform_name=f"Mock Platform {i}",
            category="social",
            icon="github",
            domain=f"plat{i}.example.com",
            notifies_target=False,
            url_builder=lambda em, idx=i: f"https://plat{idx}.example.com/check?email={em}",
            response_evaluator=lambda code, text, idx=i: (
                {"username": f"user_{idx}", "profile_url": f"https://plat{idx}.example.com/u"}
                if code == 200 and idx % 10 == 0
                else None
            ),
        )
        for i in range(100)
    ]

    async def fast_mock_get(url: str, **kwargs):
        return httpx.Response(200 if "plat0." in url or "plat10." in url or "plat20." in url else 404, text="ok")

    t0 = time.perf_counter()
    with patch.object(settings, "ENABLE_REGISTRATION_CHECK_PROVIDER", True), \
         patch("app.core.account_discovery.engine.resolve_and_validate", return_value=["93.184.216.34"]), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=fast_mock_get):
        prov = RegistrationCheckProvider(plugins=plugins)
        eng = EmailDiscoveryEngine(providers=[prov], concurrency=20)
        res = await eng.run("bench@example.com", verified_ownership=True)
    elapsed = time.perf_counter() - t0

    assert elapsed < 30.0
    assert res.checked_count == 100
    assert res.found_count == 3


@pytest.mark.asyncio
async def test_social_crosslinks_from_github_social_accounts_and_gravatar():
    async def mock_safe_get(url: str, **kwargs):
        if "en.gravatar.com" in url:
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "preferredUsername": "alicesoc",
                            "displayName": "Alice Social",
                            "profileUrl": "https://gravatar.com/alicesoc",
                            "urls": [{"value": "https://www.instagram.com/alicesoc_ig"}],
                            "accounts": [],
                        }
                    ]
                },
            )
        if "api.github.com/search/users" in url:
            return httpx.Response(200, json={"items": [{"login": "alicesoc"}]})
        if "api.github.com/users/alicesoc/social_accounts" in url:
            return httpx.Response(
                200,
                json=[
                    {"provider": "linkedin", "url": "https://www.linkedin.com/in/alice-soc-dev"},
                    {"provider": "facebook", "url": "https://www.facebook.com/alicesoc.fb"},
                ],
            )
        if "api.github.com/users/alicesoc" in url and "/events" not in url:
            return httpx.Response(
                200,
                json={
                    "login": "alicesoc",
                    "name": "Alice Social",
                    "bio": "Follow on https://x.com/alicesoc_x",
                    "html_url": "https://github.com/alicesoc",
                },
            )
        return httpx.Response(404, json={})

    clear_metadata_cache()
    clear_discovery_cache()
    with patch("app.modules.email_metadata.DNSModule._query_records", return_value={"MX": ["10 mx.google.com"], "TXT": []}), \
         patch("app.modules.email_metadata.DNSModule._audit_email_security", return_value={"spf": {"present": True}, "dmarc": {"present": True}}), \
         patch("app.modules.email_metadata.DNSModule._query_whois", return_value={}), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        mod = IdentityEmailModule(check_derived_usernames=False)
        res = await mod.run("social.cross@example.com", verified_ownership=False)

    plats = {p["platform"] for p in res.data["profiles"]}
    assert {"Gravatar", "GitHub", "LinkedIn", "Facebook", "Instagram", "X (Twitter)"} <= plats
    assert len(res.data["social_connectors"]["dork_links"]) >= 4


@pytest.mark.asyncio
async def test_search_api_and_people_data_social_providers():
    from app.core.account_discovery import PeopleDataSocialProvider, SearchApiSocialProvider

    async def mock_safe_get(url: str, **kwargs):
        if "api.search.brave.com" in url:
            return httpx.Response(
                200,
                json={
                    "web": {
                        "results": [
                            {
                                "url": "https://www.linkedin.com/in/bob-indexed",
                                "title": "Bob Indexed - LinkedIn",
                                "description": "Contact: bob.social@example.com",
                            },
                            {
                                "url": "https://www.instagram.com/bob_ig/",
                                "title": "Bob (@bob_ig)",
                                "description": "Email bob.social@example.com",
                            },
                        ]
                    }
                },
            )
        if "pdl.example.com" in url:
            return httpx.Response(
                200,
                json={
                    "full_name": "Bob Indexed",
                    "linkedin_url": "https://www.linkedin.com/in/bob-indexed",
                    "facebook_url": "https://www.facebook.com/bob.fb",
                    "instagram_url": "https://www.instagram.com/bob_ig",
                    "twitter_url": "https://x.com/bob_x",
                },
            )
        return httpx.Response(404, json={})

    with patch.object(settings, "BRAVE_API_KEY", "test-brave"), \
         patch.object(settings, "SEARCH_PROVIDER", "brave"), \
         patch.object(settings, "PEOPLE_DATA_API_KEY", "test-pdl"), \
         patch.object(settings, "PEOPLE_DATA_API_URL", "https://pdl.example.com/v5/person/enrich"), \
         patch("app.core.account_discovery.engine.resolve_and_validate", return_value=["93.184.216.34"]), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        eng = EmailDiscoveryEngine(
            providers=[SearchApiSocialProvider(), PeopleDataSocialProvider()],
            cache=DiscoveryCache(),
        )
        res = await eng.run("bob.social@example.com", verified_ownership=True)

    found_plats = {h.platform_name for h in res.hits}
    assert {"LinkedIn", "Facebook", "Instagram", "X (Twitter)"} <= found_plats


@pytest.mark.asyncio
async def test_gravatar_sha256_fallback_and_verified_accounts():
    import hashlib
    from app.core.account_discovery import PublicSignalProvider

    email = "sha256user@example.com"
    md5_h = hashlib.md5(email.encode()).hexdigest()
    sha_h = hashlib.sha256(email.encode()).hexdigest()

    async def mock_safe_get(url: str, **kwargs):
        if md5_h in url:
            return httpx.Response(404, json={})
        if sha_h in url and "en.gravatar.com" in url:
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "preferredUsername": "shauser",
                            "displayName": "SHA User",
                            "profileUrl": "https://gravatar.com/shauser",
                            "verified_accounts": [
                                {"service_label": "Instagram", "url": "https://www.instagram.com/shauser_ig", "username": "shauser_ig"}
                            ],
                        }
                    ]
                },
            )
        return httpx.Response(404, json={})

    with patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        prov = PublicSignalProvider()
        hits, _ = await prov.check_with_outcomes(email, DiscoveryContext(email_hmac="h1", verified_ownership=False))

    by_plat = {h.platform_name: h for h in hits}
    assert "Gravatar" in by_plat
    assert by_plat["Gravatar"].verified is True
    assert sha_h in (by_plat["Gravatar"].source_url or "")
    assert "Instagram" in by_plat and by_plat["Instagram"].link_status == "confirmed"


@pytest.mark.asyncio
async def test_stage3_web_mention_accepts_email_on_page_and_drops_false_positives():
    from app.core.account_discovery import WebMentionSocialProvider

    async def mock_safe_get(url: str, **kwargs):
        if "api.search.brave.com" in url:
            return httpx.Response(
                200,
                json={
                    "web": {
                        "results": [
                            {"url": "https://www.instagram.com/real_hit/", "title": "Real IG", "description": "no email here"},
                            {"url": "https://www.facebook.com/unrelated_person", "title": "Other FB", "description": "also no email"},
                        ]
                    }
                },
            )
        if "instagram.com/real_hit" in url:
            return httpx.Response(200, text="<html><meta property='og:title' content='Real Hit'/><body>Reach me at target@example.com</body></html>")
        if "facebook.com/unrelated_person" in url:
            return httpx.Response(200, text="<html><title>Unrelated Person</title><body>Nothing related</body></html>")
        return httpx.Response(404, text="")

    with patch.object(settings, "BRAVE_API_KEY", "test-key"), \
         patch.object(settings, "SEARCH_PROVIDER", "brave"), \
         patch("app.core.account_discovery.engine.resolve_and_validate", return_value=["93.184.216.34"]), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        prov = WebMentionSocialProvider()
        hits, _ = await prov.check_with_outcomes(
            "target@example.com",
            DiscoveryContext(email_hmac="h2", verified_ownership=True),
        )

    assert len(hits) == 1
    assert hits[0].platform_name == "Instagram"
    assert hits[0].link_status == "confirmed"


@pytest.mark.asyncio
async def test_stage5_public_enrichment_detects_authwall_without_downgrade():
    from app.core.account_discovery import enrich_hit_from_public_page

    hit = AccountHit(
        platform_id="instagram",
        platform_name="Instagram",
        category="social",
        icon="instagram",
        profile_url="https://www.instagram.com/private_user/",
        display_name="Existing Provider Name",
        source="Licensed Provider",
        link_status="possible",
        confidence=65,
    )

    async def mock_wall_get(url: str, **kwargs):
        return httpx.Response(200, text="<html><title>Login</title><body>Please sign in to /accounts/login/</body></html>")

    with patch("app.core.account_discovery.engine.resolve_and_validate", return_value=["93.184.216.34"]), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_wall_get):
        await enrich_hit_from_public_page(hit)

    assert hit.link_status == "requires_login"
    assert hit.display_name == "Existing Provider Name"
    assert any("requires_login" in s for s in hit.signals)


@pytest.mark.asyncio
async def test_stage4_handle_pivot_scoring_and_low_confidence():
    from types import SimpleNamespace
    from app.core.account_discovery import HandlePivotSocialProvider

    async def mock_u_run(self, username: str):
        return SimpleNamespace(
            data={
                "matches": [
                    {"site": "Medium", "category": "social", "url": f"https://medium.com/@{username}"},
                    {"site": "Reddit", "category": "social", "url": f"https://reddit.com/u/{username}"},
                ]
            }
        )

    async def mock_page_get(url: str, **kwargs):
        if "medium.com" in url:
            return httpx.Response(200, text="<html><meta property='og:title' content='Alice Verified'/><meta property='og:description' content='Writes code daily'/></html>")
        return httpx.Response(200, text="<html><title>u/alicehandle</title><body>blank</body></html>")

    with patch.object(settings, "ENABLE_DEEP_SOCIAL_ENRICHMENT", True), \
         patch("app.modules.identity_username_module.IdentityUsernameModule.run", new=mock_u_run), \
         patch("app.core.account_discovery.engine.resolve_and_validate", return_value=["93.184.216.34"]), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_page_get):
        prov = HandlePivotSocialProvider()
        hits, _ = await prov.check_with_outcomes(
            "alicehandle@example.com",
            DiscoveryContext(email_hmac="h4", verified_ownership=True),
            seed_handles=["alicehandle"],
            confirmed_names={"Alice Verified"},
        )

    by_plat = {h.platform_name: h for h in hits}
    assert by_plat["Medium"].confidence >= 50
    assert by_plat["Reddit"].confidence < 40


def test_dedup_merges_sources_and_preserves_higher_confirmed_fields():
    from app.modules.identity_normalizer import deduplicate_identity_records

    confirmed = {
        "platform": "GitHub",
        "username": "TheJetter-S",
        "display_name": "Santhosh M",
        "profile_url": "https://github.com/TheJetter-S",
        "verified": True,
        "link_status": "confirmed",
        "match_type": "explicit_public_email",
        "confidence": 95,
        "source": "GitHub Public API",
        "sources": ["GitHub Public API"],
        "evidence": ["Commit author"],
    }
    weak_pivot = {
        "platform": "GitHub",
        "username": "TheJetter-S",
        "display_name": None,
        "profile_url": "https://github.com/TheJetter-S",
        "verified": False,
        "link_status": "possible",
        "match_type": "derived_username_lead",
        "confidence": 25,
        "source": "Handle Pivot",
        "sources": ["Handle Pivot"],
        "evidence": ["Username check"],
    }
    merged = deduplicate_identity_records([weak_pivot, confirmed])
    assert len(merged) == 1
    assert merged[0]["display_name"] == "Santhosh M"
    assert merged[0]["link_status"] == "confirmed"
    assert merged[0]["match_type"] == "explicit_public_email"
    assert set(merged[0]["sources"]) == {"GitHub Public API", "Handle Pivot"}
