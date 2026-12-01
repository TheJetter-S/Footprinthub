# =============================================================================
# FootprintHub — Advanced Email Digital Footprint Comprehensive Test Suite
# =============================================================================

import os
import tempfile
from unittest.mock import patch

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_db
from app.core.export import ExportService
from app.core.identity_correlation import correlate_identity_records
from app.core.identity_privacy import hash_identifier
from app.core.security import create_access_token, hash_password
from app.core.ssrf_guard import SSRFError
from app.main import app
from app.models.base import Base
from app.models.identity import IdentityOptOut
from app.models.user import User
from app.modules.email_metadata import collect_email_metadata
from app.modules.email_profile_enrichment import (
    enrich_handle_official_apis,
    fetch_duolingo_by_email,
    fetch_gitlab_by_email,
    fetch_openpgp_by_email,
)
from app.modules.identity_email_phone_module import IdentityEmailModule
from app.modules.identity_normalizer import (
    deduplicate_identity_records,
    mask_email_for_display,
    mask_phone_number,
    normalize_identity_record,
)
from app.modules.profile_banner_collector import collect_profile_banners
from app.modules.profile_image_collector import collect_profile_images


def test_normalizer_dedup_masking_and_image_banner_collectors():
    assert mask_email_for_display("santhosh@example.com").endswith("@example.com")
    assert mask_email_for_display("santhosh@example.com").startswith("sa")
    assert mask_phone_number("+917012345477") == "91XXXXXXX477"

    r1 = normalize_identity_record(
        platform="GitHub",
        platform_category="Developer Platform",
        username="alice_dev",
        display_name="Sànthôsh M",
        email="alice@example.com",
        profile_url="https://github.com/alice_dev",
        avatar_url="https://avatars.example.com/a.png",
        source="GitHub Users Search",
        source_url="https://api.github.com/users/alice_dev",
        match_type="derived_username_lead",
        confidence=35,
        evidence=["Username match"],
        additional_fields={"secret_token": "MUST_BE_STRIPPED", "company": "Acme"},
    )
    assert "secret_token" not in r1["additional_fields"]
    assert r1["banner_url"] is None

    r2 = normalize_identity_record(
        platform="GitHub",
        username="alice_dev",
        banner_url="https://banners.example.com/bg.jpg",
        website="https://alice.example.com",
        source="GitHub Commits API",
        source_url="https://api.github.com/search/commits",
        match_type="explicit_public_email",
        confidence=95,
        evidence=["Explicit public email match"],
    )
    merged = deduplicate_identity_records([r1, r2])
    assert len(merged) == 1
    assert merged[0]["match_type"] == "explicit_public_email"
    assert merged[0]["confidence"] == 95
    assert merged[0]["company"] if False else merged[0]["additional_fields"]["company"] == "Acme"
    assert merged[0]["banner_url"] == "https://banners.example.com/bg.jpg"
    assert len(merged[0]["evidence"]) == 2

    # Collectors filter invalid/private URLs & preserve provenance
    bad = normalize_identity_record(
        platform="Reddit",
        username="bad",
        avatar_url="http://127.0.0.1/private.png",
        banner_url="data:image/png;base64,AAA",
        source="Reddit",
    )
    imgs = collect_profile_images(merged + [bad])
    bans = collect_profile_banners(merged + [bad])
    assert [i["url"] for i in imgs] == ["https://avatars.example.com/a.png"]
    assert [b["url"] for b in bans] == ["https://banners.example.com/bg.jpg"]


@pytest.mark.asyncio
async def test_email_metadata_invalid_syntax_and_spf_dmarc_whois():
    bad = await collect_email_metadata("not-an-email")
    assert bad["syntax_valid"] is False
    assert bad["mx_valid"] is False

    with patch("app.modules.email_metadata.DNSModule._query_records", return_value={"MX": ["10 aspmx.l.google.com"], "TXT": ["v=spf1 include:_spf.google.com ~all"]}), \
         patch("app.modules.email_metadata.DNSModule._audit_email_security", return_value={"spf": {"present": True, "policy": "~all (soft fail)"}, "dmarc": {"present": True, "policy": "reject"}}), \
         patch("app.modules.email_metadata.DNSModule._query_whois", return_value={"registrar": "Cloudflare", "creation_date": "2010-05-01"}):
        meta = await collect_email_metadata("alice@testcorp.example")
    assert meta["syntax_valid"] is True
    assert meta["provider_name"] == "Google Workspace / Gmail"
    assert meta["spf"]["present"] is True
    assert meta["dmarc"]["policy"] == "reject"
    assert meta["whois"]["registrar"] == "Cloudflare"


@pytest.mark.asyncio
async def test_gitlab_duolingo_openpgp_reddit_keybase_and_rate_limit_failures():
    async def mock_safe_get(url: str, **kwargs):
        if "gitlab.com/api/v4/users" in url:
            return httpx.Response(200, json=[{"id": 9, "username": "alice_gl", "name": "Alice GL", "public_email": "alice@example.com", "avatar_url": "https://gitlab.example/av.png", "web_url": "https://gitlab.com/alice_gl", "created_at": "2021-01-02T00:00:00Z"}])
        if "duolingo.com" in url:
            return httpx.Response(429, json={})
        if "keyserver.ubuntu.com" in url:
            return httpx.Response(200, text="uid:Alice Key <alice.pgp@example.org>:1700000::")
        if "keys.openpgp.org" in url:
            return httpx.Response(200, text="-----BEGIN PGP PUBLIC KEY BLOCK-----")
        if "reddit.com/user" in url:
            return httpx.Response(200, json={"data": {"name": "alice_gl", "icon_img": "https://reddit.example/ic.png", "total_karma": 500, "subreddit": {"title": "Alice GL", "banner_img": "https://reddit.example/banner.png", "subscribers": 12}}})
        if "keybase.io" in url:
            return httpx.Response(200, json={"them": [{"basics": {"username": "alice_gl"}, "profile": {"full_name": "Alice GL"}, "pictures": {"primary": {"url": "https://kb.example/pic.png"}}}]})
        if "api.stackexchange.com" in url:
            raise httpx.TimeoutException("SE timeout")
        return httpx.Response(404, json={})

    with patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        gl = await fetch_gitlab_by_email("alice@example.com")
        duo = await fetch_duolingo_by_email("alice@example.com")
        pgp = await fetch_openpgp_by_email("alice@example.com")
        handle_profs = await enrich_handle_official_apis("alice_gl")

    assert gl["state"] == "match_found" and gl["records"][0]["platform"] == "GitLab"
    assert duo["state"] == "rate_limited" and duo["records"] == []
    assert pgp["state"] == "match_found" and pgp["emails"][0]["email"] == "alice.pgp@example.org"
    plats = {p["platform"]: p for p in handle_profs}
    assert plats["Reddit"]["banner_url"] == "https://reddit.example/banner.png"
    assert plats["Keybase"]["avatar_url"] == "https://kb.example/pic.png"


def test_correlation_engine_signals_reason_and_alternatives():
    explicit = normalize_identity_record(
        platform="GitHub",
        username="alice_dev",
        display_name="Sànthôsh M",
        email="alice@example.com",
        website="https://alice.example.com",
        avatar_url="https://gravatar.com/avatar/xyz",
        source="GitHub API",
        source_url="https://api.github.com/users/alice_dev",
        match_type="explicit_public_email",
        confidence=90,
        evidence=["Email matched GitHub"],
    )
    weak_username = normalize_identity_record(
        platform="Steam",
        username="alice_dev",
        source="WhatsMyName",
        source_url="https://steamcommunity.com/id/alice_dev",
        match_type="derived_username_lead",
        confidence=25,
        evidence=["Username handle resolved"],
    )
    corrs = correlate_identity_records([explicit, weak_username], submitted_email="alice@example.com")
    by_plat = {c["platform"]: c for c in corrs}
    assert by_plat["GitHub"]["confidence_level"] == "High"
    assert by_plat["GitHub"]["alternative_explanations"]
    # Username-only lead remains Low (<40) and never promoted to High/Medium without corroboration
    assert by_plat["Steam"]["confidence_level"] == "Low"
    assert "different individuals" in by_plat["Steam"]["alternative_explanations"].lower()


@pytest.mark.asyncio
async def test_live_streaming_investigation_optout_and_export():
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise
            finally:
                await session.close()

    app.dependency_overrides[get_db] = override_get_db
    from datetime import datetime, timezone
    async with session_factory() as s:
        u = User(email="inv@example.com", hashed_password=hash_password("Pass12345!"), is_active=True)
        s.add(u)
        s.add(IdentityOptOut(identifier_type="email", identifier_hash=hash_identifier("email", "blocked@example.com"), verified_at=datetime.now(timezone.utc)))
        await s.commit()
        uid = u.id
    headers = {"Authorization": f"Bearer {create_access_token(uid, 'inv@example.com')}"}

    events: list[dict] = []

    async def mock_safe_get(url: str, **kwargs):
        if "en.gravatar.com" in url:
            return httpx.Response(200, json={"entry": [{"preferredUsername": "alicesec", "displayName": "Alice Sec", "thumbnailUrl": "https://gravatar.com/avatar/hash1", "profileBackground": {"url": "https://gravatar.com/bg.jpg"}}]})
        if "api.xposedornot.com/v1/breach-analytics" in url:
            return httpx.Response(200, json={"ExposedBreaches": {"breaches_details": [{"breach": "Adobe", "domain": "adobe.com", "xposed_date": "2013", "xposed_data": "Email addresses;Passwords", "password_risk": "EasyToCrack"}]}})
        return httpx.Response(404, json={})

    with patch("app.modules.email_metadata.DNSModule._query_records", return_value={"MX": ["10 mx.google.com"], "TXT": ["v=spf1 -all"]}), \
         patch("app.modules.email_metadata.DNSModule._audit_email_security", return_value={"spf": {"present": True}, "dmarc": {"present": True}}), \
         patch("app.modules.email_metadata.DNSModule._query_whois", return_value={"registrar": "TestReg"}), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        mod = IdentityEmailModule(check_derived_usernames=False)
        res = await mod.run("alicesec@example.com", verified_ownership=False, on_event=lambda e: events.append(e))

    ev_types = [e["type"] for e in events]
    assert "source_status" in ev_types
    assert "metadata_ready" in ev_types
    assert "breach_discovered" in ev_types
    assert "profile_discovered" in ev_types
    assert "correlation_updated" in ev_types
    assert len(res.data["summary"]["banners"]) == 1
    assert len(res.data["summary"]["profile_picture_gallery"]) == 1

    # Export check
    j_str = ExportService.export_identity_json(res.data)
    assert "Adobe" in j_str and "leads, not proof" in j_str.lower()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Opted-out email blocked on /email/investigate too
        blocked = await client.post(
            "/api/v1/identity/email/investigate",
            json={"identifier": "blocked@example.com", "purpose": "Self check"},
            headers=headers,
        )
        assert blocked.status_code == 403

        # Live investigation stream + polling snapshot persistence check
        mock_u_res = type("R", (), {"data": {"matches": []}})()
        with patch("app.modules.email_metadata.DNSModule._query_records", return_value={"MX": ["10 mx.google.com"], "TXT": []}), \
             patch("app.modules.email_metadata.DNSModule._audit_email_security", return_value={"spf": {"present": True}, "dmarc": {"present": True}}), \
             patch("app.modules.email_metadata.DNSModule._query_whois", return_value={}), \
             patch("app.modules.identity_email_phone_module.IdentityUsernameModule.run", return_value=mock_u_res), \
             patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
            started = await client.post(
                "/api/v1/identity/email/investigate",
                json={"identifier": "alicesec@example.com", "purpose": "Self check"},
                headers=headers,
            )
            assert started.status_code == 200
            inv_id = started.json()["investigation_id"]
            import asyncio as _aio
            snap_data = None
            for _ in range(30):
                await _aio.sleep(0.05)
                snap_r = await client.get(f"/api/v1/identity/email/investigate/{inv_id}", headers=headers)
                assert snap_r.status_code == 200
                snap_data = snap_r.json()
                if snap_data["status"] == "complete":
                    break
            assert snap_data is not None and snap_data["status"] == "complete"
            assert snap_data["report"]["breach_summary"]["total_breaches"] == 1
            assert len(snap_data["events"]) >= 5

    app.dependency_overrides.clear()
    await engine.dispose()
    try:
        os.remove(db_path)
    except OSError:
        pass
