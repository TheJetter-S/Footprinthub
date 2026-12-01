# =============================================================================
# FootprintHub — Phase 4 Verified Email & Phone Exposure Tests
# =============================================================================

import os
import tempfile
from unittest.mock import patch

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_db
from app.config import settings
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.base import Base
from app.models.user import User
from app.modules.identity_email_phone_module import (
    IdentityEmailModule,
    IdentityPhoneModule,
    check_pwned_password_kanon,
)


@pytest.mark.asyncio
async def test_verified_email_exposure_breaches_github_gravatar_and_mx():
    async def mock_safe_get(url: str, **kwargs):
        if "gravatar.com" in url:
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "preferredUsername": "alice",
                            "displayName": "Alice",
                            "thumbnailUrl": "https://gravatar.com/avatar/xyz",
                            "profileUrl": "https://gravatar.com/alice",
                        }
                    ]
                },
            )
        if "api.github.com/search/users" in url:
            return httpx.Response(
                200,
                json={"items": [{"login": "alice-gh", "html_url": "https://github.com/alice-gh", "avatar_url": "https://avatars.githubusercontent.com/u/1"}]},
            )
        if "api.github.com/search/commits" in url:
            return httpx.Response(200, json={"items": []})
        if "haveibeenpwned.com" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "Title": "Adobe",
                        "Name": "Adobe",
                        "Domain": "adobe.com",
                        "BreachDate": "2013-10-04",
                        "PwnCount": 152445165,
                        "DataClasses": ["Email addresses", "Passwords"],
                        "IsVerified": True,
                    }
                ],
            )
        return httpx.Response(404, json={})

    from app.modules.email_metadata import clear_metadata_cache
    from app.modules.identity_email_phone_module import clear_discovery_cache
    clear_metadata_cache()
    clear_discovery_cache()
    with patch.object(settings, "HIBP_API_KEY", "test-hibp-key"), \
         patch("app.modules.email_metadata.DNSModule._query_records", return_value={"MX": ["10 aspmx.l.google.com"], "TXT": ["v=spf1 -all"]}), \
         patch("app.modules.email_metadata.DNSModule._audit_email_security", return_value={"spf": {"present": True}, "dmarc": {"present": True}}), \
         patch("app.modules.email_metadata.DNSModule._query_whois", return_value={"registrar": "MarkMonitor"}), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        mod = IdentityEmailModule(check_derived_usernames=False)
        res = await mod.execute("alice@example.com")

    assert res.status == "success"
    data = res.data
    assert data["mail_provider"]["provider_name"] == "Google Workspace / Gmail"
    assert data["breach_summary"]["total_breaches"] == 1
    assert data["breach_summary"]["services"][0]["service"] == "Adobe"
    assert "Passwords" in data["breach_summary"]["services"][0]["data_classes"]
    plats = {a["platform"] for a in data["linked_accounts"]}
    assert {"Gravatar", "GitHub"} <= plats
    assert data["risk"]["score"] > 0
    assert len(data["recommendations"]) >= 3


@pytest.mark.asyncio
async def test_verified_phone_exposure_libphonenumber_parsing():
    mod = IdentityPhoneModule()
    res = await mod.run("+16502530000")

    assert res.status == "success"
    tech = res.data["technical"]
    assert tech["e164"] == "+16502530000"
    assert tech["valid"] is True
    assert tech["region_code"] == "US"
    assert tech["line_type"] in ("Fixed Line", "Fixed Line or Mobile", "Mobile", "Unknown")
    assert tech["locked"] is False
    assert any("SIM-swap" in r or "port-out" in r for r in res.data["recommendations"])


@pytest.mark.asyncio
async def test_free_xposedornot_hackmyip_openpgp_and_pwned_passwords():
    async def mock_safe_get(url: str, **kwargs):
        if "api.xposedornot.com/v1/breach-analytics" in url:
            return httpx.Response(
                200,
                json={
                    "ExposedBreaches": {
                        "breaches_details": [
                            {
                                "breach": "Canva",
                                "domain": "canva.com",
                                "industry": "Design",
                                "xposed_date": "2019",
                                "xposed_data": "Email addresses;Usernames;Names;Passwords",
                                "password_risk": "StrongHash",
                                "details": "Canva breach",
                            }
                        ]
                    },
                    "BreachMetrics": {"risk": [{"risk_score": 64, "risk_label": "Medium"}]},
                },
            )
        if "hackmyip.com/api/breach" in url:
            return httpx.Response(
                200,
                json={"success": True, "data": {"services": ["Canva", "Dropbox"], "breaches": 2}},
            )
        if "keyserver.ubuntu.com/pks/lookup" in url:
            return httpx.Response(200, text="uid:Alice Mercer <alice.alt@example.org>:1700000000::")
        if "api.github.com/search/users" in url:
            return httpx.Response(200, json={"items": [{"login": "alice-gh"}]})
        if "api.github.com/users/alice-gh/events/public" in url:
            return httpx.Response(200, json=[{"payload": {"commits": [{"author": {"email": "alice.dev@example.net"}}]}}])
        if "api.github.com/users/alice-gh" in url:
            return httpx.Response(200, json={"login": "alice-gh", "name": "Alice Mercer", "avatar_url": "https://avatars.example/1.png", "created_at": "2020-01-01T00:00:00Z"})
        if "api.pwnedpasswords.com/range/5BAA6" in url:
            # SHA-1('password') = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
            return httpx.Response(200, text="1E4C9B93F3F0682250B6CF8331B7EE68FD8:9999999\r\n")
        return httpx.Response(404, json={})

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
    async with session_factory() as s:
        u = User(email="free@example.com", hashed_password=hash_password("Pass12345!"), is_active=True)
        s.add(u)
        await s.commit()
        uid = u.id
    headers = {"Authorization": f"Bearer {create_access_token(uid, 'free@example.com')}"}

    from app.modules.email_metadata import clear_metadata_cache
    from app.modules.identity_email_phone_module import clear_discovery_cache
    clear_metadata_cache()
    clear_discovery_cache()
    with patch("app.modules.email_metadata.DNSModule._query_records", return_value={"MX": ["10 mx.google.com"], "TXT": []}), \
         patch("app.modules.email_metadata.DNSModule._audit_email_security", return_value={"spf": {"present": False}, "dmarc": {"present": False}}), \
         patch("app.modules.email_metadata.DNSModule._query_whois", return_value={}), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
        pw = await check_pwned_password_kanon(password="password")
        assert pw["pwned"] is True and pw["exposure_count"] == 9999999

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post(
                "/api/v1/identity/email/check",
                json={"identifier": "alice@example.com", "purpose": "Free breach check"},
                headers=headers,
            )
            assert r.status_code == 200
            d = r.json()
            assert d["breach_summary"]["total_breaches"] == 2
            svcs = {b["service"] for b in d["breach_summary"]["services"]}
            assert {"Canva", "Dropbox"} <= svcs
            con_emails = {c["email"] for c in d["summary"]["connected_emails"]}
            assert {"alice@example.com", "alice.alt@example.org", "alice.dev@example.net"} <= con_emails
            assert "Alice Mercer" in d["summary"]["names"]

    app.dependency_overrides.clear()
    await engine.dispose()
    try:
        os.remove(db_path)
    except OSError:
        pass
