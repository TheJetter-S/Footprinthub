# =============================================================================
# FootprintHub — Phase 5 Pivot Engine & Admin Organization Exposure Mode Tests
# =============================================================================

import os
import tempfile
from unittest.mock import patch

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_db
from app.core.identity_pivot import extract_suggested_pivots
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.base import Base
from app.models.identity import VerifiedDomain
from app.models.user import User


def test_extract_suggested_pivots_from_enriched_profiles():
    profiles = [
        {
            "platform": "GitHub",
            "username": "alice_sec",
            "bio": "Maintainer @alice_labs contact alice@example.com",
            "raw_fields": {"twitter_username": "alice_tw", "accounts": [{"shortname": "gitlab", "username": "alice_gl"}]},
        }
    ]
    pivots = extract_suggested_pivots(profiles, exclude_handles={"alice_sec"})
    vals = {(p["identifier_type"], p["value"]): p for p in pivots}
    assert ("username", "alice_tw") in vals
    assert ("username", "alice_labs") in vals
    assert ("username", "alice_gl") in vals
    assert ("email", "alice@example.com") in vals
    assert vals[("email", "alice@example.com")]["requires_verification"] is True
    assert vals[("username", "alice_tw")]["requires_verification"] is False


@pytest.mark.asyncio
async def test_pivot_bounds_unapproved_and_admin_org_exposure():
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
        user = User(email="std@example.com", hashed_password=hash_password("Pass12345!"), is_active=True, is_admin=False)
        admin = User(email="adm@example.com", hashed_password=hash_password("Pass12345!"), is_active=True, is_admin=True)
        s.add_all([user, admin])
        await s.flush()
        s.add(
            VerifiedDomain(
                user_id=admin.id,
                domain="corp.example.com",
                txt_token="footprinthub-verify=abc",
                verified_at=datetime.now(timezone.utc),
                employee_notice_confirmed_at=datetime.now(timezone.utc),
            )
        )
        await s.commit()
        user_id, admin_id = user.id, admin.id

    user_headers = {"Authorization": f"Bearer {create_access_token(user_id, 'std@example.com')}"}
    admin_headers = {"Authorization": f"Bearer {create_access_token(admin_id, 'adm@example.com')}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Depth > 2 blocked
        too_deep = await client.post(
            "/api/v1/identity/pivot",
            json={
                "depth": 3,
                "query_count_so_far": 1,
                "purpose": "Testing pivot depth",
                "pivots": [{"identifier_type": "username", "value": "alice_tw", "approved": True}],
            },
            headers=user_headers,
        )
        assert too_deep.status_code == 400

        # 2. Exceeding 50 total queries blocked
        too_many = await client.post(
            "/api/v1/identity/pivot",
            json={
                "depth": 2,
                "query_count_so_far": 50,
                "purpose": "Testing max queries",
                "pivots": [{"identifier_type": "username", "value": "alice_tw", "approved": True}],
            },
            headers=user_headers,
        )
        assert too_many.status_code == 400

        # 3. Unverified approved email pivot rejected (403)
        unverified_email_pivot = await client.post(
            "/api/v1/identity/pivot",
            json={
                "depth": 1,
                "query_count_so_far": 1,
                "purpose": "Testing unverified email pivot",
                "pivots": [{"identifier_type": "email", "value": "alice@example.com", "approved": True}],
            },
            headers=user_headers,
        )
        assert unverified_email_pivot.status_code == 403

        # 4. Non-admin cannot access org exposure scan (403)
        non_admin_org = await client.post(
            "/api/v1/identity/org/scan",
            json={
                "domain": "corp.example.com",
                "emails": ["emp1@corp.example.com"],
                "purpose": "Quarterly staff check",
            },
            headers=user_headers,
        )
        assert non_admin_org.status_code == 403

        # 5. Admin with verified domain succeeds; cross-domain email blocked (400)
        bad_dom = await client.post(
            "/api/v1/identity/org/scan",
            json={
                "domain": "corp.example.com",
                "emails": ["outsider@gmail.com"],
                "purpose": "Quarterly staff check",
            },
            headers=admin_headers,
        )
        assert bad_dom.status_code == 400

        async def mock_safe_get(url: str, **kwargs):
            return httpx.Response(404, json={})

        with patch("app.modules.email_metadata.DNSModule._query_records", return_value={"MX": ["10 mx.corp.example.com"], "TXT": []}), \
             patch("app.modules.email_metadata.DNSModule._audit_email_security", return_value={"spf": {"present": True}, "dmarc": {"present": True}}), \
             patch("app.modules.email_metadata.DNSModule._query_whois", return_value={}), \
             patch("app.modules.email_breach_intelligence.safe_get", side_effect=mock_safe_get):
            org_ok = await client.post(
                "/api/v1/identity/org/scan",
                json={
                    "domain": "corp.example.com",
                    "emails": ["emp1@corp.example.com", "emp2@corp.example.com"],
                    "purpose": "Quarterly staff check",
                },
                headers=admin_headers,
            )
        assert org_ok.status_code == 200
        body = org_ok.json()
        assert body["summary"]["total_checked"] == 2
        assert len(body["per_person_rows"]) == 2

    app.dependency_overrides.clear()
    await engine.dispose()
    try:
        os.remove(db_path)
    except OSError:
        pass
