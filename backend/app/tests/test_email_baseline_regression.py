# =============================================================================
# FootprintHub — Golden Non-Regression Suite (santhoshm1417@gmail.com)
# =============================================================================
# Locks baseline hits, correlation reasons, ownership gating, audit logs,
# and provider failure isolation against app/tests/fixtures/email_baseline.json.
# =============================================================================

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_db
from app.core.identity_privacy import hash_identifier
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.base import Base
from app.models.identity import IdentityAuditLog
from app.models.user import User
from app.modules.email_metadata import clear_metadata_cache
from app.modules.identity_email_phone_module import (
    IdentityEmailModule,
    clear_discovery_cache,
)

BASELINE_PATH = Path(__file__).resolve().parent / "fixtures" / "email_baseline.json"


def _mock_santhoshm_http(url: str, **kwargs):
    if "api.github.com/search/commits" in url:
        return httpx.Response(200, json={"items": [{"author": {"login": "TheJetter-S"}}]})
    if "api.github.com/search/users" in url:
        return httpx.Response(200, json={"items": []})
    if "api.github.com/users/TheJetter-S/social_accounts" in url:
        return httpx.Response(
            200,
            json=[{"provider": "linkedin", "url": "https://www.linkedin.com/in/santhoshmanivasagan"}],
        )
    if "api.github.com/users/TheJetter-S/events/public" in url:
        return httpx.Response(200, json=[])
    if "api.github.com/users/TheJetter-S" in url:
        return httpx.Response(
            200,
            json={
                "login": "TheJetter-S",
                "name": "Santhosh M",
                "html_url": "https://github.com/TheJetter-S",
                "avatar_url": "https://avatars.githubusercontent.com/u/160041554?v=4",
                "followers": 56,
                "following": 51,
                "public_repos": 24,
                "public_gists": 0,
                "created_at": "2024-02-14T15:19:35Z",
                "updated_at": "2026-09-26T10:08:52Z",
            },
        )
    return httpx.Response(404, json={})


@pytest.mark.asyncio
async def test_santhoshm1417_golden_snapshot_exact_hits():
    assert BASELINE_PATH.exists(), "Baseline fixture must exist before edits"
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    assert len(baseline["profiles"]) == 3

    clear_metadata_cache()
    clear_discovery_cache()

    mock_u_res = type(
        "R",
        (),
        {
            "data": {
                "matches": [
                    {
                        "site": "HackerRank",
                        "category": "tech",
                        "url": "https://www.hackerrank.com/profile/santhoshm1417",
                    }
                ]
            }
        },
    )()

    with patch(
        "app.modules.email_metadata.DNSModule._query_records",
        return_value={"MX": ["5 gmail-smtp-in.l.google.com"], "TXT": ["v=spf1 redirect=_spf.google.com"]},
    ), patch(
        "app.modules.email_metadata.DNSModule._audit_email_security",
        return_value={"spf": {"present": True}, "dmarc": {"present": True, "policy": "none"}},
    ), patch(
        "app.modules.email_metadata.DNSModule._query_whois",
        return_value={"registrar": "MarkMonitor Inc."},
    ), patch(
        "app.modules.identity_email_phone_module.IdentityUsernameModule.run",
        return_value=mock_u_res,
    ), patch(
        "app.modules.email_breach_intelligence.safe_get",
        side_effect=_mock_santhoshm_http,
    ):
        mod = IdentityEmailModule()
        res = await mod.run("santhoshm1417@gmail.com", verified_ownership=False)

    assert res.status == "success"
    data = res.data
    profs = {p["platform"]: p for p in data["profiles"]}
    assert {"GitHub", "LinkedIn", "HackerRank"} <= set(profs.keys())

    gh = profs["GitHub"]
    assert gh["username"] == "TheJetter-S"
    assert gh["display_name"] == "Santhosh M"
    assert gh["verified"] is True
    assert gh["followers"] == 56
    assert gh["joined_at"].startswith("2024-02-14")
    assert gh["last_active_at"].startswith("2026-09-26")
    assert gh["match_type"] == "explicit_public_email"
    assert gh["source"] == "GitHub Public API"
    assert gh["profile_url"] == "https://github.com/TheJetter-S"
    assert gh["fields_locked"] is True
    assert gh["raw_fields"]["_redacted_count"] == 6

    li = profs["LinkedIn"]
    assert li["username"] == "santhoshmanivasagan"
    assert li["verified"] is True
    assert li["match_type"] == "explicit_public_email"
    assert li["source"] == "GitHub Profile (@TheJetter-S)"
    assert li["source_url"] == "https://github.com/TheJetter-S"

    hr = profs["HackerRank"]
    assert hr["username"] == "santhoshm1417"
    assert hr["match_type"] == "derived_username_lead"

    corrs = {c["platform"]: c for c in data["correlations"]}
    assert corrs["LinkedIn"]["reason"].startswith("Explicit public email match")
    assert corrs["HackerRank"]["reason"] == "Matching candidate username only (requires corroboration)"

    assert data["summary"]["social_accounts_count"] == len(data["profiles"]) == 3
    assert data["summary"]["profile_pictures_count"] == 1
    assert data["summary"]["names_count"] == 1


@pytest.mark.asyncio
async def test_new_provider_failure_preserves_existing_hits_and_counts():
    from app.core.account_discovery import (
        DiscoveryCache,
        DiscoveryContext,
        EmailAccountProvider,
        EmailDiscoveryEngine,
        PublicSignalProvider,
    )

    class FailingExtraProvider(EmailAccountProvider):
        provider_id = "failing_extra"
        display_name = "Failing Extra Provider"
        method = "licensed_provider"
        requires_verified_ownership = False

        async def check(self, email: str, ctx: DiscoveryContext):
            raise httpx.ReadTimeout("Upstream timed out")

    with patch("app.modules.email_breach_intelligence.safe_get", side_effect=_mock_santhoshm_http):
        eng = EmailDiscoveryEngine(
            providers=[PublicSignalProvider(), FailingExtraProvider()],
            cache=DiscoveryCache(),
        )
        res = await eng.run("santhoshm1417@gmail.com", verified_ownership=False)

    found_plats = {h.platform_name for h in res.hits}
    assert {"GitHub", "LinkedIn"} <= found_plats
    assert res.error_count == 1
    assert res.found_count == 2


@pytest.mark.asyncio
async def test_ownership_gate_and_audit_log_preserved():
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
        u = User(email="reg@example.com", hashed_password=hash_password("Pass12345!"), is_active=True)
        s.add(u)
        await s.commit()
        uid = u.id
    headers = {"Authorization": f"Bearer {create_access_token(uid, 'reg@example.com')}"}

    clear_metadata_cache()
    clear_discovery_cache()
    mock_u_res = type("R", (), {"data": {"matches": []}})()

    with patch("app.modules.email_metadata.DNSModule._query_records", return_value={"MX": ["5 gmail-smtp-in.l.google.com"], "TXT": []}), \
         patch("app.modules.email_metadata.DNSModule._audit_email_security", return_value={"spf": {"present": True}, "dmarc": {"present": True}}), \
         patch("app.modules.email_metadata.DNSModule._query_whois", return_value={}), \
         patch("app.modules.identity_email_phone_module.IdentityUsernameModule.run", return_value=mock_u_res), \
         patch("app.modules.email_breach_intelligence.safe_get", side_effect=_mock_santhoshm_http):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post(
                "/api/v1/identity/email/check",
                json={"identifier": "santhoshm1417@gmail.com", "purpose": "Golden regression check"},
                headers=headers,
            )
            assert r.status_code == 200
            d = r.json()
            assert d["verified"] is False
            assert d["audit"]["quota_remaining"] == 99
            gh = next(p for p in d["profiles"] if p["platform"] == "GitHub")
            assert gh["fields_locked"] is True

    async with session_factory() as s:
        logs = (await s.execute(select(IdentityAuditLog))).scalars().all()
        assert len(logs) == 1
        assert logs[0].identifier_hash == hash_identifier("email", "santhoshm1417@gmail.com")
        assert logs[0].purpose == "Golden regression check"

    app.dependency_overrides.clear()
    await engine.dispose()
    try:
        os.remove(db_path)
    except OSError:
        pass


@pytest.mark.asyncio
async def test_vercel_sqlite_stateless_jwt_rehydration(tmp_path):
    """Valid signed JWT issued on Container A must rehydrate cleanly on Container B's ephemeral /tmp SQLite DB."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from app.api.deps import get_db
    from app.core.security import create_access_token, create_refresh_token
    from app.main import app
    from app.models.base import Base

    db_path = tmp_path / "container_b.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            yield session
            await session.commit()

    app.dependency_overrides[get_db] = override_get_db
    # Token minted on Container A for a user NOT yet in Container B's /tmp DB
    access = create_access_token("user-from-container-a", "bob@vercel.test")
    refresh = create_refresh_token("user-from-container-a", "bob@vercel.test")

    with patch.dict(os.environ, {"VERCEL": "1"}):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            me = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access}"})
            assert me.status_code == 200
            assert me.json()["id"] == "user-from-container-a"
            assert me.json()["email"] == "bob@vercel.test"

            ref = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
            assert ref.status_code == 200
            assert "access_token" in ref.json()

    app.dependency_overrides.clear()
    await engine.dispose()
