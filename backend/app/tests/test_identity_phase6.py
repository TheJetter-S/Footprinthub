# =============================================================================
# FootprintHub — Phase 6 Exports, Public API Key Auth & Security Tests
# =============================================================================

import hashlib
import os
import tempfile
from unittest.mock import patch

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_db
from app.core.export import ExportService
from app.core.security import hash_password
from app.main import app
from app.models.api_key import ApiKey
from app.models.base import Base
from app.models.identity import IdentityAuditLog
from app.models.user import User


def test_identity_exports_include_purpose_log_and_leads_disclaimer():
    sample = {
        "identifier_type": "username",
        "username": "alice_sec",
        "notice": "Matches are leads, not proof of identity.",
        "audit": {
            "audit_id": "aud-123",
            "identifier_hash": "hash-abc",
            "purpose": "Checking my own footprint",
            "timestamp": "2026-11-28T00:00:00+00:00",
        },
        "matches": [
            {
                "site": "GitHub",
                "category": "coding",
                "status": "found",
                "url": "https://github.com/alice_sec",
                "confidence": {"level": "High", "score": 85},
            }
        ],
        "linked_accounts": [],
        "breach_summary": {"services": []},
    }

    j = ExportService.export_identity_json(sample)
    assert "Matches are leads, not proof of identity." in j
    assert "Checking my own footprint" in j

    c = ExportService.export_identity_csv(sample)
    assert "Matches are leads, not proof of identity." in c
    assert "Checking my own footprint" in c
    assert "GitHub" in c

    pdf_bytes = ExportService.export_identity_pdf(sample)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 500


@pytest.mark.asyncio
async def test_public_rest_api_key_auth_scopes_and_audit():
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

    raw_good_key = "fph_live_testkeyvalid000111222333"
    raw_wrong_scope_key = "fph_live_testkeywrongscope000111"

    async with session_factory() as s:
        u = User(email="apiuser@example.com", hashed_password=hash_password("Pass12345!"), is_active=True)
        s.add(u)
        await s.flush()
        s.add(
            ApiKey(
                user_id=u.id,
                name="CLI Key",
                key_hash=hashlib.sha256(raw_good_key.encode()).hexdigest(),
                key_prefix=raw_good_key[:14],
                scopes="read,scan",
                is_active=True,
            )
        )
        s.add(
            ApiKey(
                user_id=u.id,
                name="Limited Key",
                key_hash=hashlib.sha256(raw_wrong_scope_key.encode()).hexdigest(),
                key_prefix=raw_wrong_scope_key[:14],
                scopes="export",
                is_active=True,
            )
        )
        await s.commit()

    fake_sites = [
        {"name": "GitHub", "uri_check": "https://github.com/{account}", "e_code": 200, "e_string": "ok", "cat": "coding"}
    ]

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/carol":
            return httpx.Response(200, text="ok")
        return httpx.Response(404, text="nope")

    orig_client = httpx.AsyncClient
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Unauthenticated fails 401
        r_noauth = await client.get("/api/v1/identity/username/carol?purpose=CLI+audit+check")
        assert r_noauth.status_code == 401

        # 2. Bad API key fails 401
        r_bad = await client.get(
            "/api/v1/identity/username/carol?purpose=CLI+audit+check",
            headers={"X-API-Key": "fph_live_boguskey"},
        )
        assert r_bad.status_code == 401

        # 3. Wrong scope fails 403
        r_scope = await client.get(
            "/api/v1/identity/username/carol?purpose=CLI+audit+check",
            headers={"X-API-Key": raw_wrong_scope_key},
        )
        assert r_scope.status_code == 403

        # 4. Valid hashed API key succeeds + logs audit + exports work
        with patch("app.modules.identity_username_module.load_whatsmyname_sites", return_value=fake_sites), \
             patch("app.modules.identity_username_module.resolve_and_validate", return_value=["140.82.121.3"]), \
             patch("app.modules.identity_username_module.httpx.AsyncClient", side_effect=lambda *a, **kw: orig_client(**{**kw, "transport": httpx.MockTransport(handler)})), \
             patch("app.modules.identity_enrich_module.safe_get", return_value=httpx.Response(404, json={})):
            r_ok = await client.get(
                "/api/v1/identity/username/carol?purpose=CLI+audit+check",
                headers={"X-API-Key": raw_good_key},
            )
            assert r_ok.status_code == 200
            data = r_ok.json()
            assert data["username"] == "carol"
            assert "leads, not proof" in data["notice"].lower()
            assert len(data["matches"]) == 1

            exp_pdf = await client.post(
                "/api/v1/identity/export?format=pdf",
                json=data,
                headers={"X-API-Key": raw_good_key},
            )
            assert exp_pdf.status_code == 200
            assert exp_pdf.content.startswith(b"%PDF")

    async with session_factory() as s:
        logs = (await s.execute(select(IdentityAuditLog))).scalars().all()
        assert len(logs) == 1
        assert "carol" not in logs[0].identifier_hash

    app.dependency_overrides.clear()
    await engine.dispose()
    try:
        os.remove(db_path)
    except OSError:
        pass
