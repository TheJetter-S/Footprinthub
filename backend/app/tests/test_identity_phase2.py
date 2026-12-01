# =============================================================================
# FootprintHub — Phase 2 Identity Username Enumeration & Streaming Tests
# =============================================================================

import os
import tempfile
from unittest.mock import patch

import httpx
import pytest
import pytest_asyncio
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_db
from app.core.security import create_access_token, hash_password
from app.core.ssrf_guard import SSRFError
from app.main import app
from app.models.base import Base
from app.models.user import User
from app.modules.identity_username_module import (
    IdentityUsernameModule,
    evaluate_detection_rule,
)


class _FakeResp:
    def __init__(self, status_code: int, text: str = ""):
        self.status_code = status_code
        self.text = text


def test_detection_rules_status_and_strings():
    github_rule = {
        "name": "GitHub",
        "e_code": 200,
        "e_string": "github.com",
        "m_code": 404,
        "m_string": "Not Found",
    }
    assert evaluate_detection_rule(github_rule, 200, "<html>github.com/alice</html>") is True
    assert evaluate_detection_rule(github_rule, 404, "Not Found") is False
    # Soft 404 where status is 200 but m_string is present
    hn_rule = {
        "name": "HackerNews",
        "e_code": 200,
        "e_string": "created:",
        "m_code": 200,
        "m_string": "No such user.",
    }
    assert evaluate_detection_rule(hn_rule, 200, "created: 2020-01-01") is True
    assert evaluate_detection_rule(hn_rule, 200, "No such user.") is False


@pytest.mark.asyncio
async def test_username_random_control_excludes_false_positive_site():
    sites = [
        {
            "name": "CleanSite",
            "uri_check": "https://clean.example/{account}",
            "e_code": 200,
            "e_string": "profile",
            "m_code": 404,
            "m_string": "not found",
            "cat": "social",
        },
        {
            "name": "BrokenCatchAll",
            "uri_check": "https://catchall.example/{account}",
            "e_code": 200,
            "e_string": "welcome",
            "m_code": 404,
            "m_string": "never-appears",
            "cat": "social",
        },
        {
            "name": "SSRFPrivate",
            "uri_check": "http://127.0.0.1/{account}",
            "e_code": 200,
            "cat": "internal",
        },
    ]

    async def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        if host == "clean.example":
            if path == "/alice":
                return httpx.Response(200, text="<html>alice profile</html>")
            return httpx.Response(404, text="not found")
        if host == "catchall.example":
            # Catch-all returns 200 + 'welcome' for EVERY handle including nonexistent control!
            return httpx.Response(200, text="<html>welcome profile page</html>")
        return httpx.Response(404, text="")

    transport = httpx.MockTransport(handler)
    events: list[dict] = []

    with patch("app.modules.identity_username_module.resolve_and_validate") as mock_res:
        def _resolve_side_effect(hostname: str):
            if hostname == "127.0.0.1":
                raise SSRFError("Blocked loopback")
            return ["93.184.216.34"]

        mock_res.side_effect = _resolve_side_effect

        # Inject MockTransport cleanly by subclassing AsyncClient inside module check
        orig_client = httpx.AsyncClient

        def _mock_client_factory(*args, **kwargs):
            kwargs["transport"] = transport
            return orig_client(*args, **kwargs)

        with patch("app.modules.identity_username_module.httpx.AsyncClient", side_effect=_mock_client_factory):
            mod = IdentityUsernameModule(concurrency=4, per_site_timeout=3.0)
            res = await mod.run("alice", sites=sites, on_event=lambda e: events.append(e))

    assert res.status == "success"
    assert res.data["found_count"] == 1
    assert [m["site"] for m in res.data["matches"]] == ["CleanSite"]
    assert "BrokenCatchAll" in res.data["excluded_unreliable_sites"]
    # Every site streamed an event including SSRF error for loopback
    statuses_by_site = {e["site"]: e["status"] for e in events}
    assert statuses_by_site["CleanSite"] == "found"
    assert statuses_by_site["BrokenCatchAll"] == "excluded_unreliable"
    assert statuses_by_site["SSRFPrivate"] == "error"


@pytest.mark.asyncio
async def test_username_search_endpoint_sync_and_purpose_audit():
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
        user = User(email="u2@example.com", hashed_password=hash_password("Pass12345!"), is_active=True)
        s.add(user)
        await s.commit()
        user_id = user.id

    headers = {"Authorization": f"Bearer {create_access_token(user_id, 'u2@example.com')}"}
    fake_sites = [
        {"name": "GitHub", "uri_check": "https://github.com/{account}", "e_code": 200, "e_string": "ok", "cat": "coding"}
    ]

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bob":
            return httpx.Response(200, text="ok")
        return httpx.Response(404, text="missing")

    orig_client = httpx.AsyncClient
    with patch("app.modules.identity_username_module.load_whatsmyname_sites", return_value=fake_sites), \
         patch("app.modules.identity_username_module.resolve_and_validate", return_value=["140.82.121.3"]), \
         patch("app.modules.identity_username_module.httpx.AsyncClient", side_effect=lambda *a, **kw: orig_client(**{**kw, "transport": httpx.MockTransport(handler)})):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/identity/search/username",
                json={"username": "bob", "purpose": "Checking my handle", "sync": True},
                headers=headers,
            )

    assert resp.status_code == 200
    data = resp.json()
    assert data["found_count"] == 1
    assert data["matches"][0]["site"] == "GitHub"
    assert "WhatsMyName" in data["attribution"]
    assert "leads, not proof" in data["notice"].lower()

    app.dependency_overrides.clear()
    await engine.dispose()
    try:
        os.remove(db_path)
    except OSError:
        pass
