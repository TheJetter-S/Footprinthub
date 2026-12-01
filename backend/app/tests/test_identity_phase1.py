# =============================================================================
# FootprintHub — Phase 1 Identity Exposure Guardrails Tests
# =============================================================================

import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_db
from app.core.identity_privacy import hash_identifier
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.base import Base
from app.models.identity import (
    IdentityAuditLog,
    IdentityOptOut,
    IdentitySearchHistory,
    IdentityVerificationChallenge,
)
from app.models.user import User


@pytest_asyncio.fixture
async def isolated_env():
    """Spin up an isolated temporary SQLite DB and FastAPI test client."""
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
        user = User(
            email="tester@example.com",
            hashed_password=hash_password("Pass12345!"),
            full_name="Tester",
            is_active=True,
            is_admin=False,
            identity_monthly_quota=10,
        )
        admin = User(
            email="admin@example.com",
            hashed_password=hash_password("Pass12345!"),
            full_name="Admin",
            is_active=True,
            is_admin=True,
            identity_monthly_quota=10,
        )
        s.add_all([user, admin])
        await s.commit()
        user_id, admin_id = user.id, admin.id

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield {
            "client": client,
            "session_factory": session_factory,
            "user_id": user_id,
            "user_headers": {"Authorization": f"Bearer {create_access_token(user_id, 'tester@example.com')}"},
            "admin_id": admin_id,
            "admin_headers": {"Authorization": f"Bearer {create_access_token(admin_id, 'admin@example.com')}"},
        }

    app.dependency_overrides.clear()
    await engine.dispose()
    try:
        os.remove(db_path)
    except OSError:
        pass


@pytest.mark.asyncio
async def test_precheck_and_unverified_gate(isolated_env):
    client = isolated_env["client"]
    headers = isolated_env["user_headers"]

    # Non-identifying email precheck works without verification and marks report locked
    with patch("app.core.identity_privacy._lookup_mx_sync", return_value=["mail.example.com"]):
        pre_email = await client.post(
            "/api/v1/identity/precheck",
            json={"identifier_type": "email", "identifier": "Alice@example.com"},
            headers=headers,
        )
    assert pre_email.status_code == 200
    body_e = pre_email.json()
    assert body_e["syntax_valid"] is True
    assert body_e["mx_valid"] is True
    assert body_e["locked"] is True

    # Non-identifying phone precheck returns validity + region, locked=True
    pre_phone = await client.post(
        "/api/v1/identity/precheck",
        json={"identifier_type": "phone", "identifier": "+16502530000"},
        headers=headers,
    )
    assert pre_phone.status_code == 200
    body_p = pre_phone.json()
    assert body_p["syntax_valid"] is True
    assert body_p["region_code"] == "US"
    assert body_p["locked"] is True
    assert "carrier" not in body_p

    # Unverified email and phone search endpoints MUST reject with 403
    r_e = await client.post(
        "/api/v1/identity/search/email",
        json={"identifier": "alice@example.com", "purpose": "Self-check"},
        headers=headers,
    )
    assert r_e.status_code == 403

    r_p = await client.post(
        "/api/v1/identity/search/phone",
        json={"identifier": "+16502530000", "purpose": "Self-check"},
        headers=headers,
    )
    assert r_p.status_code == 403


@pytest.mark.asyncio
async def test_email_otp_verify_replay_expiry_and_attempt_limits(isolated_env):
    client = isolated_env["client"]
    headers = isolated_env["user_headers"]
    session_factory = isolated_env["session_factory"]
    sent_codes: list[str] = []

    def _capture_email(to_email, subject, body_text, body_html=None):
        m = re.search(r"\b(\d{6})\b", body_text)
        assert m
        sent_codes.append(m.group(1))
        return {"success": True}

    with patch("app.core.identity_privacy.NotificationService.send_smtp_email", side_effect=_capture_email):
        req = await client.post(
            "/api/v1/identity/verify/request",
            json={"identifier_type": "email", "identifier": "owner@example.com"},
            headers=headers,
        )
    assert req.status_code == 200
    assert req.json()["expires_in_seconds"] == 600
    assert req.json()["max_attempts"] == 5
    otp = sent_codes[-1]

    # 1. Confirm wrong OTP fails and decrements attempts; valid OTP succeeds
    bad = await client.post(
        "/api/v1/identity/verify/confirm",
        json={"identifier_type": "email", "identifier": "owner@example.com", "code": "000000" if otp != "000000" else "111111"},
        headers=headers,
    )
    assert bad.status_code == 400
    assert "4 attempts remaining" in bad.json()["detail"]

    ok = await client.post(
        "/api/v1/identity/verify/confirm",
        json={"identifier_type": "email", "identifier": "owner@example.com", "code": otp},
        headers=headers,
    )
    assert ok.status_code == 200
    v_token = ok.json()["verification_token"]

    # 2. Replaying the same OTP code fails
    otp_replay = await client.post(
        "/api/v1/identity/verify/confirm",
        json={"identifier_type": "email", "identifier": "owner@example.com", "code": otp},
        headers=headers,
    )
    assert otp_replay.status_code == 400

    # 3. Purpose validation works, then verified report succeeds ONCE (no-store default)
    missing_purpose = await client.post(
        "/api/v1/identity/search/email",
        json={"identifier": "owner@example.com", "verification_token": v_token, "purpose": "no"},
        headers=headers,
    )
    assert missing_purpose.status_code == 422 or missing_purpose.status_code == 400

    with patch("app.core.identity_privacy._lookup_mx_sync", return_value=["mx.example.com"]):
        report = await client.post(
            "/api/v1/identity/search/email",
            json={"identifier": "owner@example.com", "verification_token": v_token, "purpose": "Auditing my own email"},
            headers=headers,
        )
    assert report.status_code == 200
    r_json = report.json()
    assert r_json["verified"] is True
    assert "leads, not proof" in r_json["notice"].lower()
    assert r_json["audit"]["saved"] is False

    # 4. Replaying the verification_token fails with 403
    replay_tok = await client.post(
        "/api/v1/identity/search/email",
        json={"identifier": "owner@example.com", "verification_token": v_token, "purpose": "Replay check"},
        headers=headers,
    )
    assert replay_tok.status_code == 403

    # 5. Audit & history store ONLY hash (never raw email), and saved_payload is None
    async with session_factory() as s:
        logs = (await s.execute(select(IdentityAuditLog))).scalars().all()
        assert len(logs) == 1
        assert logs[0].identifier_hash == hash_identifier("email", "owner@example.com")
        assert "owner@example.com" not in logs[0].identifier_hash
        hist = (await s.execute(select(IdentitySearchHistory))).scalars().all()
        assert len(hist) == 1
        assert hist[0].saved_payload is None
        assert "owner@example.com" not in hist[0].query_hash

    # 6. Attempt limit lockout (5 wrong tries -> 429)
    with patch("app.core.identity_privacy.NotificationService.send_smtp_email", side_effect=_capture_email):
        await client.post(
            "/api/v1/identity/verify/request",
            json={"identifier_type": "email", "identifier": "lock@example.com"},
            headers=headers,
        )
    wrong_otp = "999999" if sent_codes[-1] != "999999" else "888888"
    for i in range(4):
        r = await client.post(
            "/api/v1/identity/verify/confirm",
            json={"identifier_type": "email", "identifier": "lock@example.com", "code": wrong_otp},
            headers=headers,
        )
        assert r.status_code == 400
    r5 = await client.post(
        "/api/v1/identity/verify/confirm",
        json={"identifier_type": "email", "identifier": "lock@example.com", "code": wrong_otp},
        headers=headers,
    )
    assert r5.status_code == 429

    # 7. Expired code rejected (410)
    with patch("app.core.identity_privacy.NotificationService.send_smtp_email", side_effect=_capture_email):
        req_exp = await client.post(
            "/api/v1/identity/verify/request",
            json={"identifier_type": "email", "identifier": "exp@example.com"},
            headers=headers,
        )
    chal_id = req_exp.json()["challenge_id"]
    async with session_factory() as s:
        await s.execute(
            update(IdentityVerificationChallenge)
            .where(IdentityVerificationChallenge.id == chal_id)
            .values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
        )
        await s.commit()

    exp_resp = await client.post(
        "/api/v1/identity/verify/confirm",
        json={"identifier_type": "email", "identifier": "exp@example.com", "code": sent_codes[-1]},
        headers=headers,
    )
    assert exp_resp.status_code == 410


@pytest.mark.asyncio
async def test_smtp_delivery_errors_and_simulated_flag(isolated_env):
    client = isolated_env["client"]
    headers = isolated_env["user_headers"]

    # If real SMTP fails, endpoint returns 502 instead of falsely reporting success
    with patch(
        "app.core.identity_privacy.NotificationService.send_smtp_email",
        return_value={"success": False, "channel": "smtp", "error": "Authentication failed"},
    ):
        err_resp = await client.post(
            "/api/v1/identity/verify/request",
            json={"identifier_type": "email", "identifier": "smtperr@example.com"},
            headers=headers,
        )
    assert err_resp.status_code == 502

    # When unconfigured (simulated=True) in dev mode, response explicitly flags simulated=True
    with patch(
        "app.core.identity_privacy.NotificationService.send_smtp_email",
        return_value={"success": True, "channel": "smtp", "simulated": True, "recipient": "sim@example.com"},
    ):
        sim_resp = await client.post(
            "/api/v1/identity/verify/request",
            json={"identifier_type": "email", "identifier": "sim@example.com"},
            headers=headers,
        )
    assert sim_resp.status_code == 200
    assert sim_resp.json()["simulated"] is True
    assert "not configured" in sim_resp.json()["message"].lower()


@pytest.mark.asyncio
async def test_opt_out_quota_and_history_controls(isolated_env):
    client = isolated_env["client"]
    headers = isolated_env["user_headers"]
    session_factory = isolated_env["session_factory"]
    sent_codes: list[str] = []

    def _capture_email(to_email, subject, body_text, body_html=None):
        sent_codes.append(re.search(r"\b(\d{6})\b", body_text).group(1))
        return {"success": True}

    # Opt-out email flow (works even without login)
    with patch("app.core.identity_privacy.NotificationService.send_smtp_email", side_effect=_capture_email):
        r1 = await client.post("/api/v1/identity/opt-out/request", json={"email": "private@example.com"})
    assert r1.status_code == 200
    r2 = await client.post(
        "/api/v1/identity/opt-out/confirm",
        json={"email": "private@example.com", "code": sent_codes[-1], "reason": "Privacy"},
    )
    assert r2.status_code == 200 and r2.json()["opted_out"] is True

    # Future verification / search for opted-out email is blocked with 403
    blocked = await client.post(
        "/api/v1/identity/verify/request",
        json={"identifier_type": "email", "identifier": "private@example.com"},
        headers=headers,
    )
    assert blocked.status_code == 403

    # History toggle off prevents storing entries; clear removes all entries
    async with session_factory() as s:
        await s.execute(update(User).where(User.id == isolated_env["user_id"]).values(identity_monthly_quota=1))
        await s.commit()

    with patch("app.core.identity_privacy.NotificationService.send_smtp_email", side_effect=_capture_email), \
         patch("app.core.identity_privacy._lookup_mx_sync", return_value=["mx.example.com"]):
        await client.post(
            "/api/v1/identity/verify/request",
            json={"identifier_type": "email", "identifier": "q1@example.com"},
            headers=headers,
        )
        tok1 = (
            await client.post(
                "/api/v1/identity/verify/confirm",
                json={"identifier_type": "email", "identifier": "q1@example.com", "code": sent_codes[-1]},
                headers=headers,
            )
        ).json()["verification_token"]
        ok1 = await client.post(
            "/api/v1/identity/search/email",
            json={"identifier": "q1@example.com", "verification_token": tok1, "purpose": "Quota test 1"},
            headers=headers,
        )
        assert ok1.status_code == 200

        # 2nd search exceeds monthly quota=1 -> 429
        await client.post(
            "/api/v1/identity/verify/request",
            json={"identifier_type": "email", "identifier": "q2@example.com"},
            headers=headers,
        )
        tok2 = (
            await client.post(
                "/api/v1/identity/verify/confirm",
                json={"identifier_type": "email", "identifier": "q2@example.com", "code": sent_codes[-1]},
                headers=headers,
            )
        ).json()["verification_token"]
        q_exceeded = await client.post(
            "/api/v1/identity/search/email",
            json={"identifier": "q2@example.com", "verification_token": tok2, "purpose": "Quota test 2"},
            headers=headers,
        )
        assert q_exceeded.status_code == 429

    # History off toggle + delete/clear endpoints
    hist_list = await client.get("/api/v1/identity/history", headers=headers)
    assert len(hist_list.json()["items"]) == 1
    entry_id = hist_list.json()["items"][0]["id"]
    del_one = await client.delete(f"/api/v1/identity/history/{entry_id}", headers=headers)
    assert del_one.status_code == 200
    pref = await client.patch("/api/v1/identity/history/preference", json={"enabled": False}, headers=headers)
    assert pref.json()["history_enabled"] is False
    clr = await client.delete("/api/v1/identity/history", headers=headers)
    assert clr.status_code == 200


@pytest.mark.asyncio
async def test_admin_domain_dns_txt_verification(isolated_env):
    client = isolated_env["client"]
    user_headers = isolated_env["user_headers"]
    admin_headers = isolated_env["admin_headers"]

    # Non-admin blocked (403)
    non_admin = await client.post(
        "/api/v1/identity/domain/challenge",
        json={"domain": "corp.example.com"},
        headers=user_headers,
    )
    assert non_admin.status_code == 403

    # Admin requests TXT challenge
    chal = await client.post(
        "/api/v1/identity/domain/challenge",
        json={"domain": "corp.example.com"},
        headers=admin_headers,
    )
    assert chal.status_code == 200
    txt_val = chal.json()["txt_value"]

    # Must confirm employee notice
    no_notice = await client.post(
        "/api/v1/identity/domain/verify",
        json={"domain": "corp.example.com", "employee_notice_confirmed": False},
        headers=admin_headers,
    )
    assert no_notice.status_code == 400

    with patch("app.core.identity_privacy._lookup_txt_sync", return_value=[txt_val]):
        verified = await client.post(
            "/api/v1/identity/domain/verify",
            json={"domain": "corp.example.com", "employee_notice_confirmed": True},
            headers=admin_headers,
        )
    assert verified.status_code == 200
    assert verified.json()["verified"] is True
