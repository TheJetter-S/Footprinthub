# =============================================================================
# FootprintHub — API Dependencies
# =============================================================================
# FastAPI dependency injection for database sessions, auth, and rate limiting.
# =============================================================================

import hashlib
import os
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.rate_limiter import rate_limiter
from app.core.security import decode_token, hash_password
from app.models.api_key import ApiKey
from app.models.base import get_db_session
from app.models.user import User

# Bearer token scheme for Swagger UI integration
bearer_scheme = HTTPBearer(auto_error=False)


async def get_db(session: AsyncSession = Depends(get_db_session)) -> AsyncSession:
    """Provide a database session."""
    return session


async def resolve_or_rehydrate_user(
    db: AsyncSession,
    user_id: str,
    email: Optional[str] = None,
) -> Optional[User]:
    """
    Look up user by ID; on Vercel with ephemeral /tmp SQLite (no Postgres),
    rehydrate a cryptographically signed JWT user across serverless instances
    instead of raising false 401 session-expired errors mid-scan.
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is not None:
        return user

    if not (os.environ.get("VERCEL") and "sqlite" in settings.DATABASE_URL):
        return None

    clean_email = (email or "").strip().lower()
    if clean_email:
        by_email = await db.execute(select(User).where(User.email == clean_email))
        existing = by_email.scalar_one_or_none()
        if existing is not None:
            return existing

    rehydrated_email = clean_email or f"session-{str(user_id)[:8]}@vercel.local"
    user = User(
        id=str(user_id),
        email=rehydrated_email,
        hashed_password=hash_password(str(user_id)),
        full_name="FootprintHub User",
        is_active=True,
        is_admin=(rehydrated_email == "admin@footprinthub.com"),
    )
    db.add(user)
    try:
        await db.flush()
    except Exception:
        await db.rollback()
        retry = await db.execute(select(User).where(User.id == user_id))
        return retry.scalar_one_or_none()
    return user


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """
    Extract and validate the JWT token from the Authorization header.
    Returns the authenticated User or raises 401.
    """
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_token(credentials.credentials)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type — expected access token",
        )

    # User IDs are stored/compared as plain strings (UUID format with dashes)
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

    user = await resolve_or_rehydrate_user(db, str(user_id), email=payload.get("email"))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    return user


async def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> Optional[User]:
    """Like get_current_user but returns None instead of raising 401."""
    if credentials is None:
        return None
    try:
        return await get_current_user(credentials, db)
    except HTTPException:
        return None


async def check_rate_limit(request: Request) -> None:
    """Rate-limit middleware dependency."""
    identifier = request.client.host if request.client else "unknown"
    await rate_limiter.check(identifier)


def get_client_ip(request: Request) -> str:
    """Extract the client IP from the request, respecting X-Forwarded-For."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _scope_allows(scopes_csv: str, required_scope: str) -> bool:
    scopes = {s.strip().lower() for s in (scopes_csv or "").split(",") if s.strip()}
    if "admin" in scopes or "*" in scopes:
        return True
    req = required_scope.lower().strip()
    if req in scopes:
        return True
    base = req.split(":", 1)[0]
    return base in scopes


def require_user_or_api_key(required_scope: str = "read"):
    """
    Authenticate either via standard JWT Bearer token or a hashed API key
    (`X-API-Key: fph_live_...` or `Authorization: Bearer fph_live_...`).
    Enforces scope and per-key rate limits.
    """

    async def _dependency(
        request: Request,
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
        db: AsyncSession = Depends(get_db),
    ) -> User:
        raw_api_key = request.headers.get("x-api-key")
        if not raw_api_key and credentials and credentials.credentials.startswith("fph_"):
            raw_api_key = credentials.credentials

        if raw_api_key:
            key_hash = hashlib.sha256(raw_api_key.strip().encode("utf-8")).hexdigest()
            res = await db.execute(
                select(ApiKey).where(ApiKey.key_hash == key_hash, ApiKey.is_active == True)  # noqa: E712
            )
            key_obj = res.scalar_one_or_none()
            if not key_obj:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or revoked API key",
                )
            now = datetime.now(timezone.utc)
            if key_obj.expires_at:
                exp = key_obj.expires_at.replace(tzinfo=timezone.utc) if key_obj.expires_at.tzinfo is None else key_obj.expires_at
                if now > exp:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="API key has expired",
                    )
            if not _scope_allows(key_obj.scopes, required_scope):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"API key lacks required scope '{required_scope}'",
                )
            await rate_limiter.check(f"apikey:{key_obj.id}")
            key_obj.last_used_at = now
            user_res = await db.execute(select(User).where(User.id == key_obj.user_id))
            user = user_res.scalar_one_or_none()
            if not user or not user.is_active:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="API key owner not found or inactive",
                )
            await db.commit()
            return user

        return await get_current_user(credentials=credentials, db=db)

    return _dependency
