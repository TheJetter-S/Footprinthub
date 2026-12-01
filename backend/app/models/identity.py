# =============================================================================
# FootprintHub — Identity Exposure Models
# =============================================================================
# Stores verification challenges, single-use token consumption, DNS domain proofs,
# privacy-preserving audit logs (identifier hashes only), optional history,
# and the email opt-out registry.
# =============================================================================

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


def _new_uuid() -> str:
    return str(uuid.uuid4())


class IdentityVerificationChallenge(Base, TimestampMixin):
    """Short-lived OTP challenge for verifying ownership or opt-out of an identifier."""

    __tablename__ = "identity_verification_challenges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True
    )
    scope: Mapped[str] = mapped_column(
        String(20), nullable=False, default="ownership",
        comment="ownership | optout",
    )
    identifier_type: Mapped[str] = mapped_column(
        String(20), nullable=False,
        comment="email | phone",
    )
    identifier_hash: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True,
        comment="HMAC-SHA256 hash of normalized identifier; raw identifier is never persisted",
    )
    code_hash: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="HMAC-SHA256 hash of the 6-digit OTP",
    )
    provider: Mapped[str] = mapped_column(
        String(32), nullable=False, default="smtp",
        comment="smtp | twilio_verify | local_otp",
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class IdentityConsumedToken(Base, TimestampMixin):
    """Single-use tracker for verified ownership JWT JTIs to prevent token replay."""

    __tablename__ = "identity_consumed_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    jti: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    identifier_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class VerifiedDomain(Base, TimestampMixin):
    """Admin-verified organization domain via DNS TXT record."""

    __tablename__ = "identity_verified_domains"
    __table_args__ = (UniqueConstraint("user_id", "domain", name="uq_identity_user_domain"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    txt_token: Mapped[str] = mapped_column(String(128), nullable=False)
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    employee_notice_confirmed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class IdentityAuditLog(Base, TimestampMixin):
    """
    Mandatory audit trail & quota ledger for every identity exposure search.
    Stores ONLY identifier hashes — never raw email/phone/username values.
    """

    __tablename__ = "identity_audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    client_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    identifier_type: Mapped[str] = mapped_column(
        String(20), nullable=False,
        comment="username | email | phone | org_domain",
    )
    identifier_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    purpose: Mapped[str] = mapped_column(String(255), nullable=False)
    quota_month: Mapped[str] = mapped_column(
        String(7), nullable=False, index=True,
        comment="YYYY-MM bucket for monthly quota tracking",
    )


class IdentitySearchHistory(Base, TimestampMixin):
    """
    Optional minimal history ledger for identity searches.
    Results payload is NULL unless the user explicitly sets save_results=True.
    """

    __tablename__ = "identity_search_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    identifier_type: Mapped[str] = mapped_column(String(20), nullable=False)
    query_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    save_results: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    saved_payload: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True, default=None)


class IdentityOptOut(Base, TimestampMixin):
    """Verified opt-out registry blocking searches on specific email hashes."""

    __tablename__ = "identity_opt_outs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    identifier_type: Mapped[str] = mapped_column(String(20), nullable=False, default="email")
    identifier_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    reason: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
