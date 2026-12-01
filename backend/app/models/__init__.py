# =============================================================================
# FootprintHub — Models Package
# =============================================================================
# Import all models here so Alembic can discover them.
# =============================================================================

from app.models.base import Base, TimestampMixin
from app.models.user import User
from app.models.scan import Scan
from app.models.result import ModuleResult
from app.models.finding import Finding
from app.models.api_key import ApiKey
from app.models.identity import (
    IdentityVerificationChallenge,
    IdentityConsumedToken,
    VerifiedDomain,
    IdentityAuditLog,
    IdentitySearchHistory,
    IdentityOptOut,
)

__all__ = [
    "Base",
    "TimestampMixin",
    "User",
    "Scan",
    "ModuleResult",
    "Finding",
    "ApiKey",
    "IdentityVerificationChallenge",
    "IdentityConsumedToken",
    "VerifiedDomain",
    "IdentityAuditLog",
    "IdentitySearchHistory",
    "IdentityOptOut",
]
