# =============================================================================
# FootprintHub Backend — Application Configuration
# =============================================================================
# Loads all settings from environment variables / .env file using Pydantic.
# The .env file is searched from this file's location upward so that running
# from backend/ or the project root both work.
# =============================================================================

import os
from pathlib import Path
from pydantic_settings import BaseSettings
from pydantic import field_validator, model_validator
from typing import Optional

# Resolve project root: walk up from this file until we find .env
_here = Path(__file__).resolve().parent
_env_file = ".env"  # fallback
for _parent in [_here, _here.parent, _here.parent.parent]:
    _candidate = _parent / ".env"
    if _candidate.exists():
        _env_file = str(_candidate)
        break


class Settings(BaseSettings):
    """Central configuration loaded from environment variables."""

    # ── Database ─────────────────────────────────────────────────────────────
    # Default to SQLite so the app works with zero external services
    DATABASE_URL: str = "sqlite+aiosqlite:///./footprinthub.db"

    # ── Redis ────────────────────────────────────────────────────────────────
    REDIS_URL: str = "redis://localhost:6379/0"

    # ── JWT ──────────────────────────────────────────────────────────────────
    JWT_SECRET_KEY: str = "change-this-to-a-random-64-char-hex-string"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # ── API Keys (optional — modules degrade gracefully) ────────────────────
    SHODAN_API_KEY: Optional[str] = None
    CENSYS_API_ID: Optional[str] = None
    CENSYS_API_SECRET: Optional[str] = None
    VIRUSTOTAL_API_KEY: Optional[str] = None
    SECURITYTRAILS_API_KEY: Optional[str] = None
    HUNTER_IO_API_KEY: Optional[str] = None
    HIBP_API_KEY: Optional[str] = None
    OSINT_INDUSTRIES_API_KEY: Optional[str] = None
    EPIEOS_API_KEY: Optional[str] = None
    GOOGLE_SAFE_BROWSING_API_KEY: Optional[str] = None
    GITHUB_TOKEN: Optional[str] = None
    SEARCH_PROVIDER: str = "auto"
    BRAVE_API_KEY: Optional[str] = None
    SERPAPI_KEY: Optional[str] = None
    BING_SEARCH_API_KEY: Optional[str] = None
    PEOPLE_DATA_API_KEY: Optional[str] = None
    PEOPLE_DATA_API_URL: Optional[str] = None

    # ── Identity Exposure & Guardrails ──────────────────────────────────────
    IDENTITY_MONTHLY_QUOTA_DEFAULT: int = 100
    IDENTITY_OTP_TTL_MINUTES: int = 10
    IDENTITY_OTP_MAX_ATTEMPTS: int = 5
    ENABLE_REGISTRATION_CHECK_PROVIDER: bool = False
    ENABLE_DEEP_SOCIAL_ENRICHMENT: bool = False
    IDENTITY_DISABLED_PLUGINS: str = ""
    IDENTITY_DISCOVERY_CONCURRENCY: int = 20
    IDENTITY_DISCOVERY_CACHE_TTL: int = 86400
    WHATSMYNAME_DATA_URL: str = (
        "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
    )
    WHATSMYNAME_CACHE_TTL_SECONDS: int = 604800  # 7 days
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: int = 587
    SMTP_USER: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    EMAILS_FROM: str = "alerts@footprinthub.com"
    TWILIO_ACCOUNT_SID: Optional[str] = None
    TWILIO_AUTH_TOKEN: Optional[str] = None
    TWILIO_VERIFY_SERVICE_SID: Optional[str] = None
    PHONE_BREACH_API_URL: Optional[str] = None
    PHONE_BREACH_API_KEY: Optional[str] = None

    # ── Rate Limiting ───────────────────────────────────────────────────────
    RATE_LIMIT_PER_MINUTE: int = 10

    # ── Scan Defaults ───────────────────────────────────────────────────────
    DEFAULT_MODULE_TIMEOUT: int = 60
    MAX_RESPONSE_SIZE_BYTES: int = 10_485_760  # 10 MB
    CACHE_TTL_SECONDS: int = 86400  # 24 hours

    # ── Application ─────────────────────────────────────────────────────────
    BACKEND_CORS_ORIGINS: str = "http://localhost:3000,http://localhost:5173"
    APP_ENV: str = "development"

    @model_validator(mode="after")
    def resolve_database_url(self) -> "Settings":
        """Adapt SQLite/Postgres URLs cleanly for local dev and Vercel Serverless."""
        url = (self.DATABASE_URL or "").strip()
        is_vercel = bool(os.environ.get("VERCEL"))
        default_sqlite = "sqlite+aiosqlite:///./footprinthub.db"

        if not url or (is_vercel and url == default_sqlite):
            pg_env = os.environ.get("POSTGRES_URL") or os.environ.get("POSTGRES_PRISMA_URL")
            if pg_env:
                url = pg_env.strip()
            elif is_vercel:
                self.DATABASE_URL = "sqlite+aiosqlite:////tmp/footprinthub.db"
                return self
            else:
                self.DATABASE_URL = default_sqlite
                return self

        if url.startswith("postgres://"):
            url = "postgresql+asyncpg://" + url[len("postgres://"):]
        elif url.startswith("postgresql://"):
            url = "postgresql+asyncpg://" + url[len("postgresql://"):]

        if "postgresql+asyncpg://" in url and "sslmode=" in url:
            url = url.replace("sslmode=", "ssl=")
        self.DATABASE_URL = url
        return self

    @field_validator("BACKEND_CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: str) -> str:
        """Keep as string; we'll split in main.py when adding CORS middleware."""
        return v

    @property
    def cors_origins_list(self) -> list[str]:
        """Return CORS origins as a list, including active Vercel deployment hosts."""
        origins = [origin.strip() for origin in self.BACKEND_CORS_ORIGINS.split(",") if origin.strip()]
        for env_key in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
            host = (os.environ.get(env_key) or "").strip()
            if host:
                origin = host if host.startswith(("http://", "https://")) else f"https://{host}"
                if origin not in origins:
                    origins.append(origin)
        return origins

    class Config:
        env_file = _env_file
        env_file_encoding = "utf-8"
        case_sensitive = True
        extra = "ignore"  # ignore Docker-only vars like POSTGRES_USER


# Singleton instance — import this everywhere
settings = Settings()
