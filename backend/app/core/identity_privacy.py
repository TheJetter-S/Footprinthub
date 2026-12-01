# =============================================================================
# FootprintHub — Identity Exposure Privacy, Verification, Opt-Out & Quota Guard
# =============================================================================
# Enforces mandatory access controls for Identity Exposure searches:
#   - Salted HMAC-SHA256 identifier hashing (never persists raw PII in logs)
#   - Non-identifying syntax / MX / region pre-checks before verification
#   - 6-digit OTP ownership verification (10-min TTL, max 5 attempts, no replay)
#   - Single-use scoped verification JWT (JTI replay prevention)
#   - DNS TXT domain ownership verification for Admin Organization Mode
#   - Verified email Opt-Out registry checked before every search
#   - Ephemeral no-store defaults + monthly quota tracking
# =============================================================================

import asyncio
import hashlib
import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import dns.resolver
import httpx
import jwt
import phonenumbers
from email_validator import EmailNotValidError, validate_email
from fastapi import HTTPException, status
from phonenumbers import geocoder
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.notification_service import NotificationService
from app.core.rate_limiter import rate_limiter
from app.core.safe_request import USER_AGENT, SSRFSafeTransport
from app.core.security import decode_token
from app.core.ssrf_guard import validate_domain
from app.models.identity import (
    IdentityAuditLog,
    IdentityConsumedToken,
    IdentityOptOut,
    IdentitySearchHistory,
    IdentityVerificationChallenge,
    VerifiedDomain,
)
from app.models.user import User

logger = logging.getLogger(__name__)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")
OTP_RE = re.compile(r"^\d{6}$")
LEADS_DISCLAIMER = (
    "Matches are leads, not proof of identity. Public accounts sharing a handle or email "
    "may belong to unrelated individuals."
)


def _as_utc(dt: datetime) -> datetime:
    """Ensure SQLite-returned naive datetimes are compared cleanly as UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def current_quota_month(now: Optional[datetime] = None) -> tuple[str, datetime]:
    """Return (YYYY-MM, reset_at_utc) for the active billing/quota calendar month."""
    ref = now or datetime.now(timezone.utc)
    month_key = ref.strftime("%Y-%m")
    if ref.month == 12:
        reset_at = datetime(ref.year + 1, 1, 1, tzinfo=timezone.utc)
    else:
        reset_at = datetime(ref.year, ref.month + 1, 1, tzinfo=timezone.utc)
    return month_key, reset_at


def normalize_identifier(
    identifier_type: str, raw_value: str, default_region: str = "US"
) -> str:
    """Normalize an identifier canonically before hashing or verification."""
    val = (raw_value or "").strip()
    if not val:
        raise ValueError("Identifier cannot be empty")

    id_type = identifier_type.lower().strip()
    if id_type == "username":
        clean = val.lstrip("@").strip().lower()
        if not USERNAME_RE.match(clean):
            raise ValueError(
                "Username must be 2-64 characters using letters, numbers, '.', '_' or '-'"
            )
        return clean

    if id_type == "email":
        try:
            parsed = validate_email(val, check_deliverability=False)
            return parsed.normalized.lower()
        except EmailNotValidError as exc:
            raise ValueError(f"Invalid email address syntax: {exc}") from exc

    if id_type == "phone":
        try:
            parsed_num = phonenumbers.parse(
                val, None if val.startswith("+") else default_region
            )
            if not phonenumbers.is_possible_number(parsed_num):
                raise ValueError("Phone number length/structure is not valid")
            return phonenumbers.format_number(
                parsed_num, phonenumbers.PhoneNumberFormat.E164
            )
        except phonenumbers.NumberParseException as exc:
            raise ValueError(f"Invalid phone number format: {exc}") from exc

    if id_type == "org_domain":
        return validate_domain(val)

    raise ValueError(f"Unsupported identifier type: {identifier_type}")


def hash_identifier(
    identifier_type: str, raw_value: str, default_region: str = "US"
) -> str:
    """
    Compute deterministic keyed HMAC-SHA256 hash of a normalized identifier.
    Logs, audit records, opt-outs, and history store ONLY this digest.
    """
    norm = normalize_identifier(identifier_type, raw_value, default_region=default_region)
    key = settings.JWT_SECRET_KEY.encode("utf-8")
    msg = f"{identifier_type.lower().strip()}:{norm}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _hash_otp(code: str, identifier_hash: str) -> str:
    key = settings.JWT_SECRET_KEY.encode("utf-8")
    msg = f"otp:{identifier_hash}:{code.strip()}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _lookup_mx_sync(domain: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 4.0
    answers = resolver.resolve(domain, "MX")
    hosts = sorted(
        [(int(r.preference), str(r.exchange).rstrip(".")) for r in answers],
        key=lambda x: x[0],
    )
    return [h for _, h in hosts if h]


def _lookup_txt_sync(fqdn: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 4.0
    answers = resolver.resolve(fqdn, "TXT")
    records: list[str] = []
    for rdata in answers:
        txt = "".join(
            part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
            for part in getattr(rdata, "strings", [])
        ) or str(rdata).strip('"')
        if txt:
            records.append(txt)
    return records


async def non_identifying_email_precheck(raw_email: str) -> dict[str, Any]:
    """Non-identifying syntax + MX check allowed before ownership verification."""
    try:
        parsed = validate_email(raw_email.strip(), check_deliverability=False)
        norm_email = parsed.normalized.lower()
        domain = parsed.domain.lower()
    except EmailNotValidError as exc:
        return {
            "identifier_type": "email",
            "syntax_valid": False,
            "domain": None,
            "mx_valid": False,
            "mx_hosts": [],
            "locked": True,
            "error": str(exc),
            "reason": (
                "Full email exposure reports are locked until you verify ownership via OTP "
                "so this tool cannot be used to investigate other people."
            ),
            "notice": LEADS_DISCLAIMER,
        }

    mx_hosts: list[str] = []
    mx_valid = False
    try:
        mx_hosts = await asyncio.to_thread(_lookup_mx_sync, domain)
        mx_valid = len(mx_hosts) > 0
    except Exception:
        mx_valid = False

    return {
        "identifier_type": "email",
        "normalized_preview": norm_email,
        "syntax_valid": True,
        "domain": domain,
        "mx_valid": mx_valid,
        "mx_hosts": mx_hosts[:5],
        "locked": True,
        "reason": (
            "Full breach history, Gravatar, and GitHub attribution remain locked until you prove "
            "you own this email address with the 6-digit verification code."
        ),
        "notice": LEADS_DISCLAIMER,
    }


def non_identifying_phone_precheck(
    raw_phone: str, default_region: str = "US"
) -> dict[str, Any]:
    """Non-identifying format and region check allowed before SMS OTP verification."""
    try:
        parsed = phonenumbers.parse(
            raw_phone.strip(), None if raw_phone.strip().startswith("+") else default_region
        )
        possible = phonenumbers.is_possible_number(parsed)
        valid = phonenumbers.is_valid_number(parsed)
        region_code = phonenumbers.region_code_for_number(parsed) or ""
        region_desc = geocoder.description_for_number(parsed, "en") or region_code
        e164 = (
            phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
            if possible
            else None
        )
        return {
            "identifier_type": "phone",
            "syntax_valid": bool(valid),
            "possible": bool(possible),
            "e164": e164,
            "region_code": region_code,
            "region": region_desc or "Unknown",
            "locked": True,
            "reason": (
                "Carrier, line type, and breach checks are locked until SMS OTP verification "
                "confirms you control this phone number."
            ),
            "notice": LEADS_DISCLAIMER,
        }
    except phonenumbers.NumberParseException as exc:
        return {
            "identifier_type": "phone",
            "syntax_valid": False,
            "possible": False,
            "e164": None,
            "region_code": "",
            "region": "Unknown",
            "locked": True,
            "error": str(exc),
            "reason": "Full phone exposure reports are locked until SMS ownership verification.",
            "notice": LEADS_DISCLAIMER,
        }


async def check_not_opted_out(
    db: AsyncSession, identifier_type: str, raw_value: str, default_region: str = "US"
) -> str:
    """Normalize + hash identifier and raise 403 if present in the opt-out registry."""
    try:
        id_hash = hash_identifier(identifier_type, raw_value, default_region=default_region)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    res = await db.execute(
        select(IdentityOptOut).where(
            IdentityOptOut.identifier_hash == id_hash,
            IdentityOptOut.identifier_type == identifier_type.lower().strip(),
        )
    )
    if res.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This identifier is registered in the FootprintHub Opt-Out Registry and cannot be searched.",
        )
    return id_hash


async def _send_twilio_verify_sms(e164_phone: str) -> bool:
    """Trigger SMS OTP via Twilio Verify v2 API when configured."""
    sid = settings.TWILIO_ACCOUNT_SID
    token = settings.TWILIO_AUTH_TOKEN
    svc = settings.TWILIO_VERIFY_SERVICE_SID
    if not (sid and token and svc):
        return False

    url = f"https://verify.twilio.com/v2/Services/{svc}/Verifications"
    async with httpx.AsyncClient(
        transport=SSRFSafeTransport(), timeout=httpx.Timeout(10.0)
    ) as client:
        resp = await client.post(
            url,
            auth=(sid, token),
            headers={"User-Agent": USER_AGENT},
            data={"To": e164_phone, "Channel": "sms"},
        )
        if resp.status_code >= 400:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"SMS verification provider rejected request (HTTP {resp.status_code})",
            )
    return True


async def _check_twilio_verify_sms(e164_phone: str, code: str) -> bool:
    """Check SMS OTP via Twilio Verify v2 VerificationCheck API."""
    sid = settings.TWILIO_ACCOUNT_SID
    token = settings.TWILIO_AUTH_TOKEN
    svc = settings.TWILIO_VERIFY_SERVICE_SID
    if not (sid and token and svc):
        return False

    url = f"https://verify.twilio.com/v2/Services/{svc}/VerificationCheck"
    async with httpx.AsyncClient(
        transport=SSRFSafeTransport(), timeout=httpx.Timeout(10.0)
    ) as client:
        resp = await client.post(
            url,
            auth=(sid, token),
            headers={"User-Agent": USER_AGENT},
            data={"To": e164_phone, "Code": code},
        )
        if resp.status_code >= 400:
            return False
        body = resp.json()
        return body.get("status") == "approved"


async def send_otp_challenge(
    db: AsyncSession,
    *,
    user_id: Optional[str],
    scope: str,
    identifier_type: str,
    raw_value: str,
    default_region: str = "US",
) -> dict[str, Any]:
    """
    Create a 6-digit OTP verification challenge (10-min TTL, max 5 attempts)
    and dispatch via SMTP email or SMS provider. Raw OTP is NEVER returned in HTTP JSON.
    """
    id_type = identifier_type.lower().strip()
    if id_type not in ("email", "phone"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OTP verification applies only to email or phone identifiers.",
        )

    try:
        norm = normalize_identifier(id_type, raw_value, default_region=default_region)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    id_hash = hash_identifier(id_type, norm, default_region=default_region)
    await rate_limiter.check(f"otp:{user_id or 'anon'}:{id_hash}")

    otp_code = f"{secrets.randbelow(1_000_000):06d}"
    ttl_minutes = settings.IDENTITY_OTP_TTL_MINUTES
    max_attempts = settings.IDENTITY_OTP_MAX_ATTEMPTS
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)

    provider = "smtp" if id_type == "email" else "local_otp"
    simulated = False
    if id_type == "email":
        subject = (
            "FootprintHub Opt-Out Confirmation Code"
            if scope == "optout"
            else "FootprintHub Email Verification Code"
        )
        action_line = (
            "confirm opting out this email address from future FootprintHub Identity Exposure searches"
            if scope == "optout"
            else "verify ownership of this email address to unlock your FootprintHub Identity Exposure report"
        )
        body_text = (
            f"Your FootprintHub 6-digit verification code is: {otp_code}\n\n"
            f"Use this code to {action_line}.\n"
            f"This code expires in {ttl_minutes} minutes and allows at most {max_attempts} attempts.\n"
            "If you did not request this code, you can ignore this message."
        )
        mail_res = await asyncio.to_thread(
            NotificationService.send_smtp_email, norm, subject, body_text
        )
        if not isinstance(mail_res, dict) or not mail_res.get("success"):
            err_detail = (mail_res or {}).get("error", "SMTP delivery error") if isinstance(mail_res, dict) else "SMTP delivery error"
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to send verification email: {err_detail}",
            )
        if mail_res.get("simulated"):
            if settings.APP_ENV != "development":
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Email verification requires SMTP configuration (SMTP_HOST, SMTP_USER, SMTP_PASSWORD).",
                )
            simulated = True
            provider = "simulated_smtp"
    else:
        if settings.TWILIO_ACCOUNT_SID and settings.TWILIO_AUTH_TOKEN and settings.TWILIO_VERIFY_SERVICE_SID:
            await _send_twilio_verify_sms(norm)
            provider = "twilio_verify"
        else:
            if settings.APP_ENV != "development":
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Phone SMS verification requires Twilio Verify configuration.",
                )
            simulated = True

    if simulated:
        print(
            f"[FootprintHub DEV OTP] scope={scope} type={id_type} id_hash={id_hash[:12]} code={otp_code}",
            flush=True,
        )
        logger.warning("[DEV OTP] scope=%s type=%s id_hash=%s code=%s", scope, id_type, id_hash[:12], otp_code)

    challenge = IdentityVerificationChallenge(
        user_id=user_id,
        scope=scope,
        identifier_type=id_type,
        identifier_hash=id_hash,
        code_hash=_hash_otp(otp_code, id_hash),
        provider=provider,
        expires_at=expires_at,
        attempts=0,
        max_attempts=max_attempts,
    )
    db.add(challenge)
    await db.commit()

    if simulated:
        status_msg = (
            f"SMTP/SMS provider is not configured in .env (local dev simulation active). "
            f"Set SMTP_HOST, SMTP_USER, SMTP_PASSWORD in .env for real email delivery, or read the 6-digit code from the backend server terminal."
        )
    else:
        status_msg = f"Verification code sent via {provider}. It expires in {ttl_minutes} minutes."

    return {
        "challenge_id": challenge.id,
        "identifier_type": id_type,
        "scope": scope,
        "provider": provider,
        "simulated": simulated,
        "expires_at": expires_at.isoformat(),
        "expires_in_seconds": ttl_minutes * 60,
        "max_attempts": max_attempts,
        "message": status_msg,
    }


async def confirm_otp_challenge(
    db: AsyncSession,
    *,
    user_id: Optional[str],
    scope: str,
    identifier_type: str,
    raw_value: str,
    code: str,
    default_region: str = "US",
    optout_reason: Optional[str] = None,
) -> dict[str, Any]:
    """
    Validate a 6-digit OTP against the latest challenge for (user_id, scope, identifier_hash).
    Persists failed attempts even when raising HTTPException; consumes challenge on success.
    """
    id_type = identifier_type.lower().strip()
    clean_code = (code or "").strip()
    if not OTP_RE.match(clean_code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification code must be a 6-digit numeric code.",
        )

    try:
        norm = normalize_identifier(id_type, raw_value, default_region=default_region)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    id_hash = hash_identifier(id_type, norm, default_region=default_region)

    query = (
        select(IdentityVerificationChallenge)
        .where(
            IdentityVerificationChallenge.scope == scope,
            IdentityVerificationChallenge.identifier_type == id_type,
            IdentityVerificationChallenge.identifier_hash == id_hash,
        )
        .order_by(IdentityVerificationChallenge.created_at.desc())
        .limit(1)
    )
    if user_id is not None:
        query = query.where(IdentityVerificationChallenge.user_id == user_id)

    res = await db.execute(query)
    challenge = res.scalar_one_or_none()
    if not challenge:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active verification challenge found for this identifier.",
        )

    now = datetime.now(timezone.utc)
    if challenge.consumed_at is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification code has already been used. Request a new code.",
        )

    if now > _as_utc(challenge.expires_at):
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Verification code has expired. Please request a new code.",
        )

    if challenge.attempts >= challenge.max_attempts:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Maximum verification attempts exceeded. Please request a new code.",
        )

    if challenge.provider == "twilio_verify":
        is_valid = await _check_twilio_verify_sms(norm, clean_code)
    else:
        expected_hash = _hash_otp(clean_code, id_hash)
        is_valid = hmac.compare_digest(challenge.code_hash, expected_hash)

    if not is_valid:
        challenge.attempts += 1
        await db.commit()
        remaining = max(0, challenge.max_attempts - challenge.attempts)
        if remaining == 0:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Maximum verification attempts exceeded. Please request a new code.",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid verification code ({remaining} attempt{'s' if remaining != 1 else ''} remaining).",
        )

    challenge.consumed_at = now
    await db.commit()

    if scope == "optout":
        existing_opt = await db.execute(
            select(IdentityOptOut).where(
                IdentityOptOut.identifier_type == id_type,
                IdentityOptOut.identifier_hash == id_hash,
            )
        )
        if not existing_opt.scalar_one_or_none():
            db.add(
                IdentityOptOut(
                    identifier_type=id_type,
                    identifier_hash=id_hash,
                    reason=(optout_reason or "").strip()[:255] or None,
                    verified_at=now,
                )
            )
            await db.commit()
        return {
            "verified": True,
            "opted_out": True,
            "identifier_type": id_type,
            "message": "Opt-out confirmed. Future Identity Exposure searches for this identifier will be blocked.",
        }

    # Mint single-use ownership verification JWT
    token_ttl = timedelta(minutes=15)
    exp = now + token_ttl
    jti = secrets.token_hex(16)
    token_payload = {
        "type": "identity_verified",
        "sub": str(user_id),
        "id_type": id_type,
        "id_hash": id_hash,
        "jti": jti,
        "exp": exp,
    }
    verification_token = jwt.encode(
        token_payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM
    )
    return {
        "verified": True,
        "identifier_type": id_type,
        "verification_token": verification_token,
        "expires_at": exp.isoformat(),
        "single_use": True,
    }


async def validate_and_consume_verification_token(
    db: AsyncSession,
    *,
    verification_token: Optional[str],
    user_id: str,
    identifier_type: str,
    raw_value: str,
    default_region: str = "US",
) -> str:
    """
    Verify ownership JWT bound to (user_id, identifier_type, identifier_hash)
    and mark its JTI consumed so replay fails.
    """
    if not verification_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Ownership verification is required before running a full {identifier_type} "
                "exposure report. Verify ownership with a 6-digit OTP first."
            ),
        )

    payload = decode_token(verification_token)
    if not payload or payload.get("type") != "identity_verified":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired ownership verification token.",
        )

    id_type = identifier_type.lower().strip()
    try:
        expected_hash = hash_identifier(id_type, raw_value, default_region=default_region)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if (
        payload.get("sub") != str(user_id)
        or payload.get("id_type") != id_type
        or payload.get("id_hash") != expected_hash
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verification token does not match the current user or identifier.",
        )

    jti = payload.get("jti")
    if not jti:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Malformed verification token (missing token ID).",
        )

    existing = await db.execute(
        select(IdentityConsumedToken).where(IdentityConsumedToken.jti == jti)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verification token has already been used. Please re-verify ownership.",
        )

    exp_ts = payload.get("exp")
    expires_at = (
        datetime.fromtimestamp(exp_ts, tz=timezone.utc)
        if isinstance(exp_ts, (int, float))
        else datetime.now(timezone.utc) + timedelta(minutes=15)
    )
    db.add(
        IdentityConsumedToken(
            jti=jti,
            user_id=str(user_id),
            identifier_hash=expected_hash,
            expires_at=expires_at,
        )
    )
    await db.commit()
    return expected_hash


async def issue_domain_txt_challenge(
    db: AsyncSession, *, user: User, domain: str
) -> dict[str, Any]:
    """Issue DNS TXT verification token for Admin Organization Mode."""
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization domain verification is restricted to administrators.",
        )

    try:
        clean_domain = normalize_identifier("org_domain", domain)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    token_val = f"footprinthub-verify={secrets.token_hex(16)}"
    res = await db.execute(
        select(VerifiedDomain).where(
            VerifiedDomain.user_id == user.id, VerifiedDomain.domain == clean_domain
        )
    )
    existing = res.scalar_one_or_none()
    if existing:
        existing.txt_token = token_val
        existing.verified_at = None
        existing.employee_notice_confirmed_at = None
    else:
        db.add(
            VerifiedDomain(
                user_id=user.id,
                domain=clean_domain,
                txt_token=token_val,
            )
        )
    await db.commit()

    return {
        "domain": clean_domain,
        "record_type": "TXT",
        "record_host": f"_footprinthub-verification.{clean_domain}",
        "alternate_host": clean_domain,
        "txt_value": token_val,
    }


async def verify_domain_txt_record(
    db: AsyncSession,
    *,
    user: User,
    domain: str,
    employee_notice_confirmed: bool,
) -> dict[str, Any]:
    """Check DNS TXT record ownership and employee notification attestation."""
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization domain verification is restricted to administrators.",
        )
    if not employee_notice_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You must confirm that employees were informed prior to running organization checks.",
        )

    try:
        clean_domain = normalize_identifier("org_domain", domain)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    res = await db.execute(
        select(VerifiedDomain).where(
            VerifiedDomain.user_id == user.id, VerifiedDomain.domain == clean_domain
        )
    )
    record = res.scalar_one_or_none()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No DNS verification challenge found for this domain. Request a challenge first.",
        )

    txt_values: list[str] = []
    for host in (f"_footprinthub-verification.{clean_domain}", clean_domain):
        try:
            txt_values.extend(await asyncio.to_thread(_lookup_txt_sync, host))
        except Exception:
            continue

    if not any(record.txt_token in txt for txt in txt_values):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Expected DNS TXT token '{record.txt_token}' was not found on {clean_domain}.",
        )

    now = datetime.now(timezone.utc)
    record.verified_at = now
    record.employee_notice_confirmed_at = now
    await db.commit()

    return {
        "verified": True,
        "domain": clean_domain,
        "verified_at": now.isoformat(),
        "employee_notice_confirmed": True,
    }


async def get_quota_status(db: AsyncSession, user: User) -> dict[str, Any]:
    """Return user's monthly identity search quota usage and next reset timestamp."""
    month_key, reset_at = current_quota_month()
    limit = user.identity_monthly_quota or settings.IDENTITY_MONTHLY_QUOTA_DEFAULT
    res = await db.execute(
        select(func.count(IdentityAuditLog.id)).where(
            IdentityAuditLog.user_id == user.id,
            IdentityAuditLog.quota_month == month_key,
        )
    )
    used = int(res.scalar() or 0)
    return {
        "month": month_key,
        "used": used,
        "limit": limit,
        "remaining": max(0, limit - used),
        "reset_at": reset_at.isoformat(),
        "history_enabled": bool(user.identity_history_enabled),
        "is_admin": bool(user.is_admin),
    }


async def enforce_purpose_quota_and_log(
    db: AsyncSession,
    *,
    user: User,
    client_ip: str,
    identifier_type: str,
    raw_value: str,
    purpose: str,
    save_results: bool = False,
    result_count: int = 0,
    results_payload: Optional[dict[str, Any]] = None,
    default_region: str = "US",
) -> dict[str, Any]:
    """
    Validate purpose declaration, opt-out registry, and monthly quota;
    record hashed-only audit log and optional minimal history entry.
    """
    clean_purpose = (purpose or "").strip()
    if len(clean_purpose) < 5:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A purpose declaration (at least 5 characters) is mandatory for every identity search.",
        )

    id_type = identifier_type.lower().strip()
    id_hash = await check_not_opted_out(
        db, id_type, raw_value, default_region=default_region
    )

    quota = await get_quota_status(db, user)
    if quota["used"] >= quota["limit"]:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Monthly Identity Exposure quota exceeded ({quota['used']}/{quota['limit']}). "
                f"Resets on {quota['reset_at']}."
            ),
        )

    audit = IdentityAuditLog(
        user_id=user.id,
        client_ip=(client_ip or "unknown")[:45],
        identifier_type=id_type,
        identifier_hash=id_hash,
        purpose=clean_purpose[:255],
        quota_month=quota["month"],
    )
    db.add(audit)

    history_id: Optional[str] = None
    if user.identity_history_enabled:
        hist = IdentitySearchHistory(
            user_id=user.id,
            identifier_type=id_type,
            query_hash=id_hash,
            result_count=result_count,
            save_results=bool(save_results),
            saved_payload=results_payload if save_results else None,
        )
        db.add(hist)
        await db.flush()
        history_id = hist.id

    await db.commit()
    return {
        "audit_id": audit.id,
        "history_id": history_id,
        "identifier_hash": id_hash,
        "purpose": audit.purpose,
        "timestamp": audit.created_at.isoformat() if audit.created_at else datetime.now(timezone.utc).isoformat(),
        "saved": bool(save_results and user.identity_history_enabled),
        "quota_remaining": max(0, quota["remaining"] - 1),
    }


async def list_identity_history(
    db: AsyncSession, user: User, limit: int = 50
) -> list[dict[str, Any]]:
    res = await db.execute(
        select(IdentitySearchHistory)
        .where(IdentitySearchHistory.user_id == user.id)
        .order_by(IdentitySearchHistory.created_at.desc())
        .limit(limit)
    )
    rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "identifier_type": r.identifier_type,
            "query_hash": r.query_hash,
            "result_count": r.result_count,
            "save_results": r.save_results,
            "has_saved_payload": r.saved_payload is not None,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


async def delete_identity_history_entry(
    db: AsyncSession, user: User, entry_id: str
) -> bool:
    res = await db.execute(
        select(IdentitySearchHistory).where(
            IdentitySearchHistory.id == entry_id,
            IdentitySearchHistory.user_id == user.id,
        )
    )
    row = res.scalar_one_or_none()
    if not row:
        return False
    await db.delete(row)
    await db.commit()
    return True


async def clear_identity_history(db: AsyncSession, user: User) -> int:
    res = await db.execute(
        delete(IdentitySearchHistory).where(IdentitySearchHistory.user_id == user.id)
    )
    await db.commit()
    return int(res.rowcount or 0)
