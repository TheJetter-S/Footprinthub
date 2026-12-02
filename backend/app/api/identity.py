# =============================================================================
# FootprintHub — Identity Exposure API Routes (Guardrails + Search Surface)
# =============================================================================

import asyncio
import os
import uuid
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    check_rate_limit,
    get_client_ip,
    get_current_user,
    get_db,
    require_user_or_api_key,
)
from app.api.ws import (
    get_identity_stream_snapshot,
    push_identity_event,
    register_identity_stream,
)
from app.core.account_discovery.catalog import get_platform_coverage
from app.core.export import ExportService
from app.core.identity_pivot import (
    MAX_PIVOT_DEPTH,
    MAX_PIVOT_QUERIES,
    extract_suggested_pivots,
)
from app.core.identity_privacy import (
    LEADS_DISCLAIMER,
    check_not_opted_out,
    clear_identity_history,
    confirm_otp_challenge,
    delete_identity_history_entry,
    enforce_purpose_quota_and_log,
    get_quota_status,
    hash_identifier,
    issue_domain_txt_challenge,
    list_identity_history,
    non_identifying_email_precheck,
    non_identifying_phone_precheck,
    normalize_identifier,
    send_otp_challenge,
    validate_and_consume_verification_token,
    verify_domain_txt_record,
)
from app.models.identity import IdentityOptOut, VerifiedDomain
from app.models.user import User
from app.modules.identity_email_phone_module import (
    IdentityEmailModule,
    IdentityPhoneModule,
    check_pwned_password_kanon,
)
from app.modules.identity_enrich_module import IdentityEnrichModule
from app.modules.identity_username_module import IdentityUsernameModule, WHATSMYNAME_ATTRIBUTION

router = APIRouter(prefix="/identity", tags=["Identity Exposure"])


class UsernameSearchRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    purpose: str = Field(..., min_length=5, max_length=255)
    save_results: bool = False
    sync: bool = False
    categories: Optional[list[str]] = None
    max_sites: int = Field(default=80, ge=5, le=200)


class PrecheckRequest(BaseModel):
    identifier_type: str = Field(..., pattern="^(email|phone)$")
    identifier: str = Field(..., min_length=3, max_length=255)
    default_region: str = Field(default="US", min_length=2, max_length=4)


class OtpRequestSchema(BaseModel):
    identifier_type: str = Field(..., pattern="^(email|phone)$")
    identifier: str = Field(..., min_length=3, max_length=255)
    default_region: str = Field(default="US", min_length=2, max_length=4)


class OtpConfirmSchema(BaseModel):
    identifier_type: str = Field(..., pattern="^(email|phone)$")
    identifier: str = Field(..., min_length=3, max_length=255)
    code: str = Field(..., min_length=6, max_length=6)
    default_region: str = Field(default="US", min_length=2, max_length=4)


class OptOutRequestSchema(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)


class OptOutConfirmSchema(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    code: str = Field(..., min_length=6, max_length=6)
    reason: Optional[str] = Field(default=None, max_length=255)


class DomainChallengeRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)


class DomainVerifyRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)
    employee_notice_confirmed: bool = False


class HistoryPreferenceRequest(BaseModel):
    enabled: bool


class VerifiedIdentifierSearchRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=255)
    verification_token: Optional[str] = None
    purpose: str = Field(..., min_length=5, max_length=255)
    save_results: bool = False
    default_region: str = Field(default="US", min_length=2, max_length=4)


@router.get("/quota")
async def read_identity_quota(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return monthly identity exposure search quota, reset date, and history setting."""
    return await get_quota_status(db, current_user)


@router.post("/precheck")
async def precheck_identifier(
    body: PrecheckRequest,
    current_user: User = Depends(get_current_user),
    _rate: None = Depends(check_rate_limit),
):
    """
    Non-identifying technical pre-check for unverified emails (syntax + MX)
    and phone numbers (syntax + region). Explains why full exposure is locked.
    """
    if body.identifier_type == "email":
        return await non_identifying_email_precheck(body.identifier)
    return non_identifying_phone_precheck(body.identifier, default_region=body.default_region)


@router.post("/verify/request")
async def request_ownership_verification(
    body: OtpRequestSchema,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _rate: None = Depends(check_rate_limit),
):
    """Send 6-digit OTP to prove email/phone ownership (10-min expiry, max 5 attempts)."""
    await check_not_opted_out(
        db, body.identifier_type, body.identifier, default_region=body.default_region
    )
    return await send_otp_challenge(
        db,
        user_id=current_user.id,
        scope="ownership",
        identifier_type=body.identifier_type,
        raw_value=body.identifier,
        default_region=body.default_region,
    )


@router.post("/verify/confirm")
async def confirm_ownership_verification(
    body: OtpConfirmSchema,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _rate: None = Depends(check_rate_limit),
):
    """Verify 6-digit OTP and issue single-use verification_token bound to identifier hash."""
    return await confirm_otp_challenge(
        db,
        user_id=current_user.id,
        scope="ownership",
        identifier_type=body.identifier_type,
        raw_value=body.identifier,
        code=body.code,
        default_region=body.default_region,
    )


@router.post("/domain/challenge")
async def create_org_domain_challenge(
    body: DomainChallengeRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Admin: create DNS TXT verification challenge for Organization Mode."""
    return await issue_domain_txt_challenge(db, user=current_user, domain=body.domain)


@router.post("/domain/verify")
async def confirm_org_domain_verification(
    body: DomainVerifyRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Admin: verify DNS TXT token ownership and confirm employee notice."""
    return await verify_domain_txt_record(
        db,
        user=current_user,
        domain=body.domain,
        employee_notice_confirmed=body.employee_notice_confirmed,
    )


@router.post("/opt-out/request")
async def request_opt_out(
    body: OptOutRequestSchema,
    db: AsyncSession = Depends(get_db),
    _rate: None = Depends(check_rate_limit),
):
    """Public/user endpoint: send OTP to verify email address prior to opt-out blocking."""
    return await send_otp_challenge(
        db,
        user_id=None,
        scope="optout",
        identifier_type="email",
        raw_value=body.email,
    )


@router.post("/opt-out/confirm")
async def confirm_opt_out(
    body: OptOutConfirmSchema,
    db: AsyncSession = Depends(get_db),
    _rate: None = Depends(check_rate_limit),
):
    """Confirm OTP and permanently block future searches for the hashed email."""
    return await confirm_otp_challenge(
        db,
        user_id=None,
        scope="optout",
        identifier_type="email",
        raw_value=body.email,
        code=body.code,
        optout_reason=body.reason,
    )


@router.get("/history")
async def get_identity_history(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List minimal search history (hashes, type, result count, timestamp only)."""
    items = await list_identity_history(db, current_user)
    return {
        "history_enabled": bool(current_user.identity_history_enabled),
        "items": items,
    }


@router.patch("/history/preference")
async def update_identity_history_preference(
    body: HistoryPreferenceRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Enable or disable recording future identity search history."""
    current_user.identity_history_enabled = bool(body.enabled)
    await db.commit()
    return {"history_enabled": bool(current_user.identity_history_enabled)}


@router.delete("/history/{entry_id}")
async def delete_identity_history_item(
    entry_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Delete a single identity search history entry."""
    deleted = await delete_identity_history_entry(db, current_user, entry_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="History entry not found")
    return {"deleted": True, "id": entry_id}


@router.delete("/history")
async def clear_all_identity_history(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Clear all identity search history entries for the authenticated user."""
    count = await clear_identity_history(db, current_user)
    return {"cleared": True, "deleted_count": count}


@router.post("/search/username")
async def search_username_identity(
    body: UsernameSearchRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _rate: None = Depends(check_rate_limit),
) -> dict[str, Any]:
    """
    Open to any authenticated user with mandatory purpose declaration.
    Checks public profile URL existence via WhatsMyName rules and streams live
    events over /ws/identity/{search_id} (or completes inline if sync=True).
    """
    try:
        clean_handle = normalize_identifier("username", body.username)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    is_vercel = bool(os.environ.get("VERCEL"))
    run_sync = body.sync or is_vercel
    eff_max_sites = min(body.max_sites, 40) if is_vercel else body.max_sites
    mod = IdentityUsernameModule(max_sites=eff_max_sites)
    search_id = str(uuid.uuid4())

    if run_sync:
        # Enforce guardrails up front before executing external HTTP checks
        audit = await enforce_purpose_quota_and_log(
            db,
            user=current_user,
            client_ip=get_client_ip(request),
            identifier_type="username",
            raw_value=clean_handle,
            purpose=body.purpose,
            save_results=body.save_results,
            result_count=0,
            results_payload=None,
        )
        res, enrich_res = await asyncio.gather(
            mod.run(clean_handle, categories=body.categories),
            IdentityEnrichModule().execute(clean_handle),
        )
        data = res.data
        enriched_profiles = enrich_res.data.get("profiles", []) if enrich_res.status == "success" else []
        by_plat = {p["platform"].lower(): p for p in enriched_profiles}
        for m in data.get("matches", []):
            prof = by_plat.get((m.get("site") or "").lower())
            if prof:
                m["profile"] = prof
                m["confidence"] = prof.get("confidence")
        suggested_pivots = extract_suggested_pivots(enriched_profiles, exclude_handles={clean_handle})

        return {
            "search_id": search_id,
            "identifier_type": "username",
            "username": clean_handle,
            "status": "completed" if res.status == "success" else res.status,
            "attribution": WHATSMYNAME_ATTRIBUTION,
            "notice": LEADS_DISCLAIMER,
            "audit": audit,
            "checked_count": data.get("checked_count", 0),
            "found_count": data.get("found_count", 0),
            "excluded_unreliable_count": data.get("excluded_unreliable_count", 0),
            "excluded_unreliable_sites": data.get("excluded_unreliable_sites", []),
            "matches": data.get("matches", []),
            "enriched_profiles": enriched_profiles,
            "suggested_pivots": suggested_pivots,
            "all_checks": data.get("all_checks", []),
            "duration_seconds": round(res.duration_seconds, 2),
        }

    audit = await enforce_purpose_quota_and_log(
        db,
        user=current_user,
        client_ip=get_client_ip(request),
        identifier_type="username",
        raw_value=clean_handle,
        purpose=body.purpose,
        save_results=body.save_results,
        result_count=0,
        results_payload=None,
    )

    # Stream each individual site check + official-API enrichment over WebSocket
    async def _stream_runner():
        try:
            async def _enrich_and_push():
                er = await IdentityEnrichModule().execute(clean_handle)
                profs = er.data.get("profiles", []) if er.status == "success" else []
                if profs:
                    push_identity_event(search_id, {"type": "enrichment", "profiles": profs})
                return profs

            res, profs = await asyncio.gather(
                mod.run(
                    clean_handle,
                    on_event=lambda ev: push_identity_event(search_id, ev),
                    categories=body.categories,
                ),
                _enrich_and_push(),
            )
            push_identity_event(
                search_id,
                {
                    "type": "search_complete",
                    "search_id": search_id,
                    "username": clean_handle,
                    "attribution": WHATSMYNAME_ATTRIBUTION,
                    "notice": LEADS_DISCLAIMER,
                    "checked_count": res.data.get("checked_count", 0),
                    "found_count": res.data.get("found_count", 0),
                    "excluded_unreliable_count": res.data.get("excluded_unreliable_count", 0),
                    "excluded_unreliable_sites": res.data.get("excluded_unreliable_sites", []),
                    "matches": res.data.get("matches", []),
                    "enriched_profiles": profs,
                    "suggested_pivots": extract_suggested_pivots(profs, exclude_handles={clean_handle}),
                },
            )
        except Exception as exc:
            push_identity_event(
                search_id,
                {"type": "search_complete", "search_id": search_id, "error": str(exc)},
            )

    asyncio.create_task(_stream_runner())

    return {
        "search_id": search_id,
        "identifier_type": "username",
        "username": clean_handle,
        "status": "running",
        "ws_url": f"/ws/identity/{search_id}",
        "attribution": WHATSMYNAME_ATTRIBUTION,
        "notice": LEADS_DISCLAIMER,
        "audit": audit,
    }


class EmailBreachCheckRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=255)
    purpose: str = Field(..., min_length=5, max_length=255)
    save_results: bool = False
    verification_token: Optional[str] = None


@router.get("/platforms/coverage")
async def read_platform_coverage() -> dict[str, Any]:
    """Return honest live email discovery catalog coverage statistics."""
    return get_platform_coverage()


class PasswordLeakCheckRequest(BaseModel):
    sha1_prefix: Optional[str] = Field(default=None, min_length=5, max_length=5)
    sha1_suffix: Optional[str] = Field(default=None, min_length=35, max_length=35)
    password: Optional[str] = Field(default=None, min_length=1, max_length=256)


@router.post("/email/check")
async def run_free_email_breach_and_accounts_check(
    body: EmailBreachCheckRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_user_or_api_key("read")),
    _rate: None = Depends(check_rate_limit),
) -> dict[str, Any]:
    """
    Direct email intelligence check powered by XposedOrNot, HackMyIP, optional HIBP,
    Gravatar, GitHub, GitLab, OpenPGP, Duolingo, DNS/WHOIS & WhatsMyName leads.
    Enforces purpose declaration, opt-out registry, monthly quota, and leads notice.
    """
    verified = False
    if body.verification_token:
        await validate_and_consume_verification_token(
            db,
            verification_token=body.verification_token,
            user_id=current_user.id,
            identifier_type="email",
            raw_value=body.identifier,
        )
        verified = True

    audit = await enforce_purpose_quota_and_log(
        db,
        user=current_user,
        client_ip=get_client_ip(request),
        identifier_type="email",
        raw_value=body.identifier,
        purpose=body.purpose,
        save_results=body.save_results,
        result_count=0,
        results_payload=None,
    )
    import time as _t
    t0 = _t.perf_counter()
    mod = IdentityEmailModule()
    res = await mod.run(body.identifier, verified_ownership=verified)
    report_data = dict(res.data)
    dur = round(_t.perf_counter() - t0, 2)
    return {
        **report_data,
        "audit": audit,
        "duration_seconds": dur,
    }


@router.post("/email/investigate")
async def start_live_email_investigation(
    body: EmailBreachCheckRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_user_or_api_key("read")),
    _rate: None = Depends(check_rate_limit),
) -> dict[str, Any]:
    """
    Launch a progressive WebSocket-streamed multi-source email investigation.
    Streams source statuses, DNS/WHOIS metadata, discovered accounts, breaches,
    and cross-platform correlations in real time over /ws/identity/{investigation_id}.
    """
    try:
        norm_email = normalize_identifier("email", body.identifier)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    verified = False
    if body.verification_token:
        await validate_and_consume_verification_token(
            db,
            verification_token=body.verification_token,
            user_id=current_user.id,
            identifier_type="email",
            raw_value=norm_email,
        )
        verified = True

    audit = await enforce_purpose_quota_and_log(
        db,
        user=current_user,
        client_ip=get_client_ip(request),
        identifier_type="email",
        raw_value=norm_email,
        purpose=body.purpose,
        save_results=body.save_results,
        result_count=0,
        results_payload=None,
    )

    investigation_id = str(uuid.uuid4())

    if os.environ.get("VERCEL"):
        import time as _t
        t0 = _t.perf_counter()
        mod = IdentityEmailModule()
        res = await asyncio.wait_for(
            mod.run(norm_email, verified_ownership=verified),
            timeout=45.0,
        )
        dur = round(_t.perf_counter() - t0, 2)
        return {
            "investigation_id": investigation_id,
            "identifier_type": "email",
            "email": norm_email,
            "status": "complete",
            "ws_url": None,
            "notice": LEADS_DISCLAIMER,
            "audit": audit,
            "duration_seconds": dur,
            "report": {**res.data, "audit": audit, "duration_seconds": dur},
        }

    register_identity_stream(investigation_id, owner_user_id=current_user.id)

    async def _stream_email_runner():
        import time as _t
        t0 = _t.perf_counter()
        try:
            mod = IdentityEmailModule()
            res = await mod.run(
                norm_email,
                verified_ownership=verified,
                on_event=lambda ev: push_identity_event(investigation_id, ev),
            )
            dur = round(_t.perf_counter() - t0, 2)
            push_identity_event(
                investigation_id,
                {
                    "type": "search_complete",
                    "investigation_id": investigation_id,
                    "audit": audit,
                    "duration_seconds": dur,
                    "report": {**res.data, "audit": audit, "duration_seconds": dur},
                },
            )
        except Exception as exc:
            push_identity_event(
                investigation_id,
                {"type": "search_complete", "investigation_id": investigation_id, "error": str(exc)},
            )

    asyncio.create_task(_stream_email_runner())

    return {
        "investigation_id": investigation_id,
        "identifier_type": "email",
        "email": norm_email,
        "status": "running",
        "ws_url": f"/ws/identity/{investigation_id}",
        "notice": LEADS_DISCLAIMER,
        "audit": audit,
    }


@router.get("/email/investigate/{investigation_id}")
async def get_email_investigation_status(
    investigation_id: str,
    current_user: User = Depends(require_user_or_api_key("read")),
) -> dict[str, Any]:
    """
    Polling / reconnection fallback returning buffered streaming events and
    final report for an active or recently completed email investigation.
    """
    snap = get_identity_stream_snapshot(investigation_id)
    if not snap:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation stream expired or not found")
    if snap.get("owner_user_id") and snap["owner_user_id"] != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to access this investigation")
    return {
        "investigation_id": snap["investigation_id"],
        "status": snap["status"],
        "events": snap["events"],
        "report": snap["report"],
        "error": snap["error"],
    }


@router.post("/password/check")
async def check_password_leak_kanon(
    body: PasswordLeakCheckRequest,
    current_user: User = Depends(require_user_or_api_key("read")),
    _rate: None = Depends(check_rate_limit),
) -> dict[str, Any]:
    """
    Completely free, key-free HaveIBeenPwned Pwned Passwords k-anonymity lookup.
    Only sends the 5-char SHA-1 prefix externally; never logs or stores passwords.
    """
    try:
        return await check_pwned_password_kanon(
            password=body.password,
            sha1_prefix=body.sha1_prefix,
            sha1_suffix=body.sha1_suffix,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.post("/search/email")
async def run_email_identity_report(
    body: VerifiedIdentifierSearchRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _rate: None = Depends(check_rate_limit),
) -> dict[str, Any]:
    """
    Verified-only email exposure report endpoint.
    Rejects unverified identifiers with 403 and consumes single-use token on execution.
    """
    await validate_and_consume_verification_token(
        db,
        verification_token=body.verification_token,
        user_id=current_user.id,
        identifier_type="email",
        raw_value=body.identifier,
    )
    res = await IdentityEmailModule().execute(body.identifier)
    report_data = dict(res.data)
    result_count = len(report_data.get("linked_accounts", [])) + report_data.get("breach_summary", {}).get("total_breaches", 0)
    audit = await enforce_purpose_quota_and_log(
        db,
        user=current_user,
        client_ip=get_client_ip(request),
        identifier_type="email",
        raw_value=body.identifier,
        purpose=body.purpose,
        save_results=body.save_results,
        result_count=result_count,
        results_payload=report_data if body.save_results else None,
    )
    return {
        **report_data,
        "audit": audit,
        "duration_seconds": round(res.duration_seconds, 2),
    }


@router.post("/search/phone")
async def run_phone_identity_report(
    body: VerifiedIdentifierSearchRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _rate: None = Depends(check_rate_limit),
) -> dict[str, Any]:
    """
    Verified-only phone exposure report endpoint.
    Rejects unverified identifiers with 403 and consumes single-use token on execution.
    """
    await validate_and_consume_verification_token(
        db,
        verification_token=body.verification_token,
        user_id=current_user.id,
        identifier_type="phone",
        raw_value=body.identifier,
        default_region=body.default_region,
    )
    mod = IdentityPhoneModule()
    res = await mod.run(body.identifier, default_region=body.default_region)
    report_data = dict(res.data)
    result_count = report_data.get("breach_summary", {}).get("total_breaches", 0)
    audit = await enforce_purpose_quota_and_log(
        db,
        user=current_user,
        client_ip=get_client_ip(request),
        identifier_type="phone",
        raw_value=body.identifier,
        purpose=body.purpose,
        save_results=body.save_results,
        result_count=result_count,
        results_payload=report_data if body.save_results else None,
        default_region=body.default_region,
    )
    return {
        **report_data,
        "audit": audit,
        "duration_seconds": round(res.duration_seconds, 2),
    }


class PivotCandidateRequest(BaseModel):
    identifier_type: str = Field(..., pattern="^(username|email|phone)$")
    value: str = Field(..., min_length=2, max_length=255)
    approved: bool = False
    verification_token: Optional[str] = None
    default_region: str = Field(default="US", min_length=2, max_length=4)


class PivotExecutionRequest(BaseModel):
    depth: int = Field(default=1, ge=1)
    query_count_so_far: int = Field(default=1, ge=0)
    purpose: str = Field(..., min_length=5, max_length=255)
    save_results: bool = False
    pivots: list[PivotCandidateRequest] = Field(..., min_length=1, max_length=25)


class OrgExposureScanRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)
    emails: list[str] = Field(..., min_length=1, max_length=100)
    purpose: str = Field(..., min_length=5, max_length=255)
    save_results: bool = False


@router.post("/pivot")
async def execute_approved_pivots(
    body: PivotExecutionRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _rate: None = Depends(check_rate_limit),
) -> dict[str, Any]:
    """
    Execute user-approved pivots up to max depth 2 and max 50 queries per search.
    Pivoting to email or phone requires verified ownership tokens.
    """
    if body.depth > MAX_PIVOT_DEPTH:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Maximum pivot depth ({MAX_PIVOT_DEPTH}) exceeded.",
        )

    approved_items = [p for p in body.pivots if p.approved]
    if not approved_items:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No pivots approved for execution.",
        )

    if body.query_count_so_far + len(approved_items) > MAX_PIVOT_QUERIES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Pivot budget exceeded: max {MAX_PIVOT_QUERIES} total queries per search.",
        )

    pivot_results: list[dict[str, Any]] = []
    next_suggestions: list[dict[str, Any]] = []
    excluded_handles: set[str] = set()
    excluded_emails: set[str] = set()

    for item in approved_items:
        if item.identifier_type in ("email", "phone"):
            await validate_and_consume_verification_token(
                db,
                verification_token=item.verification_token,
                user_id=current_user.id,
                identifier_type=item.identifier_type,
                raw_value=item.value,
                default_region=item.default_region,
            )

        audit = await enforce_purpose_quota_and_log(
            db,
            user=current_user,
            client_ip=get_client_ip(request),
            identifier_type=item.identifier_type,
            raw_value=item.value,
            purpose=body.purpose,
            save_results=body.save_results,
            default_region=item.default_region,
        )

        if item.identifier_type == "username":
            clean_u = normalize_identifier("username", item.value)
            excluded_handles.add(clean_u)
            u_res, e_res = await asyncio.gather(
                IdentityUsernameModule(max_sites=25).run(clean_u),
                IdentityEnrichModule().execute(clean_u),
            )
            profs = e_res.data.get("profiles", []) if e_res.status == "success" else []
            next_suggestions.extend(
                extract_suggested_pivots(profs, exclude_handles=excluded_handles, exclude_emails=excluded_emails)
            )
            pivot_results.append(
                {
                    "identifier_type": "username",
                    "value": clean_u,
                    "matches": u_res.data.get("matches", []),
                    "enriched_profiles": profs,
                    "audit": audit,
                }
            )
        elif item.identifier_type == "email":
            clean_e = normalize_identifier("email", item.value)
            excluded_emails.add(clean_e)
            em_res = await IdentityEmailModule(check_derived_usernames=False).execute(clean_e)
            pivot_results.append({"value": clean_e, **em_res.data, "audit": audit})
        else:
            ph_res = await IdentityPhoneModule().run(item.value, default_region=item.default_region)
            pivot_results.append({"value": item.value, **ph_res.data, "audit": audit})

    return {
        "depth": body.depth,
        "max_depth": MAX_PIVOT_DEPTH,
        "query_count_total": body.query_count_so_far + len(approved_items),
        "max_queries": MAX_PIVOT_QUERIES,
        "notice": LEADS_DISCLAIMER,
        "results": pivot_results,
        "suggested_pivots": next_suggestions if body.depth < MAX_PIVOT_DEPTH else [],
    }


@router.post("/org/scan")
async def run_organization_exposure_scan(
    body: OrgExposureScanRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _rate: None = Depends(check_rate_limit),
) -> dict[str, Any]:
    """
    Admin-only Organization Exposure Mode:
    Requires DNS TXT verified domain ownership and employee notification attestation.
    """
    if not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization Exposure Mode is restricted to administrators.",
        )

    try:
        clean_domain = normalize_identifier("org_domain", body.domain)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    dom_res = await db.execute(
        select(VerifiedDomain).where(
            VerifiedDomain.user_id == current_user.id,
            VerifiedDomain.domain == clean_domain,
        )
    )
    verified_dom = dom_res.scalar_one_or_none()
    if not verified_dom or not verified_dom.verified_at or not verified_dom.employee_notice_confirmed_at:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Domain ownership DNS TXT verification and employee notification confirmation are required first.",
        )

    norm_emails: list[str] = []
    for raw_em in body.emails:
        try:
            em = normalize_identifier("email", raw_em)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        em_dom = em.split("@", 1)[1].lower()
        if em_dom != clean_domain and not em_dom.endswith(f".{clean_domain}"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Email '{em}' does not belong to verified domain '{clean_domain}'.",
            )
        if em not in norm_emails:
            norm_emails.append(em)

    audit = await enforce_purpose_quota_and_log(
        db,
        user=current_user,
        client_ip=get_client_ip(request),
        identifier_type="org_domain",
        raw_value=clean_domain,
        purpose=body.purpose,
        save_results=body.save_results,
        result_count=len(norm_emails),
    )

    # Check opt-out hashes up front
    opt_rows = await db.execute(
        select(IdentityOptOut.identifier_hash).where(IdentityOptOut.identifier_type == "email")
    )
    opted_out_hashes = {r for r in opt_rows.scalars().all()}

    sem = asyncio.Semaphore(5)

    async def _scan_member(email_addr: str) -> dict[str, Any]:
        em_hash = hash_identifier("email", email_addr)
        if em_hash in opted_out_hashes:
            return {
                "email": email_addr,
                "opted_out": True,
                "exposure_level": "skipped",
                "breach_count": 0,
                "breached_services": [],
                "linked_accounts_count": 0,
            }
        async with sem:
            res = await IdentityEmailModule(check_derived_usernames=False).run(
                email_addr, verified_ownership=True
            )
        data = res.data
        breaches = data.get("breach_summary", {}).get("services", [])
        risk_lvl = (data.get("risk") or {}).get("level", "low")
        return {
            "email": email_addr,
            "opted_out": False,
            "exposure_level": risk_lvl,
            "risk_score": (data.get("risk") or {}).get("score", 0),
            "breach_count": len(breaches),
            "breached_services": [b.get("service") for b in breaches],
            "linked_accounts_count": len(data.get("linked_accounts", [])),
        }

    per_person_rows = await asyncio.gather(*[_scan_member(e) for e in norm_emails])
    opted_out_skipped = sum(1 for r in per_person_rows if r["opted_out"])
    high_cnt = sum(1 for r in per_person_rows if r["exposure_level"] in ("high", "critical"))
    med_cnt = sum(1 for r in per_person_rows if r["exposure_level"] == "medium")
    low_cnt = sum(1 for r in per_person_rows if r["exposure_level"] == "low")
    total_breaches = sum(r["breach_count"] for r in per_person_rows)

    return {
        "domain": clean_domain,
        "admin_only": True,
        "notice": LEADS_DISCLAIMER,
        "audit": audit,
        "summary": {
            "total_checked": len(per_person_rows),
            "opted_out_skipped": opted_out_skipped,
            "high_exposure_count": high_cnt,
            "medium_exposure_count": med_cnt,
            "low_exposure_count": low_cnt,
            "total_breaches": total_breaches,
            "remediation_guidance": [
                "Enforce hardware/app MFA across all corporate identity providers (SSO/email).",
                "Require password rotation for any staff accounts appearing in credential breaches.",
                "Instruct engineering staff to use noreply commit emails on public Git repositories.",
            ],
        },
        "per_person_rows": per_person_rows,
    }


@router.get("/username/{handle}")
async def public_api_username_lookup(
    handle: str,
    request: Request,
    purpose: str = Query(..., min_length=5, max_length=255, description="Declared assessment purpose"),
    max_sites: int = Query(default=40, ge=5, le=120),
    save_results: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_user_or_api_key("read")),
    _rate: None = Depends(check_rate_limit),
) -> dict[str, Any]:
    """
    Public REST API endpoint for username leads (JWT or scoped hashed API key).
    Checks opt-out registry, enforces monthly quota, and records hashed audit log.
    """
    try:
        clean_handle = normalize_identifier("username", handle)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    audit = await enforce_purpose_quota_and_log(
        db,
        user=current_user,
        client_ip=get_client_ip(request),
        identifier_type="username",
        raw_value=clean_handle,
        purpose=purpose,
        save_results=save_results,
    )
    mod = IdentityUsernameModule(max_sites=max_sites)
    res, e_res = await asyncio.gather(
        mod.run(clean_handle),
        IdentityEnrichModule().execute(clean_handle),
    )
    enriched = e_res.data.get("profiles", []) if e_res.status == "success" else []
    by_plat = {p["platform"].lower(): p for p in enriched}
    matches = res.data.get("matches", [])
    for m in matches:
        prof = by_plat.get((m.get("site") or "").lower())
        if prof:
            m["profile"] = prof
            m["confidence"] = prof.get("confidence")

    return {
        "identifier_type": "username",
        "username": clean_handle,
        "attribution": WHATSMYNAME_ATTRIBUTION,
        "notice": LEADS_DISCLAIMER,
        "audit": audit,
        "checked_count": res.data.get("checked_count", 0),
        "found_count": res.data.get("found_count", 0),
        "matches": matches,
        "enriched_profiles": enriched,
    }


@router.post("/export")
async def export_identity_report(
    report: dict[str, Any],
    format: str = Query(default="json", pattern="^(json|csv|pdf)$"),
    current_user: User = Depends(require_user_or_api_key("read")),
):
    """Export ephemeral or saved Identity Exposure report with purpose log & leads notice."""
    if format == "json":
        return Response(
            content=ExportService.export_identity_json(report),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=footprinthub_identity.json"},
        )
    if format == "csv":
        return Response(
            content=ExportService.export_identity_csv(report),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=footprinthub_identity.csv"},
        )
    return Response(
        content=ExportService.export_identity_pdf(report),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=footprinthub_identity.pdf"},
    )

