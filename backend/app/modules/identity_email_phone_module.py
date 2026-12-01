# =============================================================================
# FootprintHub — Email Digital Footprint & Phone Exposure Modules
# =============================================================================
# Orchestrates the pluggable EmailDiscoveryEngine (400+ catalog, PublicSignal,
# env-gated LicensedProviders, opt-in RegistrationCheckProvider), DNS/WHOIS
# metadata, breach intelligence, perceptual avatar & banner collectors,
# location/name/username aggregation, and cross-platform correlation.
# =============================================================================

import asyncio
import hashlib
import re
from typing import Any, Awaitable, Callable, Optional

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, timezone as pn_timezone

from app.config import settings
from app.core.account_discovery import (
    AccountHit,
    DiscoveryCache,
    DiscoveryContext,
    EmailDiscoveryEngine,
    EpieosProvider,
    HandlePivotSocialProvider,
    HunterProvider,
    OsintIndustriesProvider,
    PeopleDataSocialProvider,
    PublicSignalProvider,
    RegistrationCheckProvider,
    SearchApiSocialProvider,
    WebMentionSocialProvider,
    build_social_dork_links,
    enrich_hit_from_public_page,
)
from app.core.identity_correlation import correlate_identity_records
from app.core.identity_privacy import LEADS_DISCLAIMER, hash_identifier, normalize_identifier
from app.core.risk_engine import RiskEngine
from app.core.safe_request import safe_get
from app.modules.base import (
    BaseModule,
    FindingSeverity,
    ModuleFinding,
    ModuleMode,
    ModuleResult,
    ProgressCallback,
)
from app.modules.email_account_discovery import UNSUPPORTED_DIRECT_EMAIL_PLATFORMS
from app.modules.email_breach_intelligence import (
    check_pwned_password_kanon,
    collect_email_breach_intelligence,
    fetch_hackmyip_breaches,
    fetch_hibp_v3_breaches,
    fetch_xposedornot_breaches,
)
from app.modules.email_metadata import collect_email_metadata, detect_mail_provider
from app.modules.email_profile_enrichment import enrich_handle_official_apis
from app.modules.identity_normalizer import (
    deduplicate_identity_records,
    mask_phone_number,
    normalize_identity_record,
)
from app.modules.identity_username_module import IdentityUsernameModule
from app.modules.profile_banner_collector import collect_profile_banners
from app.modules.profile_image_collector import collect_profile_images, compute_avatar_signature

LINE_TYPE_LABELS = {
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE: "Fixed Line",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.TOLL_FREE: "Toll-Free",
    PhoneNumberType.PREMIUM_RATE: "Premium Rate",
    PhoneNumberType.SHARED_COST: "Shared Cost",
    PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "UAN",
}

StreamCallback = Callable[[dict[str, Any]], Awaitable[None] | None]


async def _emit_ev(cb: Optional[StreamCallback], payload: dict[str, Any]) -> None:
    if cb is None:
        return
    maybe = cb(payload)
    if asyncio.iscoroutine(maybe):
        await maybe


_SHARED_DISCOVERY_CACHE = DiscoveryCache()


def clear_discovery_cache() -> None:
    """Clear shared in-memory account discovery cache (useful in tests)."""
    _SHARED_DISCOVERY_CACHE._mem.clear()


class IdentityEmailModule(BaseModule):
    """Generates full multi-source normalized email digital footprint & breach report."""

    name = "identity_email"
    description = "Email intelligence across 400+ catalog providers, DNS/WHOIS, breach feeds & correlation"
    mode = ModuleMode.PASSIVE
    timeout = 45

    def __init__(self, check_derived_usernames: bool = True, derived_max_sites: int = 45):
        self.check_derived_usernames = check_derived_usernames
        self.derived_max_sites = derived_max_sites

    async def run(
        self,
        target: str,
        on_progress: Optional[ProgressCallback] = None,
        *,
        verified_ownership: bool = True,
        on_event: Optional[StreamCallback] = None,
    ) -> ModuleResult:
        norm_email = normalize_identifier("email", target)
        local_part = norm_email.split("@", 1)[0]
        if on_progress:
            on_progress(10, "Starting multi-source email intelligence collection...")

        pub_prov = PublicSignalProvider()
        search_social_prov = SearchApiSocialProvider()
        people_data_prov = PeopleDataSocialProvider()
        osint_ind_prov = OsintIndustriesProvider()
        epieos_prov = EpieosProvider()
        hunter_prov = HunterProvider()
        web_mention_prov = WebMentionSocialProvider()
        handle_pivot_prov = HandlePivotSocialProvider()

        engine_providers = [
            pub_prov,
            search_social_prov,
            people_data_prov,
            osint_ind_prov,
            epieos_prov,
            hunter_prov,
            RegistrationCheckProvider(),
        ]
        # Keep baseline source_statuses identical unless verified AND configured
        if verified_ownership and web_mention_prov.is_configured():
            engine_providers.append(web_mention_prov)

        engine = EmailDiscoveryEngine(
            providers=engine_providers,
            concurrency=settings.IDENTITY_DISCOVERY_CONCURRENCY,
            cache=_SHARED_DISCOVERY_CACHE,
        )

        async def _meta_task():
            await _emit_ev(on_event, {"type": "source_status", "source": "Email DNS/MX/SPF/DMARC/WHOIS", "status": "searching"})
            meta = await collect_email_metadata(norm_email)
            await _emit_ev(on_event, {"type": "metadata_ready", "mail_metadata": meta})
            await _emit_ev(
                on_event,
                {
                    "type": "source_status",
                    "source": "Email DNS/MX/SPF/DMARC/WHOIS",
                    "status": "found" if meta.get("mx_valid") else "not_found",
                    "detail": meta.get("provider_name"),
                },
            )
            return meta

        async def _breach_task():
            await _emit_ev(
                on_event,
                {"type": "source_status", "source": "Breach Intelligence (XposedOrNot/HackMyIP/HIBP)", "status": "searching"},
            )
            breaches = await collect_email_breach_intelligence(norm_email)
            for b in breaches.get("services") or []:
                await _emit_ev(on_event, {"type": "breach_discovered", "breach": b})
            await _emit_ev(
                on_event,
                {
                    "type": "source_status",
                    "source": "Breach Intelligence (XposedOrNot/HackMyIP/HIBP)",
                    "status": "found" if breaches["total_breaches"] > 0 else "not_found",
                    "detail": f"{breaches['total_breaches']} breach(es)",
                },
            )
            return breaches

        async def _derived_task():
            if not self.check_derived_usernames or not re.match(r"^[a-zA-Z0-9._-]{3,64}$", local_part):
                return []
            await _emit_ev(
                on_event,
                {"type": "source_status", "source": "WhatsMyName Derived Handle Leads", "status": "searching"},
            )
            u_mod = IdentityUsernameModule(
                concurrency=10, per_site_timeout=4.0, max_sites=self.derived_max_sites
            )
            u_res, official_profs = await asyncio.gather(
                u_mod.run(local_part),
                enrich_handle_official_apis(
                    local_part,
                    match_type="derived_username_lead",
                    reason_prefix="Local-part derived handle lead (not proof of ownership)",
                ),
            )
            recs = list(official_profs)
            for dm in u_res.data.get("matches", []):
                recs.append(
                    normalize_identity_record(
                        platform=dm.get("site") or "Unknown",
                        platform_category=(dm.get("category") or "Online Account").title(),
                        username=local_part,
                        profile_url=dm.get("url"),
                        source=f"WhatsMyName derived handle '{local_part}'",
                        source_url=dm.get("url"),
                        match_type="derived_username_lead",
                        confidence=25,
                        evidence=[f"Public URL resolved for email prefix '{local_part}' (requires manual verification)"],
                    )
                )
            await _emit_ev(
                on_event,
                {
                    "type": "source_status",
                    "source": "WhatsMyName Derived Handle Leads",
                    "status": "found" if recs else "not_found",
                    "detail": f"{len(recs)} handle lead(s)",
                },
            )
            return recs

        async def _collect_extra_emails():
            # PublicSignalProvider populates extra emails via GitHub/OpenPGP/Gravatar raw fields
            return []

        disc_res, mail_meta, breach_summary, derived_recs, _ = await asyncio.gather(
            engine.run(norm_email, verified_ownership=verified_ownership, on_event=on_event),
            _meta_task(),
            _breach_task(),
            _derived_task(),
            _collect_extra_emails(),
        )

        # Additive Stages 4 & 5: Handle pivot + safe public og:/JSON-LD enrichment
        # Strictly gated by ownership verification AND ENABLE_DEEP_SOCIAL_ENRICHMENT=true.
        if verified_ownership and settings.ENABLE_DEEP_SOCIAL_ENRICHMENT:
            if disc_res.hits:
                await asyncio.gather(
                    *[enrich_hit_from_public_page(h, rate_bucket=engine.rate_bucket, timeout=4.5) for h in disc_res.hits],
                    return_exceptions=True,
                )
            if self.check_derived_usernames:
                seed_handles = [h.username for h in disc_res.hits if h.username]
                confirmed_names = {h.display_name for h in disc_res.hits if h.display_name}
                confirmed_urls = {h.profile_url for h in disc_res.hits if h.profile_url}
                confirmed_av_sigs = {compute_avatar_signature(h.avatar_url) for h in disc_res.hits if h.avatar_url}
                pivot_ctx = DiscoveryContext(
                    email_hmac=hash_identifier("email", norm_email),
                    verified_ownership=verified_ownership,
                )
                pivot_hits, pivot_outcomes = await handle_pivot_prov.check_with_outcomes(
                    norm_email,
                    pivot_ctx,
                    seed_handles=seed_handles,
                    confirmed_names=confirmed_names,
                    confirmed_avatar_sigs=confirmed_av_sigs,
                    confirmed_urls=confirmed_urls,
                )
                existing_urls = {(h.profile_url or "").strip().lower() for h in disc_res.hits if h.profile_url}
                for ph in pivot_hits:
                    pu = (ph.profile_url or "").strip().lower()
                    if pu and pu in existing_urls:
                        continue
                    disc_res.hits.append(ph)
                    if on_event:
                        await _emit_ev(
                            on_event,
                            {"type": "hit_found", "hit": ph.to_profile_dict(redacted=False)},
                        )
                disc_res.outcomes.extend(pivot_outcomes)

        def _prov_status(configured: bool, *, requires_verif: bool = True) -> str:
            if not configured:
                return "unconfigured"
            if requires_verif and not verified_ownership:
                return "locked_unverified"
            return "active"

        provider_health = [
            {
                "id": "public_signals",
                "name": "Direct Public Signals (Gravatar, GitHub, Keybase, OpenPGP, Duolingo)",
                "stage": "Stage 1",
                "configured": True,
                "requires_verification": False,
                "status": "active",
                "env_var": None,
                "detail": "Always on without API keys",
            },
            {
                "id": "osint_industries",
                "name": "OSINT Industries",
                "stage": "Stage 2",
                "configured": osint_ind_prov.is_configured(),
                "requires_verification": True,
                "status": _prov_status(osint_ind_prov.is_configured()),
                "env_var": "OSINT_INDUSTRIES_API_KEY",
                "detail": "Direct email-to-social attribution across 400+ platforms",
            },
            {
                "id": "epieos",
                "name": "Epieos",
                "stage": "Stage 2",
                "configured": epieos_prov.is_configured(),
                "requires_verification": True,
                "status": _prov_status(epieos_prov.is_configured()),
                "env_var": "EPIEOS_API_KEY",
                "detail": "Email-to-Google, Instagram, X & social platform recovery",
            },
            {
                "id": "people_data",
                "name": "People Data / Social API",
                "stage": "Stage 2",
                "configured": people_data_prov.is_configured(),
                "requires_verification": True,
                "status": _prov_status(people_data_prov.is_configured()),
                "env_var": "PEOPLE_DATA_API_KEY + PEOPLE_DATA_API_URL",
                "detail": "Enriched LinkedIn, Facebook, Instagram & X profiles",
            },
            {
                "id": "web_mentions",
                "name": "Public Web Mention Search (Brave / SerpAPI / Bing)",
                "stage": "Stage 3",
                "configured": web_mention_prov.is_configured(),
                "requires_verification": True,
                "status": _prov_status(web_mention_prov.is_configured()),
                "env_var": "BRAVE_API_KEY | SERPAPI_KEY | BING_SEARCH_API_KEY",
                "detail": "Exact-match email mentions verified on destination pages",
            },
            {
                "id": "handle_pivot",
                "name": "Deep Handle Pivot & Public Enrichment",
                "stage": "Stage 4-5",
                "configured": handle_pivot_prov.is_configured(),
                "requires_verification": True,
                "status": _prov_status(handle_pivot_prov.is_configured()),
                "env_var": "ENABLE_DEEP_SOCIAL_ENRICHMENT=true",
                "detail": "WhatsMyName handle correlation + og:/JSON-LD public metadata",
            },
            {
                "id": "hunter",
                "name": "Hunter.io",
                "stage": "Stage 2",
                "configured": hunter_prov.is_configured(),
                "requires_verification": True,
                "status": _prov_status(hunter_prov.is_configured()),
                "env_var": "HUNTER_IO_API_KEY",
                "detail": "Domain/email professional attribution",
            },
        ]

        # Convert AccountHits into unified dicts (redacting deep extra fields if unverified)
        hit_dicts = [h.to_profile_dict(redacted=not verified_ownership) for h in disc_res.hits]
        all_profile_candidates = hit_dicts + list(derived_recs)
        profiles: list[dict[str, Any]] = deduplicate_identity_records(all_profile_candidates)

        for prof in profiles:
            await _emit_ev(on_event, {"type": "profile_discovered", "profile": prof})

        correlations = correlate_identity_records(profiles, submitted_email=norm_email)
        if on_event and correlations:
            await _emit_ev(
                on_event,
                {"type": "correlation_updated", "correlations": correlations, "profiles": profiles},
            )

        # Gallery MUST include avatars from ALL hits (with perceptual dedupe)
        avatars = collect_profile_images(profiles)
        banners = collect_profile_banners(profiles)

        # Dedupe Names
        names_list: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        for prof in profiles:
            dname = (prof.get("display_name") or "").strip()
            if dname and dname.lower() not in seen_names:
                seen_names.add(dname.lower())
                names_list.append(
                    {
                        "name": dname,
                        "platform": prof.get("platform"),
                        "profile_url": prof.get("profile_url"),
                        "source": prof.get("source"),
                    }
                )
            for un in (prof.get("additional_fields") or {}).get("uid_names") or []:
                clean_u = str(un).strip()
                if clean_u and clean_u.lower() not in seen_names:
                    seen_names.add(clean_u.lower())
                    names_list.append(
                        {
                            "name": clean_u,
                            "platform": prof.get("platform"),
                            "profile_url": prof.get("profile_url"),
                            "source": prof.get("source"),
                        }
                    )

        for hit in disc_res.hits:
            for un in (hit.raw_fields or {}).get("uid_names") or []:
                clean_u = str(un).strip()
                if clean_u and clean_u.lower() not in seen_names:
                    seen_names.add(clean_u.lower())
                    names_list.append(
                        {
                            "name": clean_u,
                            "platform": hit.platform_name,
                            "profile_url": hit.profile_url,
                            "source": hit.source,
                        }
                    )

        # Dedupe Usernames
        usernames_list: list[dict[str, Any]] = []
        seen_users: set[tuple[str, str]] = set()
        for prof in profiles:
            uname = (prof.get("username") or "").strip().lstrip("@")
            plat = str(prof.get("platform") or "")
            if uname and (uname.lower(), plat.lower()) not in seen_users:
                seen_users.add((uname.lower(), plat.lower()))
                usernames_list.append(
                    {
                        "username": uname,
                        "platform": plat,
                        "profile_url": prof.get("profile_url"),
                        "source": prof.get("source"),
                        "match_type": prof.get("match_type"),
                    }
                )

        # Dedupe Locations across all hits (check raw_fields if redacted is False)
        locations_list: list[dict[str, Any]] = []
        seen_locs: set[str] = set()
        for prof in profiles:
            loc = (prof.get("location") or "").strip()
            if loc and loc.lower() not in seen_locs:
                seen_locs.add(loc.lower())
                locations_list.append(
                    {
                        "location": loc,
                        "platform": prof.get("platform"),
                        "profile_url": prof.get("profile_url"),
                        "source": prof.get("source"),
                    }
                )

        # Connected emails (submitted + OpenPGP/GitHub/Gravatar connected + historical breach)
        connected_emails: list[dict[str, str]] = [
            {"email": norm_email, "category": "submitted_email", "source": "Submitted Address"}
        ]
        seen_em = {norm_email.lower()}
        for prof in profiles:
            af = prof.get("additional_fields") or {}
            for cand in [prof.get("email"), *(af.get("connected_emails") or [])]:
                em_val = (str(cand or "")).strip().lower()
                if em_val and "@" in em_val and em_val not in seen_em:
                    seen_em.add(em_val)
                    connected_emails.append(
                        {
                            "email": em_val,
                            "category": "publicly_associated_email",
                            "source": prof.get("source") or prof.get("platform") or "Public Source",
                        }
                    )
        # Also extract connected emails from hit.raw_fields + GitHub PushEvents
        from app.modules import email_breach_intelligence as _ebi
        for hit in disc_res.hits:
            for ce in (hit.raw_fields or {}).get("connected_emails") or []:
                cem_val = str(ce or "").strip().lower()
                if cem_val and "@" in cem_val and cem_val not in seen_em:
                    seen_em.add(cem_val)
                    connected_emails.append(
                        {
                            "email": cem_val,
                            "category": "publicly_associated_email",
                            "source": hit.source or hit.platform_name or "Public Source",
                        }
                    )
            if hit.platform_id == "github" and hit.username:
                try:
                    ev_r = await _ebi.safe_get(
                        f"https://api.github.com/users/{hit.username}/events/public",
                        params={"per_page": 10},
                        timeout=4.0,
                    )
                    if ev_r.status_code == 200:
                        for ev in ev_r.json() or []:
                            for c in (ev.get("payload") or {}).get("commits") or []:
                                cem = ((c.get("author") or {}).get("email") or "").strip().lower()
                                if cem and "@" in cem and not cem.endswith("noreply.github.com") and cem not in seen_em:
                                    seen_em.add(cem)
                                    connected_emails.append(
                                        {
                                            "email": cem,
                                            "category": "publicly_associated_email",
                                            "source": f"GitHub Public PushEvent (@{hit.username})",
                                        }
                                    )
                except Exception:
                    pass

        merged_breaches = breach_summary.get("services") or []
        if merged_breaches:
            connected_emails.append(
                {
                    "email": norm_email,
                    "category": "historical_breach_exposure",
                    "source": f"{len(merged_breaches)} historical breach dataset(s)",
                }
            )

        # Phone numbers disclosed explicitly by public APIs only (masked)
        phones_list: list[dict[str, Any]] = []
        seen_phones: set[str] = set()
        for prof in profiles:
            raw_ph = prof.get("phone")
            if raw_ph:
                try:
                    parsed_ph = phonenumbers.parse(str(raw_ph), None)
                    e164 = phonenumbers.format_number(parsed_ph, phonenumbers.PhoneNumberFormat.E164)
                    if e164 not in seen_phones:
                        seen_phones.add(e164)
                        phones_list.append(
                            {
                                "masked_number": mask_phone_number(e164),
                                "country": phonenumbers.region_code_for_number(parsed_ph) or "",
                                "region": geocoder.description_for_number(parsed_ph, "en") or "",
                                "line_type": LINE_TYPE_LABELS.get(phonenumbers.number_type(parsed_ph), "Unknown"),
                                "carrier": carrier.name_for_number(parsed_ph, "en") or None,
                                "platform": prof.get("platform"),
                                "source": prof.get("source"),
                            }
                        )
                except Exception:
                    pass

        # Real evidence-only dates (no fabrication)
        all_dates: list[str] = []
        for b in merged_breaches:
            if b.get("breach_date") and re.match(r"^\d{4}", str(b["breach_date"])):
                all_dates.append(str(b["breach_date"])[:10])
        for p in profiles:
            for dk in ("joined_at", "last_active_at"):
                val = p.get(dk)
                if val and re.match(r"^\d{4}-\d{2}-\d{2}", str(val)):
                    all_dates.append(str(val)[:10])
        all_dates_sorted = sorted(all_dates)

        linked_accounts = [
            {
                **p,
                "url": p.get("profile_url"),
                "joined_date": p.get("joined_at"),
                "last_active": p.get("last_active_at"),
                "raw_fields": p.get("additional_fields") or {},
            }
            for p in profiles
        ]

        findings: list[ModuleFinding] = []
        if merged_breaches:
            sev = (
                FindingSeverity.HIGH
                if any("password" in " ".join(b.get("data_classes", [])).lower() for b in merged_breaches)
                else FindingSeverity.MEDIUM
            )
            findings.append(
                ModuleFinding(
                    severity=sev,
                    title=f"Email appeared in {len(merged_breaches)} historical data breach(es)",
                    description=(
                        f"Breached services: {', '.join(b['service'] for b in merged_breaches[:8])}. "
                        "Exposed attributes: "
                        + ", ".join(sorted({dc for b in merged_breaches for dc in b.get("data_classes", [])})[:10])
                    ),
                    remediation="Change reused passwords immediately and enable phishing-resistant MFA.",
                )
            )
        explicit_profiles = [p for p in profiles if p.get("match_type") in ("explicit_public_email", "public_commit_email", "verified_cross_link")]
        if explicit_profiles:
            findings.append(
                ModuleFinding(
                    severity=FindingSeverity.LOW,
                    title=f"Email explicitly associated with {len(explicit_profiles)} public online account(s)",
                    description="Platforms: " + ", ".join(p["platform"] for p in explicit_profiles[:8]),
                    remediation="Review public profile email visibility settings and commit author metadata.",
                )
            )

        risk = RiskEngine.calculate_score(findings)
        exposed_types = sorted({dc for b in merged_breaches for dc in b.get("data_classes", [])})

        # Build unified source telemetry preserving found | not_found | unknown | rate_limited | error | unavailable
        source_statuses = [
            {
                "source": "Email DNS/MX/SPF/DMARC/WHOIS",
                "status": "found" if mail_meta.get("mx_valid") else "not_found",
                "detail": mail_meta.get("provider_name"),
            }
        ] + [
            {
                "source": o.platform_name,
                "status": o.status,
                "detail": o.detail,
                "method": o.method,
            }
            for o in disc_res.outcomes
        ] + [
            {
                "source": ps["source"],
                "status": (
                    "found"
                    if ps["state"] == "match_found"
                    else "not_found"
                    if ps["state"] == "no_match"
                    else ps["state"]
                ),
                "detail": ps["detail"],
            }
            for ps in breach_summary.get("provider_statuses", [])
        ]

        discovered_plats = {p["platform"].lower() for p in profiles} | {
            (b.get("service") or "").lower() for b in merged_breaches
        }
        unsupported_sources = [
            {
                "platform": pname,
                "category": pcat,
                "status": "unavailable",
                "reason": "Requires configured licensed provider or opt-in non-notifying verified plugin",
            }
            for pname, pcat in UNSUPPORTED_DIRECT_EMAIL_PLATFORMS
            if pname.lower() not in discovered_plats
        ]

        checked_total = disc_res.checked_count + len(breach_summary.get("provider_statuses", [])) + 1
        unavail_total = disc_res.unavailable_count
        summary_line = (
            f"Checked {disc_res.total_target_platforms} catalog platforms ({checked_total} active checks), "
            f"{len(profiles)} found, {unavail_total} unavailable."
        )

        gravatar_profile = next((p for p in profiles if p.get("platform") == "Gravatar"), None)
        if on_progress:
            on_progress(100, "Email digital footprint investigation complete")

        return ModuleResult(
            module_name=self.name,
            mode=self.mode,
            status="success",
            data={
                "identifier_type": "email",
                "email": norm_email,
                "verified": verified_ownership,
                "ownership_gate_notice": disc_res.ownership_gate_notice,
                "coverage": disc_res.coverage,
                "social_connectors": {
                    "active": [
                        name
                        for name, ok in (
                            ("GitHub Social Accounts API", True),
                            ("Gravatar Verified Cross-Links", True),
                            ("Keybase Verified Proofs", True),
                            ("Social Search API (Brave/SerpAPI/Bing)", search_social_prov.is_configured()),
                            ("People Data / Social API", people_data_prov.is_configured()),
                            ("OSINT Industries API", osint_ind_prov.is_configured()),
                            ("Epieos API", epieos_prov.is_configured()),
                        )
                        if ok
                    ],
                    "optional_keys_for_direct_social": [
                        {"env": "BRAVE_API_KEY / SERPAPI_KEY / BING_SEARCH_API_KEY", "unlocks": "Indexed LinkedIn, Facebook, Instagram, X & YouTube links"},
                        {"env": "PEOPLE_DATA_API_KEY + PEOPLE_DATA_API_URL", "unlocks": "Direct verified LinkedIn, Facebook, Instagram & Twitter enrichment"},
                        {"env": "OSINT_INDUSTRIES_API_KEY / EPIEOS_API_KEY", "unlocks": "Multi-platform social account attribution (400+ platforms)"},
                    ],
                    "dork_links": build_social_dork_links(norm_email),
                },
                "provider_health": provider_health,
                "discovery_summary": {
                    "total_platforms": disc_res.total_target_platforms,
                    "checked_count": checked_total,
                    "found_count": len(profiles),
                    "unavailable_count": unavail_total,
                    "unknown_count": disc_res.unknown_count,
                    "rate_limited_count": disc_res.rate_limited_count,
                    "error_count": disc_res.error_count,
                    "summary_line": summary_line,
                },
                "notice": LEADS_DISCLAIMER,
                "mail_provider": {
                    "domain": mail_meta.get("domain"),
                    "mx_valid": mail_meta.get("mx_valid", False),
                    "mx_hosts": mail_meta.get("mx_hosts", []),
                    "provider_name": mail_meta.get("provider_name") or detect_mail_provider(mail_meta.get("mx_hosts", [])),
                },
                "mail_metadata": mail_meta,
                "summary": {
                    "total_found": len(profiles) + len(merged_breaches),
                    "profile_pictures_count": len(avatars),
                    "banners_count": len(banners),
                    "usernames_count": len(usernames_list),
                    "names_count": len(names_list),
                    "emails_count": len(connected_emails),
                    "locations_count": len(locations_list),
                    "phone_numbers_count": len(phones_list),
                    "social_accounts_count": len(profiles),
                    "linked_accounts_count": len(profiles),
                    "breach_count": len(merged_breaches),
                    "sources_checked": len(source_statuses),
                    "first_seen": all_dates_sorted[0] if all_dates_sorted else None,
                    "last_seen": all_dates_sorted[-1] if all_dates_sorted else None,
                    "profile_pictures": [a["url"] for a in avatars],
                    "profile_picture_gallery": avatars,
                    "banners": banners,
                    "names": [n["name"] for n in names_list],
                    "name_records": names_list,
                    "usernames": [u["username"] for u in usernames_list],
                    "username_records": usernames_list,
                    "locations": [loc["location"] for loc in locations_list],
                    "location_records": locations_list,
                    "connected_emails": connected_emails,
                    "phone_numbers": phones_list,
                    "exposed_data_types": exposed_types,
                    "password_strength": breach_summary.get("password_strength") or {},
                    "xposedornot_risk": breach_summary.get("xposedornot_risk") or {},
                },
                "profiles": profiles,
                "correlations": correlations,
                "source_statuses": source_statuses,
                "unsupported_platforms": unsupported_sources,
                "breach_summary": breach_summary,
                "linked_accounts": linked_accounts,
                "gravatar": gravatar_profile,
                "recommendations": [
                    "Rotate passwords on any service appearing in historical breach results.",
                    "Enable authenticator-app or hardware-key (FIDO2/Passkey) MFA everywhere supported.",
                    "Remove personal emails from public Git commits and developer/PGP profiles where privacy is desired.",
                ],
                "risk": {
                    "score": risk.score,
                    "level": risk.level,
                    "grade": risk.grade,
                    "summary": risk.summary,
                },
            },
            findings=findings,
        )


class IdentityPhoneModule(BaseModule):
    """Generates full carrier/line-type & optional breach report for a verified phone number."""

    name = "identity_phone"
    description = "Verified phone parsing (libphonenumber), carrier/line type, and optional breach check"
    mode = ModuleMode.PASSIVE
    timeout = 15

    async def run(
        self,
        target: str,
        on_progress: Optional[ProgressCallback] = None,
        *,
        default_region: str = "US",
    ) -> ModuleResult:
        norm_phone = normalize_identifier("phone", target, default_region=default_region)
        parsed = phonenumbers.parse(norm_phone, None)
        valid = phonenumbers.is_valid_number(parsed)
        possible = phonenumbers.is_possible_number(parsed)
        region_code = phonenumbers.region_code_for_number(parsed) or ""
        region_desc = geocoder.description_for_number(parsed, "en") or region_code or "Unknown"
        carrier_name = carrier.name_for_number(parsed, "en") or "Unknown / Unassigned"
        num_type_code = phonenumbers.number_type(parsed)
        line_type = LINE_TYPE_LABELS.get(num_type_code, "Unknown")
        timezones = list(pn_timezone.time_zones_for_number(parsed) or [])

        if on_progress:
            on_progress(50, "Checking optional official phone breach provider...")

        breaches: list[dict[str, Any]] = []
        breach_status = "Optional official phone breach provider not configured"
        if settings.PHONE_BREACH_API_URL and settings.PHONE_BREACH_API_KEY:
            try:
                resp = await safe_get(
                    settings.PHONE_BREACH_API_URL,
                    params={"phone": norm_phone},
                    headers={"Authorization": f"Bearer {settings.PHONE_BREACH_API_KEY}"},
                    timeout=8.0,
                )
                if resp.status_code == 200:
                    payload = resp.json() or {}
                    breaches = payload.get("breaches", []) if isinstance(payload, dict) else []
                    breach_status = "Official phone breach API"
                else:
                    breach_status = f"Phone breach API returned HTTP {resp.status_code}"
            except Exception as exc:
                breach_status = f"Phone breach API error: {type(exc).__name__}"

        findings: list[ModuleFinding] = []
        if num_type_code == PhoneNumberType.MOBILE:
            findings.append(
                ModuleFinding(
                    severity=FindingSeverity.INFO,
                    title="Mobile line susceptible to SIM-swap / port-out attacks if SMS 2FA is active",
                    description="Mobile phone numbers used for SMS OTPs are targeted in SIM-swap attacks.",
                    remediation="Set a carrier port-out PIN and migrate high-value accounts to authenticator app or hardware MFA.",
                )
            )
        if breaches:
            findings.append(
                ModuleFinding(
                    severity=FindingSeverity.HIGH,
                    title=f"Phone number listed in {len(breaches)} official breach record(s)",
                    description=f"Provider {breach_status} matched this verified phone number.",
                    remediation="Remove phone number from public social profiles and watch for smishing attempts.",
                )
            )

        risk = RiskEngine.calculate_score(findings)
        recommendations = [
            "Enable a carrier SIM-swap / number-lock PIN with your mobile network operator.",
            "Replace SMS 2FA with an authenticator app or FIDO2 security key.",
            "Remove your phone number from public social profiles, WHOIS, and developer directories.",
        ]

        if on_progress:
            on_progress(100, "Verified phone exposure report complete")

        return ModuleResult(
            module_name=self.name,
            mode=self.mode,
            status="success",
            data={
                "identifier_type": "phone",
                "verified": True,
                "notice": LEADS_DISCLAIMER,
                "technical": {
                    "e164": norm_phone,
                    "masked_number": mask_phone_number(norm_phone),
                    "international": phonenumbers.format_number(
                        parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
                    ),
                    "valid": bool(valid),
                    "possible": bool(possible),
                    "region_code": region_code,
                    "region": region_desc,
                    "carrier": carrier_name,
                    "line_type": line_type,
                    "timezones": timezones,
                    "locked": False,
                },
                "breach_summary": {
                    "provider_status": breach_status,
                    "total_breaches": len(breaches),
                    "services": breaches,
                },
                "recommendations": recommendations,
                "risk": {
                    "score": risk.score,
                    "level": risk.level,
                    "grade": risk.grade,
                    "summary": risk.summary,
                },
            },
            findings=findings,
        )
