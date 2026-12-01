# =============================================================================
# FootprintHub — Multi-Source Email Account Discovery Orchestrator
# =============================================================================
# Concurrently invokes documented public APIs & authorized breach intelligence
# sources, streams live source states (Pending -> Searching -> Match found |
# No match | Unavailable | Rate limited | Failed), and never probes private
# login/signup/forgot-password forms or fabricates matches.
# =============================================================================

import asyncio
import re
from typing import Any, Awaitable, Callable, Optional

from app.modules.email_breach_intelligence import collect_email_breach_intelligence
from app.modules.email_metadata import collect_email_metadata
from app.modules.email_profile_enrichment import (
    enrich_handle_official_apis,
    fetch_duolingo_by_email,
    fetch_github_by_email,
    fetch_gitlab_by_email,
    fetch_gravatar_by_email,
    fetch_openpgp_by_email,
)
from app.modules.identity_normalizer import (
    deduplicate_identity_records,
    normalize_identity_record,
)
from app.modules.identity_username_module import IdentityUsernameModule

EventEmitter = Callable[[dict[str, Any]], Awaitable[None] | None]

# Platforms lacking public unauthenticated email-lookup APIs:
# never probe login/signup/reset forms; report honestly as unavailable by email
# unless matched via Gravatar verified links, cross-links, or historical breaches.
UNSUPPORTED_DIRECT_EMAIL_PLATFORMS: list[tuple[str, str]] = [
    ("Spotify", "Entertainment"),
    ("YouTube", "Social Media"),
    ("LinkedIn", "Professional Network"),
    ("Instagram", "Social Media"),
    ("X", "Social Media"),
    ("Pinterest", "Social Media"),
    ("Twitch", "Streaming"),
    ("Steam", "Gaming"),
    ("Discord", "Messaging"),
    ("Microsoft", "Cloud & Identity"),
    ("Adobe", "Productivity"),
    ("Dropbox", "Cloud Storage"),
    ("Zoom", "Communications"),
    ("Canva", "Design"),
    ("Figma", "Design"),
    ("Asana", "Productivity"),
    ("Coursera", "Education"),
    ("HackerRank", "Developer Platform"),
    ("Etsy", "E-Commerce"),
    ("Quizizz", "Education"),
    ("AJIO", "E-Commerce"),
    ("Zapier", "Automation"),
]


async def _emit(cb: Optional[EventEmitter], payload: dict[str, Any]) -> None:
    if cb is None:
        return
    maybe = cb(payload)
    if asyncio.iscoroutine(maybe):
        await maybe


async def discover_email_exposure(
    norm_email: str,
    *,
    include_derived_usernames: bool = True,
    derived_max_sites: int = 45,
    on_event: Optional[EventEmitter] = None,
) -> dict[str, Any]:
    """
    Execute all legal email discovery adapters concurrently with live progress
    tracking per source. Returns normalized profiles, historical breaches,
    connected emails, metadata, and per-source telemetry.
    """
    local_part = norm_email.split("@", 1)[0]
    source_plan = [
        {"source": "Email DNS/MX/SPF/DMARC/WHOIS", "status": "pending"},
        {"source": "Gravatar Public API", "status": "pending"},
        {"source": "GitHub Public API", "status": "pending"},
        {"source": "GitLab Public API", "status": "pending"},
        {"source": "OpenPGP Keyservers", "status": "pending"},
        {"source": "Duolingo Public API", "status": "pending"},
        {"source": "Breach Intelligence (XposedOrNot/HackMyIP/HIBP)", "status": "pending"},
        {"source": "WhatsMyName Derived Handle Leads", "status": "pending"},
    ]

    async def _run_source(label: str, coro):
        await _emit(on_event, {"type": "source_status", "source": label, "status": "searching"})
        try:
            res = await coro
            state = res.get("state", "no_match") if isinstance(res, dict) else "match_found"
            await _emit(
                on_event,
                {
                    "type": "source_status",
                    "source": label,
                    "status": state,
                    "detail": res.get("detail") if isinstance(res, dict) else None,
                },
            )
            return res
        except Exception as exc:
            await _emit(
                on_event,
                {"type": "source_status", "source": label, "status": "failed", "detail": type(exc).__name__},
            )
            return {"state": "failed", "records": [], "emails": []}

    async def _meta_wrapped():
        meta = await collect_email_metadata(norm_email)
        await _emit(on_event, {"type": "metadata_ready", "mail_metadata": meta})
        return {"state": "match_found" if meta.get("mx_valid") else "no_match", "meta": meta}

    async def _breach_wrapped():
        breaches = await collect_email_breach_intelligence(norm_email)
        state = "match_found" if breaches["total_breaches"] > 0 else "no_match"
        for b in breaches["services"]:
            await _emit(on_event, {"type": "breach_discovered", "breach": b})
        return {"state": state, "breaches": breaches, "detail": f"{breaches['total_breaches']} breach(es)"}

    async def _derived_wrapped():
        if not include_derived_usernames or not re.match(r"^[a-zA-Z0-9._-]{3,64}$", local_part):
            return {"state": "unavailable", "records": [], "detail": "Skipped derived-handle scan"}
        u_mod = IdentityUsernameModule(concurrency=8, per_site_timeout=4.0, max_sites=derived_max_sites)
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
        return {
            "state": "match_found" if recs else "no_match",
            "records": recs,
            "detail": f"{len(recs)} handle lead(s)",
        }

    (
        meta_wrap,
        grav_res,
        gh_res,
        gl_res,
        pgp_res,
        duo_res,
        breach_wrap,
        derived_wrap,
    ) = await asyncio.gather(
        _run_source("Email DNS/MX/SPF/DMARC/WHOIS", _meta_wrapped()),
        _run_source("Gravatar Public API", fetch_gravatar_by_email(norm_email)),
        _run_source("GitHub Public API", fetch_github_by_email(norm_email)),
        _run_source("GitLab Public API", fetch_gitlab_by_email(norm_email)),
        _run_source("OpenPGP Keyservers", fetch_openpgp_by_email(norm_email)),
        _run_source("Duolingo Public API", fetch_duolingo_by_email(norm_email)),
        _run_source("Breach Intelligence (XposedOrNot/HackMyIP/HIBP)", _breach_wrapped()),
        _run_source("WhatsMyName Derived Handle Leads", _derived_wrapped()),
    )

    all_records: list[dict[str, Any]] = []
    for block in (grav_res, gh_res, gl_res, pgp_res, duo_res, derived_wrap):
        if isinstance(block, dict):
            all_records.extend(block.get("records") or [])

    # Follow verified Twitter cross-link found on GitHub if present
    cross_handles: set[str] = set()
    for rec in all_records:
        tw = (rec.get("additional_fields") or {}).get("twitter_username")
        if isinstance(tw, str) and tw.strip():
            cross_handles.add(tw.strip().lstrip("@"))

    deduped_profiles = deduplicate_identity_records(all_records)
    for prof in deduped_profiles:
        await _emit(on_event, {"type": "profile_discovered", "profile": prof})

    # Connected emails distinguished cleanly by category
    connected_emails: list[dict[str, str]] = [
        {"email": norm_email, "category": "submitted_email", "source": "Submitted Address"}
    ]
    seen_em = {norm_email.lower()}
    for block in (grav_res, gh_res, pgp_res):
        if not isinstance(block, dict):
            continue
        for ce in block.get("emails") or []:
            em_val = (ce.get("email") or "").strip().lower()
            if em_val and em_val not in seen_em:
                seen_em.add(em_val)
                connected_emails.append(
                    {
                        "email": em_val,
                        "category": "publicly_associated_email",
                        "source": ce.get("source") or "Public Source",
                    }
                )

    breach_data = breach_wrap.get("breaches") or {"total_breaches": 0, "services": [], "provider_statuses": []}

    source_statuses = [
        {"source": "Email DNS/MX/SPF/DMARC/WHOIS", "status": meta_wrap.get("state", "no_match")},
        {"source": "Gravatar Public API", "status": grav_res.get("state", "no_match"), "detail": grav_res.get("detail")},
        {"source": "GitHub Public API", "status": gh_res.get("state", "no_match"), "detail": gh_res.get("detail")},
        {"source": "GitLab Public API", "status": gl_res.get("state", "no_match"), "detail": gl_res.get("detail")},
        {"source": "OpenPGP Keyservers", "status": pgp_res.get("state", "no_match"), "detail": pgp_res.get("detail")},
        {"source": "Duolingo Public API", "status": duo_res.get("state", "unavailable"), "detail": duo_res.get("detail")},
        {"source": "WhatsMyName Derived Handle Leads", "status": derived_wrap.get("state", "no_match"), "detail": derived_wrap.get("detail")},
    ] + [
        {"source": ps["source"], "status": ps["state"], "detail": ps["detail"]}
        for ps in breach_data.get("provider_statuses", [])
    ]

    # Mark consumer platforms without public email APIs explicitly unavailable (unless discovered)
    discovered_plats = {p["platform"].lower() for p in deduped_profiles} | {
        (b.get("service") or "").lower() for b in breach_data.get("services", [])
    }
    unsupported_sources = [
        {
            "platform": pname,
            "category": pcat,
            "status": "unavailable",
            "reason": "No permitted unauthenticated public email API exists (no login/recovery probing used)",
        }
        for pname, pcat in UNSUPPORTED_DIRECT_EMAIL_PLATFORMS
        if pname.lower() not in discovered_plats
    ]

    return {
        "mail_metadata": meta_wrap.get("meta") or {},
        "profiles": deduped_profiles,
        "breach_summary": breach_data,
        "connected_emails": connected_emails,
        "cross_handles": sorted(cross_handles),
        "source_plan": source_plan,
        "source_statuses": source_statuses,
        "unsupported_platforms": unsupported_sources,
    }
