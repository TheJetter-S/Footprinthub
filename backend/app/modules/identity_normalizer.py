# =============================================================================
# FootprintHub — Canonical Identity Normalization & Masking Utilities
# =============================================================================
# Normalizes public profile & breach attributions into one uniform schema,
# deduplicates repeated (platform, username/profile_url) hits while preserving
# source attribution and evidence lists, and provides privacy-safe masking.
# =============================================================================

import re
from datetime import datetime, timezone
from typing import Any, Optional

MATCH_TYPE_RANK = {
    "explicit_public_email": 5,
    "verified_cross_link": 4,
    "public_pgp_uid": 4,
    "public_commit_email": 3,
    "historical_breach_record": 2,
    "derived_username_lead": 1,
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def mask_email_for_display(email: Optional[str]) -> str:
    """Return privacy-masked email string for audit/history UI (e.g. a***e@example.com)."""
    clean = (email or "").strip()
    if "@" not in clean:
        return "***"
    local, dom = clean.split("@", 1)
    if len(local) <= 2:
        masked_local = f"{local[0]}***" if local else "***"
    else:
        masked_local = f"{local[:2]}{'*' * min(6, len(local) - 2)}{local[-1]}"
    return f"{masked_local}@{dom}"


def mask_phone_number(phone: Optional[str]) -> str:
    """Return masked phone digits (e.g. 70XXXXXX477) preserving prefix & last 3 digits."""
    digits = re.sub(r"\D", "", phone or "")
    if len(digits) <= 5:
        return "******"
    prefix = digits[:2]
    suffix = digits[-3:]
    mid = "X" * (len(digits) - 5)
    return f"{prefix}{mid}{suffix}"


def _clean_opt_str(val: Any) -> Optional[str]:
    if val is None:
        return None
    s = str(val).strip()
    return s if s else None


def _clean_opt_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _sanitize_additional_fields(raw: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Strip secret/password-like keys cleanly while keeping public metadata."""
    if not isinstance(raw, dict):
        return {}
    blocked_substrings = ("password", "secret", "token", "api_key", "private_key", "hash_value")
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if v is None or v == "" or v == [] or v == {}:
            continue
        kl = str(k).lower()
        if kl != "password_risk" and any(bs in kl for bs in blocked_substrings):
            continue
        out[str(k)] = v
    return out


def normalize_identity_record(
    *,
    platform: str,
    platform_category: str = "Online Account",
    username: Optional[str] = None,
    display_name: Optional[str] = None,
    email: Optional[str] = None,
    phone: Optional[str] = None,
    profile_url: Optional[str] = None,
    avatar_url: Optional[str] = None,
    banner_url: Optional[str] = None,
    bio: Optional[str] = None,
    location: Optional[str] = None,
    website: Optional[str] = None,
    followers: Optional[int] = None,
    following: Optional[int] = None,
    public_posts_or_repos: Optional[int] = None,
    joined_at: Optional[str] = None,
    last_active_at: Optional[str] = None,
    source: str,
    source_url: Optional[str] = None,
    match_type: str = "derived_username_lead",
    confidence: int = 30,
    evidence: Optional[list[str]] = None,
    collected_at: Optional[str] = None,
    additional_fields: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """
    Build a canonical normalized discovery record matching the platform schema.
    Unavailable fields are strictly left as None (never fabricated).
    """
    add_fields = _sanitize_additional_fields(additional_fields)
    if public_posts_or_repos is not None:
        add_fields.setdefault("public_posts_or_repos", int(public_posts_or_repos))

    return {
        "platform": str(platform).strip(),
        "platform_category": str(platform_category or "Online Account").strip(),
        "username": _clean_opt_str(username),
        "display_name": _clean_opt_str(display_name),
        "email": _clean_opt_str(email),
        "phone": _clean_opt_str(phone),
        "profile_url": _clean_opt_str(profile_url),
        "avatar_url": _clean_opt_str(avatar_url),
        "banner_url": _clean_opt_str(banner_url),
        "bio": _clean_opt_str(bio),
        "location": _clean_opt_str(location),
        "website": _clean_opt_str(website),
        "followers": _clean_opt_int(followers),
        "following": _clean_opt_int(following),
        "joined_at": _clean_opt_str(joined_at),
        "last_active_at": _clean_opt_str(last_active_at),
        "source": str(source).strip(),
        "source_url": _clean_opt_str(source_url),
        "match_type": match_type,
        "confidence": max(0, min(100, int(confidence))),
        "evidence": [str(e) for e in (evidence or []) if str(e).strip()],
        "collected_at": collected_at or utc_now_iso(),
        "additional_fields": add_fields,
    }


def deduplicate_identity_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Merge duplicate profile discoveries keyed by (normalized platform, handle or URL),
    preserving strongest evidence, non-null metadata, and source provenance.
    """
    merged: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}

    for rec in records:
        if not isinstance(rec, dict) or not rec.get("platform"):
            continue
        plat_k = str(rec["platform"]).strip().lower()
        ident_k = (
            (rec.get("username") or "").strip().lower()
            or (rec.get("profile_url") or "").strip().lower()
            or (rec.get("email") or "").strip().lower()
        )
        key = (plat_k, ident_k)

        if key not in by_key:
            copy_rec = {
                **rec,
                "evidence": list(dict.fromkeys(rec.get("evidence") or [])),
                "additional_fields": dict(rec.get("additional_fields") or {}),
            }
            by_key[key] = copy_rec
            merged.append(copy_rec)
            continue

        ex = by_key[key]
        for field in (
            "username",
            "display_name",
            "email",
            "phone",
            "profile_url",
            "avatar_url",
            "banner_url",
            "bio",
            "location",
            "website",
            "followers",
            "following",
            "joined_at",
            "last_active_at",
            "source_url",
        ):
            if ex.get(field) is None and rec.get(field) is not None:
                ex[field] = rec[field]

        if MATCH_TYPE_RANK.get(rec.get("match_type", ""), 0) > MATCH_TYPE_RANK.get(ex.get("match_type", ""), 0):
            ex["match_type"] = rec["match_type"]
            ex["source"] = rec.get("source") or ex["source"]
            if rec.get("source_url"):
                ex["source_url"] = rec["source_url"]

        ex["confidence"] = max(int(ex.get("confidence", 0)), int(rec.get("confidence", 0)))
        if rec.get("confidence_level") and ex.get("confidence", 0) >= 75:
            ex["confidence_level"] = "High"

        # Enrich link_status without ever downgrading confirmed -> requires_login -> possible
        _link_rank = {"confirmed": 3, "requires_login": 2, "possible": 1}
        cur_link = ex.get("link_status")
        new_link = rec.get("link_status")
        if _link_rank.get(new_link or "", 0) > _link_rank.get(cur_link or "", 0):
            ex["link_status"] = new_link

        # Enrich sources[], evidence[], signals[], evidence_items[], and additional_fields without overwriting
        if isinstance(ex.get("sources"), list) or isinstance(rec.get("sources"), list):
            merged_srcs = list(dict.fromkeys([*(ex.get("sources") or [ex.get("source")]), *(rec.get("sources") or [rec.get("source")])]))
            ex["sources"] = [s for s in merged_srcs if s]
        for ev in rec.get("evidence") or []:
            if ev not in ex["evidence"]:
                ex["evidence"].append(ev)
        if isinstance(ex.get("signals"), list):
            for sig in rec.get("signals") or []:
                if sig not in ex["signals"]:
                    ex["signals"].append(sig)
        if isinstance(ex.get("evidence_items"), list) or isinstance(rec.get("evidence_items"), list):
            existing_items = list(ex.get("evidence_items") or [])
            for item in rec.get("evidence_items") or []:
                if item not in existing_items:
                    existing_items.append(item)
            ex["evidence_items"] = existing_items
        for ak, av in (rec.get("additional_fields") or {}).items():
            ex["additional_fields"].setdefault(ak, av)
        if isinstance(ex.get("raw_fields"), dict) and isinstance(rec.get("raw_fields"), dict):
            for rk, rv in rec["raw_fields"].items():
                ex["raw_fields"].setdefault(rk, rv)

    return merged
