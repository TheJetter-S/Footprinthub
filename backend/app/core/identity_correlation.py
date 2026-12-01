# =============================================================================
# FootprintHub — Cross-Platform Identity Correlation Engine
# =============================================================================
# Compares discovered public profiles using explicit email association,
# cross-linked URLs/handles, shared websites, avatar signatures, usernames,
# and Unicode-safe display names. Outputs transparent scores, evidence,
# source URLs, reasoning, and explicit alternative explanations.
# =============================================================================

import re
import urllib.parse
from typing import Any, Optional

from app.modules.profile_image_collector import compute_avatar_signature

STOPWORDS = {"the", "and", "for", "with", "from", "that", "this", "into", "about", "user"}


def _name_tokens(text: Optional[str]) -> set[str]:
    if not text:
        return set()
    # Preserve Unicode word characters cleanly
    words = re.findall(r"[^\W_]{2,}", text.casefold(), re.UNICODE)
    return {w for w in words if w not in STOPWORDS}


def _host_of(url: Optional[str]) -> str:
    if not url:
        return ""
    u = url.strip()
    if not u.startswith(("http://", "https://")):
        u = f"https://{u}"
    return (urllib.parse.urlparse(u).hostname or "").lower().removeprefix("www.")


def correlate_identity_records(
    records: list[dict[str, Any]],
    *,
    submitted_email: Optional[str] = None,
) -> list[dict[str, Any]]:
    """
    Correlate normalized discovery records and attach transparent confidence
    scores, corroboration evidence, reason strings, and alternative explanations.
    A standalone username match is never labeled verified ownership.
    """
    clean_submitted = (submitted_email or "").strip().lower()
    correlations: list[dict[str, Any]] = []

    for rec in records:
        if not isinstance(rec, dict):
            continue
        score = 0
        evidence: list[str] = list(rec.get("evidence") or [])
        reasons: list[str] = []

        rec_email = (rec.get("email") or "").strip().lower()
        match_type = rec.get("match_type") or "derived_username_lead"
        uname = (rec.get("username") or "").strip().lower()
        d_toks = _name_tokens(rec.get("display_name"))
        w_host = _host_of(rec.get("website"))
        av_sig = compute_avatar_signature(rec["avatar_url"]) if rec.get("avatar_url") else ""

        if match_type == "explicit_public_email" or (clean_submitted and rec_email == clean_submitted):
            score += 85
            reasons.append(f"Explicit public email match ({clean_submitted or rec_email})")
        elif match_type in ("verified_cross_link", "public_pgp_uid"):
            score += 80
            reasons.append("Verified cross-linked account or public OpenPGP UID binding")
        elif match_type == "public_commit_email":
            score += 75
            reasons.append("Public Git commit author-email attribution")
        else:
            score += 20
            reasons.append("Matching candidate username only (requires corroboration)")

        peers = [p for p in records if p is not rec]
        cross_name_plats: list[str] = []
        cross_web_plats: list[str] = []
        cross_av_plats: list[str] = []
        cross_handle_plats: list[str] = []
        explicit_link_plats: list[str] = []

        for peer in peers:
            p_plat = str(peer.get("platform") or "Peer")
            if d_toks and (_name_tokens(peer.get("display_name")) & d_toks):
                cross_name_plats.append(p_plat)
            if w_host and w_host == _host_of(peer.get("website")):
                cross_web_plats.append(p_plat)
            if av_sig and peer.get("avatar_url") and av_sig == compute_avatar_signature(peer["avatar_url"]):
                cross_av_plats.append(p_plat)
            if uname and (peer.get("username") or "").strip().lower() == uname:
                cross_handle_plats.append(p_plat)
            peer_url = (peer.get("profile_url") or "").lower()
            rec_blob = f"{rec.get('bio') or ''} {rec.get('website') or ''} {rec.get('additional_fields') or ''}".lower()
            if (peer.get("username") and str(peer["username"]).lower() in rec_blob and p_plat.lower() in rec_blob) or (
                peer_url and peer_url in rec_blob
            ):
                explicit_link_plats.append(p_plat)

        if explicit_link_plats:
            score += 15
            msg = f"Explicit cross-profile link referencing {', '.join(sorted(set(explicit_link_plats)))}"
            if msg not in evidence:
                evidence.append(msg)
            reasons.append(msg)
        if cross_web_plats:
            score += 15
            msg = f"Matching public website domain ({w_host}) across {', '.join(sorted(set(cross_web_plats)))}"
            if msg not in evidence:
                evidence.append(msg)
            reasons.append(msg)
        if cross_av_plats:
            score += 10
            msg = f"Similar public avatar signature on {', '.join(sorted(set(cross_av_plats)))}"
            if msg not in evidence:
                evidence.append(msg)
            reasons.append(msg)
        if cross_name_plats:
            score += 5
            msg = f"Display name tokens overlap with {', '.join(sorted(set(cross_name_plats)))}"
            if msg not in evidence:
                evidence.append(msg)
            reasons.append(msg)
        if cross_handle_plats and match_type == "derived_username_lead":
            score += 10
            msg = f"Shared handle @{uname} seen on {', '.join(sorted(set(cross_handle_plats)))}"
            if msg not in evidence:
                evidence.append(msg)
            reasons.append(msg)

        final_score = max(0, min(100, score))
        level = "High" if final_score >= 75 else "Medium" if final_score >= 40 else "Low"
        rec["confidence"] = final_score
        rec["confidence_level"] = level
        rec["evidence"] = list(dict.fromkeys(evidence))

        alt_expl = (
            "Shared usernames derived from an email prefix or identical display names frequently belong to different individuals with similar names or handles."
            if match_type == "derived_username_lead"
            else "Even when an email appears in public metadata or commit history, mail forwarding, team-shared addresses, or outdated profiles should be ruled out manually."
        )

        correlations.append(
            {
                "platform": rec.get("platform"),
                "username": rec.get("username"),
                "profile_url": rec.get("profile_url"),
                "match_type": match_type,
                "confidence": final_score,
                "confidence_level": level,
                "evidence": rec["evidence"],
                "source_url": rec.get("source_url") or rec.get("profile_url"),
                "reason": "; ".join(dict.fromkeys(reasons)),
                "alternative_explanations": alt_expl,
            }
        )

    return correlations
