# =============================================================================
# FootprintHub — Identity Exposure Pivot Engine (Depth <= 2, Queries <= 50)
# =============================================================================
# Extracts candidate handles/emails from enriched profiles as *suggested*
# pivots requiring explicit user approval. Email/phone pivots require ownership
# verification; all pivots respect opt-out registry and safety bounds.
# =============================================================================

import re
from typing import Any, Optional

MAX_PIVOT_DEPTH = 2
MAX_PIVOT_QUERIES = 50

AT_HANDLE_RE = re.compile(r"(?:^|[\s(])@([a-zA-Z0-9._-]{3,39})\b")
EMAIL_CANDIDATE_RE = re.compile(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")


def extract_suggested_pivots(
    profiles: list[dict[str, Any]],
    *,
    exclude_handles: Optional[set[str]] = None,
    exclude_emails: Optional[set[str]] = None,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """
    Scan enriched profile metadata for newly discovered handles or email leads.
    Returns suggestions ONLY — callers must obtain explicit user approval before pivoting.
    """
    seen_u = {h.lower().lstrip("@") for h in (exclude_handles or set()) if h}
    seen_e = {e.lower() for e in (exclude_emails or set()) if e}
    suggestions: list[dict[str, Any]] = []

    def _add_suggestion(id_type: str, val: str, platform: str, reason: str):
        if len(suggestions) >= limit:
            return
        clean = val.strip()
        if id_type == "username":
            norm = clean.lstrip("@").lower()
            if not norm or len(norm) < 3 or norm in seen_u:
                return
            seen_u.add(norm)
            suggestions.append(
                {
                    "identifier_type": "username",
                    "value": norm,
                    "source_platform": platform,
                    "requires_verification": False,
                    "reason": reason,
                }
            )
        elif id_type == "email":
            norm = clean.lower()
            if not norm or norm in seen_e:
                return
            seen_e.add(norm)
            suggestions.append(
                {
                    "identifier_type": "email",
                    "value": norm,
                    "source_platform": platform,
                    "requires_verification": True,
                    "reason": reason,
                }
            )

    for prof in profiles:
        if not isinstance(prof, dict):
            continue
        platform = prof.get("platform") or "Public Profile"
        raw = prof.get("raw_fields") or {}
        bio = prof.get("bio") or ""

        # Structured Twitter/X username from GitHub API
        tw = raw.get("twitter_username")
        if isinstance(tw, str) and tw.strip():
            _add_suggestion("username", tw, platform, f"Linked Twitter/X handle on {platform}")

        # Structured linked accounts from Gravatar
        for acc in raw.get("accounts") or []:
            if isinstance(acc, dict) and acc.get("username"):
                _add_suggestion(
                    "username",
                    str(acc["username"]),
                    platform,
                    f"Linked {acc.get('shortname', 'social')} account on {platform}",
                )

        # @mentions in bio
        for hm in AT_HANDLE_RE.findall(bio):
            _add_suggestion("username", hm, platform, f"Mentioned in {platform} bio")

        # Email addresses in bio/raw text
        for em in EMAIL_CANDIDATE_RE.findall(f"{bio} {prof.get('website') or ''}"):
            _add_suggestion("email", em, platform, f"Listed on {platform} profile (requires OTP verification)")

    return suggestions
