# =============================================================================
# FootprintHub — Official Public Profile & Account Enrichment Adapters
# =============================================================================
# Each adapter queries ONLY documented public APIs / authorized public datasets
# via safe_get_with_retry (SSRF-protected) and outputs normalized records + explicit
# source states (match_found | no_match | unavailable | rate_limited | failed).
# =============================================================================

import hashlib
import re
import urllib.parse
from typing import Any, Optional

from app.config import settings
from app.core.ssrf_guard import SSRFError
from app.modules.email_breach_intelligence import safe_get_with_retry
from app.modules.identity_normalizer import normalize_identity_record


def _github_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    if settings.GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {settings.GITHUB_TOKEN}"
    return headers


async def fetch_gravatar_by_email(email: str) -> dict[str, Any]:
    """Query Gravatar public MD5 JSON API returning main profile, banner, linked accounts & emails."""
    clean = email.strip().lower()
    email_md5 = hashlib.md5(clean.encode("utf-8")).hexdigest()
    api_url = f"https://en.gravatar.com/{email_md5}.json"

    try:
        resp = await safe_get_with_retry(api_url, timeout=6.0)
        if resp is None:
            return {"state": "failed", "records": [], "emails": [], "detail": "Request returned None"}
        if resp.status_code == 404:
            return {"state": "no_match", "records": [], "emails": [], "detail": "No public Gravatar profile"}
        if resp.status_code == 429:
            return {"state": "rate_limited", "records": [], "emails": [], "detail": "Gravatar HTTP 429"}
        if resp.status_code != 200:
            return {"state": "failed", "records": [], "emails": [], "detail": f"Gravatar HTTP {resp.status_code}"}

        entries = (resp.json() or {}).get("entry") or []
        if not entries:
            return {"state": "no_match", "records": [], "emails": [], "detail": "Empty Gravatar entry"}

        e = entries[0]
        urls = e.get("urls") or []
        website = urls[0].get("value") if urls and isinstance(urls[0], dict) else None
        bg = e.get("profileBackground") or {}
        banner_url = bg.get("url") if isinstance(bg, dict) else None

        linked_emails: list[dict[str, str]] = []
        for ge in e.get("emails") or []:
            if isinstance(ge, dict) and ge.get("value"):
                linked_emails.append({"email": str(ge["value"]).strip().lower(), "source": "Gravatar Public Profile"})

        records = [
            normalize_identity_record(
                platform="Gravatar",
                platform_category="Developer & Identity Hub",
                username=e.get("preferredUsername") or email_md5,
                display_name=e.get("displayName"),
                email=clean,
                profile_url=e.get("profileUrl") or f"https://en.gravatar.com/{email_md5}",
                avatar_url=e.get("thumbnailUrl"),
                banner_url=banner_url,
                bio=e.get("aboutMe"),
                location=e.get("currentLocation"),
                website=website,
                source="Gravatar Public JSON API",
                source_url=api_url,
                match_type="explicit_public_email",
                confidence=95,
                evidence=[f"MD5({clean}) resolved directly on en.gravatar.com"],
                additional_fields={"hash": e.get("hash"), "accounts_count": len(e.get("accounts") or [])},
            )
        ]

        for acc in e.get("accounts") or []:
            if not isinstance(acc, dict) or not acc.get("username"):
                continue
            plat_name = str(acc.get("shortname") or acc.get("domain") or "Linked Account").title()
            records.append(
                normalize_identity_record(
                    platform=plat_name,
                    platform_category="Verified Cross-Link",
                    username=str(acc["username"]),
                    email=clean,
                    profile_url=acc.get("url"),
                    source="Gravatar Verified Linked Account",
                    source_url=e.get("profileUrl") or api_url,
                    match_type="verified_cross_link",
                    confidence=90,
                    evidence=[f"Verified external account link on Gravatar profile ({plat_name})"],
                    additional_fields={"domain": acc.get("domain"), "verified": acc.get("verified")},
                )
            )

        return {"state": "match_found", "records": records, "emails": linked_emails, "detail": f"{len(records)} profile(s)"}
    except SSRFError as exc:
        return {"state": "failed", "records": [], "emails": [], "detail": f"SSRF blocked: {exc}"}
    except Exception as exc:
        return {"state": "failed", "records": [], "emails": [], "detail": type(exc).__name__}


async def fetch_github_by_email(email: str) -> dict[str, Any]:
    """Query GitHub Users, Commits & PushEvents public APIs for linked accounts & emails."""
    clean = email.strip().lower()
    headers = _github_headers()
    records: list[dict[str, Any]] = []
    connected_emails: list[dict[str, str]] = []
    seen_logins: set[str] = set()
    seen_emails: set[str] = {clean}
    rate_limited = False

    async def _enrich_login(login: Optional[str], evidence_msg: str, match_type: str):
        if not login or login.lower() in seen_logins:
            return
        seen_logins.add(login.lower())
        prof_data: dict[str, Any] = {}
        try:
            pr = await safe_get_with_retry(
                f"https://api.github.com/users/{urllib.parse.quote(login)}",
                headers=headers,
                timeout=6.0,
            )
            if pr is not None and pr.status_code == 200:
                prof_data = pr.json() or {}
        except Exception:
            pass

        pub_email = (prof_data.get("email") or "").strip().lower()
        if pub_email and pub_email not in seen_emails:
            seen_emails.add(pub_email)
            connected_emails.append({"email": pub_email, "source": f"GitHub Public Profile (@{login})"})

        try:
            ev_r = await safe_get_with_retry(
                f"https://api.github.com/users/{urllib.parse.quote(login)}/events/public",
                params={"per_page": 10},
                headers=headers,
                timeout=5.0,
            )
            if ev_r is not None and ev_r.status_code == 200:
                for ev in ev_r.json() or []:
                    for c in (ev.get("payload") or {}).get("commits") or []:
                        cem = ((c.get("author") or {}).get("email") or "").strip().lower()
                        if cem and "@" in cem and not cem.endswith("noreply.github.com") and cem not in seen_emails:
                            seen_emails.add(cem)
                            connected_emails.append({"email": cem, "source": f"GitHub Public PushEvent (@{login})"})
        except Exception:
            pass

        records.append(
            normalize_identity_record(
                platform="GitHub",
                platform_category="Developer Platform",
                username=login,
                display_name=prof_data.get("name"),
                email=pub_email or clean,
                profile_url=prof_data.get("html_url") or f"https://github.com/{login}",
                avatar_url=prof_data.get("avatar_url"),
                bio=prof_data.get("bio"),
                location=prof_data.get("location"),
                website=prof_data.get("blog") or None,
                followers=prof_data.get("followers"),
                following=prof_data.get("following"),
                public_posts_or_repos=prof_data.get("public_repos"),
                joined_at=prof_data.get("created_at"),
                last_active_at=prof_data.get("updated_at"),
                source="GitHub Public API",
                source_url=f"https://api.github.com/users/{urllib.parse.quote(login)}",
                match_type=match_type,
                confidence=95 if match_type == "explicit_public_email" else 88,
                evidence=[evidence_msg],
                additional_fields={
                    "company": prof_data.get("company"),
                    "twitter_username": prof_data.get("twitter_username"),
                    "public_gists": prof_data.get("public_gists"),
                },
            )
        )

    try:
        r_u = await safe_get_with_retry(
            "https://api.github.com/search/users",
            params={"q": f"{clean} in:email", "per_page": 5},
            headers=headers,
            timeout=6.0,
        )
        if r_u is not None:
            if r_u.status_code in (403, 429):
                rate_limited = True
            elif r_u.status_code == 200:
                for item in (r_u.json() or {}).get("items", []):
                    await _enrich_login(
                        item.get("login"),
                        f"Public GitHub profile matched {clean}",
                        "explicit_public_email",
                    )

        r_c = await safe_get_with_retry(
            "https://api.github.com/search/commits",
            params={"q": f"author-email:{clean}", "per_page": 5},
            headers=headers,
            timeout=6.0,
        )
        if r_c is not None:
            if r_c.status_code in (403, 429):
                rate_limited = True
            elif r_c.status_code == 200:
                for item in (r_c.json() or {}).get("items", []):
                    author = item.get("author") or {}
                    await _enrich_login(
                        author.get("login"),
                        f"Public git commit author-email matched {clean}",
                        "public_commit_email",
                    )
    except Exception as exc:
        return {"state": "failed", "records": records, "emails": connected_emails, "detail": type(exc).__name__}

    state = "match_found" if records else ("rate_limited" if rate_limited else "no_match")
    return {"state": state, "records": records, "emails": connected_emails, "detail": f"{len(records)} GitHub match(es)"}


async def fetch_gitlab_by_email(email: str) -> dict[str, Any]:
    """Query GitLab official Users REST API for public profiles explicitly matching email."""
    clean = email.strip().lower()
    try:
        resp = await safe_get_with_retry(
            "https://gitlab.com/api/v4/users",
            params={"search": clean},
            timeout=6.0,
        )
        if resp is None:
            return {"state": "failed", "records": [], "emails": [], "detail": "Request failed"}
        if resp.status_code == 429:
            return {"state": "rate_limited", "records": [], "emails": [], "detail": "GitLab HTTP 429"}
        if resp.status_code != 200:
            return {"state": "unavailable", "records": [], "emails": [], "detail": f"GitLab HTTP {resp.status_code}"}

        items = resp.json() or []
        records: list[dict[str, Any]] = []
        for u in items:
            if not isinstance(u, dict) or not u.get("username"):
                continue
            pub_email = (u.get("public_email") or u.get("email") or "").strip().lower()
            if pub_email and pub_email != clean:
                continue
            # Keep only when GitLab explicitly returns matching public_email
            if not pub_email:
                continue
            records.append(
                normalize_identity_record(
                    platform="GitLab",
                    platform_category="Developer Platform",
                    username=u["username"],
                    display_name=u.get("name"),
                    email=pub_email,
                    profile_url=u.get("web_url") or f"https://gitlab.com/{u['username']}",
                    avatar_url=u.get("avatar_url"),
                    location=u.get("location"),
                    website=u.get("website_url") or None,
                    joined_at=u.get("created_at"),
                    source="GitLab Public API",
                    source_url=f"https://gitlab.com/api/v4/users/{u.get('id', '')}",
                    match_type="explicit_public_email",
                    confidence=95,
                    evidence=[f"GitLab public_email matched {clean}"],
                    additional_fields={"state": u.get("state"), "organization": u.get("organization")},
                )
            )
        return {"state": "match_found" if records else "no_match", "records": records, "emails": [], "detail": f"{len(records)} GitLab match(es)"}
    except Exception as exc:
        return {"state": "failed", "records": [], "emails": [], "detail": type(exc).__name__}


async def fetch_openpgp_by_email(email: str) -> dict[str, Any]:
    """Query public OpenPGP VKS (keys.openpgp.org) and Ubuntu HKP keyservers."""
    clean = email.strip().lower()
    records: list[dict[str, Any]] = []
    connected_emails: list[dict[str, str]] = []
    names: list[str] = []
    seen_emails = {clean}
    matched_any = False

    # 1. Ubuntu HKP index
    try:
        resp = await safe_get_with_retry(
            "https://keyserver.ubuntu.com/pks/lookup",
            params={"op": "index", "options": "mr", "search": clean},
            timeout=6.0,
        )
        if resp is not None and resp.status_code == 200:
            for line in resp.text.splitlines():
                if not line.startswith("uid:"):
                    continue
                matched_any = True
                uid_raw = urllib.parse.unquote(line.split(":")[1]) if ":" in line else ""
                em_m = re.search(r"<([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>", uid_raw)
                name_part = uid_raw.split("<")[0].strip()
                if name_part and name_part not in names:
                    names.append(name_part)
                if em_m:
                    found_em = em_m.group(1).lower()
                    if found_em not in seen_emails:
                        seen_emails.add(found_em)
                        connected_emails.append({"email": found_em, "source": "Public OpenPGP Keyserver UID"})
    except Exception:
        pass

    # 2. keys.openpgp.org VKS existence check
    vks_url = f"https://keys.openpgp.org/vks/v1/by-email/{urllib.parse.quote(clean)}"
    try:
        r_vks = await safe_get_with_retry(vks_url, timeout=6.0)
        if r_vks is not None and r_vks.status_code == 200 and r_vks.text:
            matched_any = True
    except Exception:
        pass

    if matched_any:
        records.append(
            normalize_identity_record(
                platform="OpenPGP",
                platform_category="Cryptographic Keyserver",
                display_name=names[0] if names else None,
                email=clean,
                profile_url=f"https://keyserver.ubuntu.com/pks/lookup?search={urllib.parse.quote(clean)}&op=index",
                source="Public OpenPGP Keyserver",
                source_url="https://keyserver.ubuntu.com/",
                match_type="public_pgp_uid",
                confidence=90,
                evidence=[f"Public PGP key UID registered for {clean}"],
                additional_fields={"uid_names": names, "connected_emails": [c["email"] for c in connected_emails]},
            )
        )

    return {
        "state": "match_found" if matched_any else "no_match",
        "records": records,
        "emails": connected_emails,
        "detail": "Public PGP UID found" if matched_any else "No public PGP key",
    }


async def fetch_duolingo_by_email(email: str) -> dict[str, Any]:
    """Query Duolingo's public user-lookup endpoint gracefully (no login/recovery abuse)."""
    clean = email.strip().lower()
    url = "https://www.duolingo.com/2017-06-30/users"
    try:
        resp = await safe_get_with_retry(
            url,
            params={"email": clean, "fields": "username,name,picture,creationDate,streak,totalXp"},
            timeout=6.0,
        )
        if resp is None:
            return {"state": "unavailable", "records": [], "emails": [], "detail": "No response"}
        if resp.status_code == 429:
            return {"state": "rate_limited", "records": [], "emails": [], "detail": "Duolingo HTTP 429"}
        if resp.status_code in (401, 403, 404):
            return {"state": "unavailable", "records": [], "emails": [], "detail": f"Public query returned HTTP {resp.status_code}"}
        if resp.status_code != 200:
            return {"state": "unavailable", "records": [], "emails": [], "detail": f"HTTP {resp.status_code}"}

        users = (resp.json() or {}).get("users") or []
        records: list[dict[str, Any]] = []
        for u in users:
            if not isinstance(u, dict) or not u.get("username"):
                continue
            pic = u.get("picture")
            avatar_url = f"https:{pic}/xlarge" if isinstance(pic, str) and pic.startswith("//") else pic
            records.append(
                normalize_identity_record(
                    platform="Duolingo",
                    platform_category="Education",
                    username=u["username"],
                    display_name=u.get("name"),
                    email=clean,
                    profile_url=f"https://www.duolingo.com/profile/{urllib.parse.quote(u['username'])}",
                    avatar_url=avatar_url,
                    joined_at=str(u.get("creationDate")) if u.get("creationDate") else None,
                    source="Duolingo Public Users API",
                    source_url=url,
                    match_type="explicit_public_email",
                    confidence=92,
                    evidence=[f"Duolingo public API matched {clean}"],
                    additional_fields={"streak": u.get("streak"), "totalXp": u.get("totalXp")},
                )
            )
        return {"state": "match_found" if records else "no_match", "records": records, "emails": [], "detail": f"{len(records)} Duolingo match(es)"}
    except Exception as exc:
        return {"state": "failed", "records": [], "emails": [], "detail": type(exc).__name__}


async def enrich_handle_official_apis(
    handle: str,
    *,
    match_type: str = "derived_username_lead",
    reason_prefix: str = "Username lead",
) -> list[dict[str, Any]]:
    """
    Query documented public profile APIs (Reddit .json with banner_img, StackExchange, Keybase)
    strictly labeling derived-handle vs cross-link provenance.
    """
    clean_h = handle.strip().lstrip("@")
    out: list[dict[str, Any]] = []
    conf = 80 if match_type == "verified_cross_link" else 35

    # Reddit JSON (includes banner_img!)
    try:
        r_red = await safe_get_with_retry(
            f"https://www.reddit.com/user/{urllib.parse.quote(clean_h)}/about.json", timeout=6.0
        )
        if r_red is not None and r_red.status_code == 200:
            d = (r_red.json() or {}).get("data") or {}
            if d.get("name"):
                sub = d.get("subreddit") or {}
                out.append(
                    normalize_identity_record(
                        platform="Reddit",
                        platform_category="Social Media",
                        username=d["name"],
                        display_name=sub.get("title") or d["name"],
                        profile_url=f"https://www.reddit.com/user/{d['name']}",
                        avatar_url=d.get("icon_img") or d.get("snoovatar_img"),
                        banner_url=sub.get("banner_img") or None,
                        bio=sub.get("public_description"),
                        followers=sub.get("subscribers"),
                        public_posts_or_repos=d.get("total_karma"),
                        joined_at=str(d.get("created_utc")) if d.get("created_utc") else None,
                        source="Reddit Public JSON API",
                        source_url=f"https://www.reddit.com/user/{d['name']}/about.json",
                        match_type=match_type,
                        confidence=conf,
                        evidence=[f"{reason_prefix}: @{clean_h} resolved on Reddit public JSON"],
                        additional_fields={"link_karma": d.get("link_karma"), "comment_karma": d.get("comment_karma")},
                    )
                )
    except Exception:
        pass

    # Keybase official lookup API
    try:
        r_kb = await safe_get_with_retry(
            "https://keybase.io/_/api/1.0/user/lookup.json",
            params={"usernames": clean_h},
            timeout=6.0,
        )
        if r_kb is not None and r_kb.status_code == 200:
            them = (r_kb.json() or {}).get("them") or []
            if them and isinstance(them[0], dict) and them[0].get("basics"):
                kb = them[0]
                prof = kb.get("profile") or {}
                pics = ((kb.get("pictures") or {}).get("primary") or {}).get("url")
                out.append(
                    normalize_identity_record(
                        platform="Keybase",
                        platform_category="Identity & Crypto",
                        username=kb["basics"].get("username") or clean_h,
                        display_name=prof.get("full_name"),
                        profile_url=f"https://keybase.io/{kb['basics'].get('username') or clean_h}",
                        avatar_url=pics,
                        bio=prof.get("bio"),
                        location=prof.get("location"),
                        source="Keybase Public API",
                        source_url=f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={clean_h}",
                        match_type=match_type,
                        confidence=conf,
                        evidence=[f"{reason_prefix}: @{clean_h} resolved on Keybase API"],
                    )
                )
    except Exception:
        pass

    # StackExchange official API
    try:
        r_se = await safe_get_with_retry(
            "https://api.stackexchange.com/2.3/users",
            params={"order": "desc", "sort": "reputation", "inname": clean_h, "site": "stackoverflow"},
            timeout=6.0,
        )
        if r_se is not None and r_se.status_code == 200:
            items = (r_se.json() or {}).get("items") or []
            exact = next((i for i in items if (i.get("display_name") or "").lower() == clean_h.lower()), None)
            if exact:
                out.append(
                    normalize_identity_record(
                        platform="StackExchange",
                        platform_category="Developer Q&A",
                        username=exact.get("display_name"),
                        display_name=exact.get("display_name"),
                        profile_url=exact.get("link"),
                        avatar_url=exact.get("profile_image"),
                        location=exact.get("location"),
                        website=exact.get("website_url") or None,
                        joined_at=str(exact.get("creation_date")) if exact.get("creation_date") else None,
                        last_active_at=str(exact.get("last_access_date")) if exact.get("last_access_date") else None,
                        public_posts_or_repos=exact.get("reputation"),
                        source="StackExchange Official API",
                        source_url="https://api.stackexchange.com/2.3/users",
                        match_type=match_type,
                        confidence=conf,
                        evidence=[f"{reason_prefix}: exact display name match on StackOverflow"],
                        additional_fields={"badge_counts": exact.get("badge_counts"), "reputation": exact.get("reputation")},
                    )
                )
    except Exception:
        pass

    return out
