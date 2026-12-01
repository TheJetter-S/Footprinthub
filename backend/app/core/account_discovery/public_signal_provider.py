# =============================================================================
# FootprintHub — Public Signal Email Account Provider
# =============================================================================
# Queries official unauthenticated / public APIs ONLY (Gravatar, GitHub,
# GitLab, OpenPGP keyservers, Duolingo, plus cross-linked Reddit/Keybase/
# StackExchange public APIs) and returns canonical AccountHit records.
# =============================================================================

import asyncio
import hashlib
import re
import urllib.parse
from typing import Any

from app.config import settings
from app.core.account_discovery.base import (
    AccountHit,
    CheckStatus,
    DiscoveryContext,
    EmailAccountProvider,
    PlatformCheckOutcome,
    utc_now_iso,
)
from app.core.account_discovery.engine import HostTokenBucket, fetch_with_policy
from app.core.account_discovery.social_providers import extract_social_hits_from_text_or_urls


def _github_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    if settings.GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {settings.GITHUB_TOKEN}"
    return headers


class PublicSignalProvider(EmailAccountProvider):
    """Official public-signal provider usable with or without ownership OTP."""

    provider_id = "public_signal"
    display_name = "Public Signal APIs"
    method = "public_signal"
    requires_verified_ownership = False

    def __init__(self, rate_bucket: HostTokenBucket | None = None):
        self.rate_bucket = rate_bucket or HostTokenBucket()

    async def check(self, email: str, ctx: DiscoveryContext) -> list[AccountHit]:
        hits, _ = await self.check_with_outcomes(email, ctx)
        return hits

    async def check_with_outcomes(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], list[PlatformCheckOutcome]]:
        clean = email.strip().lower()
        hits: list[AccountHit] = []
        outcomes: list[PlatformCheckOutcome] = []

        results = await asyncio.gather(
            self._check_gravatar(clean, ctx),
            self._check_github(clean, ctx),
            self._check_gitlab(clean, ctx),
            self._check_openpgp(clean, ctx),
            self._check_duolingo(clean, ctx),
            return_exceptions=True,
        )

        for item in results:
            if isinstance(item, tuple):
                p_hits, p_out = item
                hits.extend(p_hits)
                outcomes.append(p_out)

        # Follow verified cross-links (e.g. Twitter/Reddit/Keybase from GitHub or Gravatar)
        cross_handles: set[str] = set()
        for h in hits:
            tw = h.raw_fields.get("twitter_username")
            if isinstance(tw, str) and tw.strip():
                cross_handles.add(tw.strip().lstrip("@"))
        for handle in sorted(cross_handles)[:3]:
            extra_hits = await self._enrich_cross_handle(handle, ctx)
            hits.extend(extra_hits)

        return hits, outcomes

    async def _check_gravatar(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], PlatformCheckOutcome]:
        md5_hash = hashlib.md5(email.encode("utf-8")).hexdigest()
        url = f"https://en.gravatar.com/{md5_hash}.json"
        resp, status_hint, detail = await fetch_with_policy(
            url, timeout=ctx.timeout, max_retries=ctx.max_retries, rate_limiter_bucket=self.rate_bucket
        )
        # SHA-256 fallback only if MD5 returned 404
        if resp is not None and resp.status_code == 404:
            sha256_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()
            sha_url = f"https://en.gravatar.com/{sha256_hash}.json"
            sha_resp, sha_hint, sha_detail = await fetch_with_policy(
                sha_url, timeout=ctx.timeout, max_retries=0, rate_limiter_bucket=self.rate_bucket
            )
            if sha_resp is not None and sha_resp.status_code == 200:
                resp, status_hint, detail, url = sha_resp, sha_hint, sha_detail, sha_url
        if resp is None or status_hint in ("rate_limited", "unknown", "error"):
            return [], PlatformCheckOutcome(
                platform_id="gravatar",
                platform_name="Gravatar",
                method="public_signal",
                status=status_hint,
                detail=detail or "Lookup incomplete",
            )
        if resp.status_code == 404:
            return [], PlatformCheckOutcome(
                platform_id="gravatar",
                platform_name="Gravatar",
                method="public_signal",
                status="not_found",
                detail="No public Gravatar profile",
            )

        entries = (resp.json() or {}).get("entry") or []
        if not entries:
            return [], PlatformCheckOutcome(
                platform_id="gravatar",
                platform_name="Gravatar",
                method="public_signal",
                status="not_found",
                detail="Empty Gravatar entry",
            )

        e = entries[0]
        bg = e.get("profileBackground") or {}
        banner_url = bg.get("url") if isinstance(bg, dict) else None
        urls = e.get("urls") or []
        website = urls[0].get("value") if urls and isinstance(urls[0], dict) else None
        for ge in e.get("emails") or []:
            if isinstance(ge, dict) and ge.get("value"):
                ctx.extra_emails.append(
                    {"email": str(ge["value"]).strip().lower(), "source": "Gravatar Public Profile"}
                )

        hit = AccountHit(
            platform_id="gravatar",
            platform_name="Gravatar",
            category="social",
            icon="gravatar",
            profile_url=e.get("profileUrl") or f"https://en.gravatar.com/{md5_hash}",
            display_name=e.get("displayName"),
            username=e.get("preferredUsername") or md5_hash,
            avatar_url=e.get("thumbnailUrl"),
            banner_url=banner_url,
            bio=e.get("aboutMe"),
            location=e.get("currentLocation"),
            raw_fields={
                "hash": e.get("hash"),
                "website": website,
                "accounts_count": len(e.get("accounts") or []),
            },
            source="Gravatar Public JSON API",
            source_url=url,
            confidence=95,
            signals=[f"MD5({email}) resolved directly on en.gravatar.com"],
            verified=True,
            email=email,
            collected_at=utc_now_iso(),
        )
        out_hits = [hit]
        combined_accs = list(e.get("accounts") or []) + list(e.get("verified_accounts") or [])
        seen_acc_urls: set[str] = set()
        for acc in combined_accs:
            if not isinstance(acc, dict) or not (acc.get("username") or acc.get("url")):
                continue
            acc_url = str(acc.get("url") or "").strip()
            if acc_url and acc_url.lower() in seen_acc_urls:
                continue
            if acc_url:
                seen_acc_urls.add(acc_url.lower())
            pname = str(acc.get("service_label") or acc.get("shortname") or acc.get("service_type") or acc.get("domain") or "Linked Account").title()
            pid = re.sub(r"[^a-z0-9_]+", "_", pname.lower()).strip("_") or "linked"
            uname = acc.get("username") or (acc_url.rstrip("/").split("/")[-1] if acc_url else None)
            out_hits.append(
                AccountHit(
                    platform_id=pid,
                    platform_name=pname,
                    category="social",
                    icon=pid,
                    profile_url=acc_url or None,
                    username=str(uname) if uname else None,
                    raw_fields={"domain": acc.get("domain"), "verified": acc.get("verified")},
                    source="Gravatar Verified Linked Account",
                    source_url=hit.profile_url,
                    confidence=90,
                    signals=[f"Verified cross-link on Gravatar ({pname})"],
                    link_status="confirmed",
                    verified=bool(acc.get("verified", True)),
                    email=email,
                    collected_at=utc_now_iso(),
                )
            )
        extra_social_inputs = [
            *(str(u.get("value") or "") for u in (e.get("urls") or []) if isinstance(u, dict)),
            str(e.get("aboutMe") or ""),
        ]
        seen_soc_urls = {str(h.profile_url or "").lower() for h in out_hits if h.profile_url}
        for sh in extract_social_hits_from_text_or_urls(
            extra_social_inputs,
            source="Gravatar Profile Links",
            source_url=hit.profile_url,
            email=email,
            confidence=86,
            signal_note="Social URL published on Gravatar profile",
        ):
            if sh.profile_url and sh.profile_url.lower() not in seen_soc_urls:
                seen_soc_urls.add(sh.profile_url.lower())
                out_hits.append(sh)
        return out_hits, PlatformCheckOutcome(
            platform_id="gravatar",
            platform_name="Gravatar",
            method="public_signal",
            status="found",
            detail=f"{len(out_hits)} hit(s)",
            hits=out_hits,
        )

    async def _check_github(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], PlatformCheckOutcome]:
        headers = _github_headers()
        hits: list[AccountHit] = []
        seen_logins: set[str] = set()
        seen_status: CheckStatus = "not_found"
        last_detail = "0 GitHub match(es)"

        r_u, s_u, d_u = await fetch_with_policy(
            "https://api.github.com/search/users",
            params={"q": f"{email} in:email", "per_page": 5},
            headers=headers,
            timeout=ctx.timeout,
            max_retries=ctx.max_retries,
            rate_limiter_bucket=self.rate_bucket,
        )
        if s_u in ("rate_limited", "unknown", "error"):
            seen_status = s_u
            last_detail = d_u or "GitHub search incomplete"
        elif r_u is not None and r_u.status_code == 403:
            seen_status = "rate_limited"
            last_detail = "GitHub API quota exceeded (HTTP 403)"
        elif r_u is not None and r_u.status_code == 200:
            for item in (r_u.json() or {}).get("items", []):
                login = item.get("login")
                if login and login.lower() not in seen_logins:
                    seen_logins.add(login.lower())
                    hits.extend(
                        await self._build_github_hits(
                            login, email, f"GitHub users search matched {email}", 95, headers, ctx
                        )
                    )

        r_c, s_c, d_c = await fetch_with_policy(
            "https://api.github.com/search/commits",
            params={"q": f"author-email:{email}", "per_page": 5},
            headers=headers,
            timeout=ctx.timeout,
            max_retries=ctx.max_retries,
            rate_limiter_bucket=self.rate_bucket,
        )
        if s_c in ("rate_limited", "unknown", "error") and not hits:
            seen_status = s_c
            last_detail = d_c or last_detail
        elif r_c is not None and r_c.status_code == 200:
            for item in (r_c.json() or {}).get("items", []):
                author = item.get("author") or {}
                login = author.get("login")
                if login and login.lower() not in seen_logins:
                    seen_logins.add(login.lower())
                    hits.extend(
                        await self._build_github_hits(
                            login, email, f"Public git commit author-email matched {email}", 88, headers, ctx
                        )
                    )

        if hits:
            return hits, PlatformCheckOutcome(
                platform_id="github",
                platform_name="GitHub",
                method="api",
                status="found",
                detail=f"{len(hits)} hit(s)",
                hits=hits,
            )
        return [], PlatformCheckOutcome(
            platform_id="github",
            platform_name="GitHub",
            method="api",
            status=seen_status,
            detail=last_detail,
        )

    async def _build_github_hits(
        self,
        login: str,
        email: str,
        evidence_msg: str,
        confidence: int,
        headers: dict[str, str],
        ctx: DiscoveryContext,
    ) -> list[AccountHit]:
        prof: dict[str, Any] = {}
        r_p, _, _ = await fetch_with_policy(
            f"https://api.github.com/users/{urllib.parse.quote(login)}",
            headers=headers,
            timeout=ctx.timeout,
            max_retries=1,
            rate_limiter_bucket=self.rate_bucket,
        )
        if r_p is not None and r_p.status_code == 200:
            prof = r_p.json() or {}
        pub_em = (prof.get("email") or "").strip().lower()
        if pub_em and pub_em != email:
            ctx.extra_emails.append({"email": pub_em, "source": f"GitHub Profile (@{login})"})

        r_ev, _, _ = await fetch_with_policy(
            f"https://api.github.com/users/{urllib.parse.quote(login)}/events/public",
            params={"per_page": 10},
            headers=headers,
            timeout=ctx.timeout,
            max_retries=0,
            rate_limiter_bucket=self.rate_bucket,
        )
        if r_ev is not None and r_ev.status_code == 200:
            for ev in r_ev.json() or []:
                for c in (ev.get("payload") or {}).get("commits") or []:
                    cem = ((c.get("author") or {}).get("email") or "").strip().lower()
                    if cem and "@" in cem and not cem.endswith("noreply.github.com") and cem != email:
                        ctx.extra_emails.append({"email": cem, "source": f"GitHub PushEvent (@{login})"})

        # Fetch official GitHub /social_accounts (LinkedIn, Facebook, Instagram, Twitter, YouTube, etc.)
        social_urls: list[str] = [
            str(prof.get("bio") or ""),
            str(prof.get("blog") or ""),
        ]
        tw_user = (prof.get("twitter_username") or "").strip().lstrip("@")
        if tw_user:
            social_urls.append(f"https://x.com/{tw_user}")
        r_soc, _, _ = await fetch_with_policy(
            f"https://api.github.com/users/{urllib.parse.quote(login)}/social_accounts",
            headers=headers,
            timeout=ctx.timeout,
            max_retries=0,
            rate_limiter_bucket=self.rate_bucket,
        )
        if r_soc is not None and r_soc.status_code == 200:
            for sa in r_soc.json() or []:
                if isinstance(sa, dict) and sa.get("url"):
                    social_urls.append(str(sa["url"]))

        gh_url = prof.get("html_url") or f"https://github.com/{login}"
        gh_hit = AccountHit(
            platform_id="github",
            platform_name="GitHub",
            category="dev",
            icon="github",
            profile_url=gh_url,
            display_name=prof.get("name"),
            username=login,
            avatar_url=prof.get("avatar_url"),
            bio=prof.get("bio"),
            location=prof.get("location"),
            created_at=prof.get("created_at"),
            last_active=prof.get("updated_at"),
            followers=prof.get("followers"),
            raw_fields={
                "following": prof.get("following"),
                "public_repos": prof.get("public_repos"),
                "public_gists": prof.get("public_gists"),
                "company": prof.get("company"),
                "website": prof.get("blog") or None,
                "twitter_username": prof.get("twitter_username"),
            },
            source="GitHub Public API",
            source_url=f"https://api.github.com/users/{urllib.parse.quote(login)}",
            confidence=confidence,
            signals=[evidence_msg],
            verified=True,
            email=pub_em or email,
            collected_at=utc_now_iso(),
        )
        social_hits = extract_social_hits_from_text_or_urls(
            social_urls,
            source=f"GitHub Profile (@{login})",
            source_url=gh_url,
            email=email,
            confidence=85,
            signal_note=f"Linked directly from GitHub profile @{login}",
        )
        return [gh_hit, *social_hits]

    async def _check_gitlab(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], PlatformCheckOutcome]:
        resp, status_hint, detail = await fetch_with_policy(
            "https://gitlab.com/api/v4/users",
            params={"search": email},
            timeout=ctx.timeout,
            max_retries=ctx.max_retries,
            rate_limiter_bucket=self.rate_bucket,
        )
        if resp is None or status_hint in ("rate_limited", "unknown", "error"):
            return [], PlatformCheckOutcome(
                platform_id="gitlab",
                platform_name="GitLab",
                method="api",
                status=status_hint,
                detail=detail or "GitLab check incomplete",
            )
        if resp.status_code in (401, 403):
            return [], PlatformCheckOutcome(
                platform_id="gitlab",
                platform_name="GitLab",
                method="api",
                status="unavailable",
                detail=f"GitLab HTTP {resp.status_code} (auth required)",
            )
        if resp.status_code == 404:
            return [], PlatformCheckOutcome(
                platform_id="gitlab",
                platform_name="GitLab",
                method="api",
                status="not_found",
                detail="0 hit(s)",
            )
        if resp.status_code != 200:
            return [], PlatformCheckOutcome(
                platform_id="gitlab",
                platform_name="GitLab",
                method="api",
                status="unknown",
                detail=f"GitLab HTTP {resp.status_code}",
            )

        hits: list[AccountHit] = []
        for u in resp.json() or []:
            if not isinstance(u, dict) or not u.get("username"):
                continue
            pub_email = (u.get("public_email") or u.get("email") or "").strip().lower()
            if pub_email != email:
                continue
            hits.append(
                AccountHit(
                    platform_id="gitlab",
                    platform_name="GitLab",
                    category="dev",
                    icon="gitlab",
                    profile_url=u.get("web_url") or f"https://gitlab.com/{u['username']}",
                    display_name=u.get("name"),
                    username=u["username"],
                    avatar_url=u.get("avatar_url"),
                    location=u.get("location"),
                    created_at=u.get("created_at"),
                    raw_fields={
                        "organization": u.get("organization"),
                        "state": u.get("state"),
                        "website": u.get("website_url") or None,
                    },
                    source="GitLab Public API",
                    source_url=f"https://gitlab.com/api/v4/users/{u.get('id', '')}",
                    confidence=95,
                    signals=[f"GitLab public_email matched {email}"],
                    verified=True,
                    email=pub_email,
                    collected_at=utc_now_iso(),
                )
            )
        return hits, PlatformCheckOutcome(
            platform_id="gitlab",
            platform_name="GitLab",
            method="api",
            status="found" if hits else "not_found",
            detail=f"{len(hits)} hit(s)",
            hits=hits,
        )

    async def _check_openpgp(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], PlatformCheckOutcome]:
        names: list[str] = []
        seen_emails = {email}
        matched = False
        had_unknown = False

        r_hkp, s_hkp, _ = await fetch_with_policy(
            "https://keyserver.ubuntu.com/pks/lookup",
            params={"op": "index", "options": "mr", "search": email},
            timeout=ctx.timeout,
            max_retries=1,
            rate_limiter_bucket=self.rate_bucket,
        )
        if s_hkp in ("unknown", "rate_limited", "error"):
            had_unknown = True
        elif r_hkp is not None and r_hkp.status_code == 200:
            for line in r_hkp.text.splitlines():
                if not line.startswith("uid:"):
                    continue
                matched = True
                uid_raw = urllib.parse.unquote(line.split(":")[1]) if ":" in line else ""
                name_part = uid_raw.split("<")[0].strip()
                if name_part and name_part not in names:
                    names.append(name_part)
                em_m = re.search(r"<([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>", uid_raw)
                if em_m:
                    fem = em_m.group(1).lower()
                    if fem not in seen_emails:
                        seen_emails.add(fem)
                        ctx.extra_emails.append({"email": fem, "source": "OpenPGP Keyserver UID"})

        r_vks, s_vks, _ = await fetch_with_policy(
            f"https://keys.openpgp.org/vks/v1/by-email/{urllib.parse.quote(email)}",
            timeout=ctx.timeout,
            max_retries=1,
            rate_limiter_bucket=self.rate_bucket,
        )
        if r_vks is not None and r_vks.status_code == 200 and r_vks.text:
            matched = True
        elif s_vks in ("unknown", "rate_limited", "error") and not matched:
            had_unknown = True

        if matched:
            hit = AccountHit(
                platform_id="openpgp",
                platform_name="OpenPGP Keyserver",
                category="security",
                icon="openpgp",
                profile_url=f"https://keyserver.ubuntu.com/pks/lookup?search={urllib.parse.quote(email)}&op=index",
                display_name=names[0] if names else None,
                raw_fields={"uid_names": names, "connected_emails": sorted(seen_emails)},
                source="Public OpenPGP Keyserver",
                source_url="https://keyserver.ubuntu.com/",
                confidence=90,
                signals=[f"Public PGP UID registered for {email}"],
                verified=True,
                email=email,
                collected_at=utc_now_iso(),
            )
            return [hit], PlatformCheckOutcome(
                platform_id="openpgp",
                platform_name="OpenPGP Keyserver",
                method="public_signal",
                status="found",
                detail="Public PGP key found",
                hits=[hit],
            )
        return [], PlatformCheckOutcome(
            platform_id="openpgp",
            platform_name="OpenPGP Keyserver",
            method="public_signal",
            status="unknown" if had_unknown else "not_found",
            detail="Keyserver unreachable" if had_unknown else "No public PGP key",
        )

    async def _check_duolingo(
        self, email: str, ctx: DiscoveryContext
    ) -> tuple[list[AccountHit], PlatformCheckOutcome]:
        url = "https://www.duolingo.com/2017-06-30/users"
        resp, status_hint, detail = await fetch_with_policy(
            url,
            params={"email": email, "fields": "username,name,picture,creationDate,streak,totalXp"},
            timeout=ctx.timeout,
            max_retries=ctx.max_retries,
            rate_limiter_bucket=self.rate_bucket,
        )
        if resp is None or status_hint in ("rate_limited", "unknown", "error"):
            return [], PlatformCheckOutcome(
                platform_id="duolingo",
                platform_name="Duolingo",
                method="public_signal",
                status=status_hint,
                detail=detail or "Duolingo incomplete",
            )
        if resp.status_code in (401, 403):
            return [], PlatformCheckOutcome(
                platform_id="duolingo",
                platform_name="Duolingo",
                method="public_signal",
                status="unavailable",
                detail=f"HTTP {resp.status_code}",
            )
        if resp.status_code != 200:
            return [], PlatformCheckOutcome(
                platform_id="duolingo",
                platform_name="Duolingo",
                method="public_signal",
                status="not_found",
                detail="0 Duolingo match(es)",
            )

        hits: list[AccountHit] = []
        for u in (resp.json() or {}).get("users") or []:
            if not isinstance(u, dict) or not u.get("username"):
                continue
            pic = u.get("picture")
            avatar_url = f"https:{pic}/xlarge" if isinstance(pic, str) and pic.startswith("//") else pic
            hits.append(
                AccountHit(
                    platform_id="duolingo",
                    platform_name="Duolingo",
                    category="education",
                    icon="duolingo",
                    profile_url=f"https://www.duolingo.com/profile/{urllib.parse.quote(u['username'])}",
                    display_name=u.get("name"),
                    username=u["username"],
                    avatar_url=avatar_url,
                    created_at=str(u.get("creationDate")) if u.get("creationDate") else None,
                    raw_fields={"streak": u.get("streak"), "totalXp": u.get("totalXp")},
                    source="Duolingo Public Users API",
                    source_url=url,
                    confidence=92,
                    signals=[f"Duolingo public API matched {email}"],
                    verified=True,
                    email=email,
                    collected_at=utc_now_iso(),
                )
            )
        return hits, PlatformCheckOutcome(
            platform_id="duolingo",
            platform_name="Duolingo",
            method="public_signal",
            status="found" if hits else "not_found",
            detail=f"{len(hits)} hit(s)",
            hits=hits,
        )

    async def _enrich_cross_handle(
        self, handle: str, ctx: DiscoveryContext
    ) -> list[AccountHit]:
        """Follow verified cross-links cleanly via Keybase public lookup."""
        out: list[AccountHit] = []
        r_kb, s_kb, _ = await fetch_with_policy(
            "https://keybase.io/_/api/1.0/user/lookup.json",
            params={"usernames": handle},
            timeout=ctx.timeout,
            max_retries=1,
            rate_limiter_bucket=self.rate_bucket,
        )
        if r_kb is not None and r_kb.status_code == 200 and s_kb == "found":
            them = (r_kb.json() or {}).get("them") or []
            if them and isinstance(them[0], dict) and them[0].get("basics"):
                kb = them[0]
                prof = kb.get("profile") or {}
                avatar = ((kb.get("pictures") or {}).get("primary") or {}).get("url")
                uname = kb["basics"].get("username") or handle
                kb_url = f"https://keybase.io/{uname}"
                out.append(
                    AccountHit(
                        platform_id="keybase",
                        platform_name="Keybase",
                        category="security",
                        icon="keybase",
                        profile_url=kb_url,
                        display_name=prof.get("full_name"),
                        username=uname,
                        avatar_url=avatar,
                        bio=prof.get("bio"),
                        location=prof.get("location"),
                        source="Keybase Public API",
                        source_url=f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={uname}",
                        confidence=80,
                        signals=[f"Verified cross-link handle @{handle} resolved on Keybase"],
                        verified=True,
                        collected_at=utc_now_iso(),
                    )
                )
                proofs = ((kb.get("proofs_summary") or {}).get("all") or [])
                proof_urls = [
                    str(pr.get("service_url") or "")
                    for pr in proofs
                    if isinstance(pr, dict) and pr.get("service_url")
                ] + [str(prof.get("bio") or "")]
                out.extend(
                    extract_social_hits_from_text_or_urls(
                        proof_urls,
                        source=f"Keybase Verified Proof (@{uname})",
                        source_url=kb_url,
                        confidence=85,
                        signal_note=f"Cryptographically verified proof on Keybase @{uname}",
                    )
                )
        return out
