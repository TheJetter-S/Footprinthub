# =============================================================================
# FootprintHub — Identity Username Enumeration Module (WhatsMyName)
# =============================================================================
# Checks public profile URLs using the WhatsMyName ruleset (weekly cached with
# attribution). Reuses BaseModule, safe_request SSRF guard/transport, honest
# User-Agent, bounded concurrency, and per-site nonexistent-handle FP control.
# =============================================================================

import asyncio
import json
import secrets
import time
import urllib.parse
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

import httpx

from app.config import settings
from app.core.safe_request import USER_AGENT, SSRFSafeTransport, safe_get
from app.core.ssrf_guard import SSRFError, resolve_and_validate, validate_url
from app.modules.base import (
    BaseModule,
    FindingSeverity,
    ModuleFinding,
    ModuleMode,
    ModuleResult,
    ProgressCallback,
)

WHATSMYNAME_ATTRIBUTION = "WhatsMyName Project (https://github.com/WebBreacher/WhatsMyName)"
CACHE_FILE = (
    Path("/tmp/footprinthub_cache/wmn-data.json")
    if __import__("os").environ.get("VERCEL")
    else Path(__file__).resolve().parents[2] / ".cache" / "wmn-data.json"
)

# Minimal curated subset used when external download is unavailable/offline
FALLBACK_WMN_SITES: list[dict[str, Any]] = [
    {
        "name": "GitHub",
        "uri_check": "https://github.com/{account}",
        "e_code": 200,
        "e_string": "github.com",
        "m_code": 404,
        "m_string": "Not Found",
        "cat": "coding",
    },
    {
        "name": "GitLab",
        "uri_check": "https://gitlab.com/{account}",
        "e_code": 200,
        "e_string": "gitlab",
        "m_code": 404,
        "m_string": "Sign in",
        "cat": "coding",
    },
    {
        "name": "Reddit",
        "uri_check": "https://www.reddit.com/user/{account}/about.json",
        "e_code": 200,
        "e_string": '"kind": "t2"',
        "m_code": 404,
        "m_string": '"error": 404',
        "cat": "social",
    },
    {
        "name": "Medium",
        "uri_check": "https://medium.com/@{account}",
        "e_code": 200,
        "e_string": "medium.com/@",
        "m_code": 404,
        "m_string": "PAGE NOT FOUND",
        "cat": "blogging",
    },
    {
        "name": "Dev.to",
        "uri_check": "https://dev.to/{account}",
        "e_code": 200,
        "e_string": "dev.to",
        "m_code": 404,
        "m_string": "This page does not exist",
        "cat": "coding",
    },
    {
        "name": "Keybase",
        "uri_check": "https://keybase.io/{account}",
        "e_code": 200,
        "e_string": "keybase",
        "m_code": 404,
        "m_string": "Not found",
        "cat": "security",
    },
    {
        "name": "HackerNews",
        "uri_check": "https://news.ycombinator.com/user?id={account}",
        "e_code": 200,
        "e_string": "created:",
        "m_code": 200,
        "m_string": "No such user.",
        "cat": "tech",
    },
    {
        "name": "PyPI",
        "uri_check": "https://pypi.org/user/{account}/",
        "e_code": 200,
        "e_string": "Profile of",
        "m_code": 404,
        "m_string": "Page Not Found",
        "cat": "coding",
    },
    {
        "name": "DockerHub",
        "uri_check": "https://hub.docker.com/v2/users/{account}/",
        "e_code": 200,
        "e_string": '"username"',
        "m_code": 404,
        "m_string": "not found",
        "cat": "coding",
    },
    {
        "name": "Steam",
        "uri_check": "https://steamcommunity.com/id/{account}",
        "e_code": 200,
        "e_string": "profile_header",
        "m_code": 200,
        "m_string": "The specified profile could not be found",
        "cat": "gaming",
    },
]

_MEM_WMN_CACHE: dict[str, Any] = {"loaded_at": 0.0, "sites": []}

StreamCallback = Callable[[dict[str, Any]], Awaitable[None] | None]


def evaluate_detection_rule(
    site: dict[str, Any], status_code: int, body_text: str
) -> bool:
    """
    Evaluate WhatsMyName e_code / e_string / m_code / m_string detection rules.
    Returns True only when the response positively matches existence criteria and
    does not match missing-profile criteria.
    """
    body_lower = (body_text or "").lower()
    e_code = site.get("e_code")
    e_string = site.get("e_string") or ""
    m_code = site.get("m_code")
    m_string = site.get("m_string") or ""

    # Explicit missing marker wins immediately when e_code == m_code (e.g. HTTP 200 soft-404s)
    if m_string and m_string.lower() in body_lower:
        return False
    if m_code is not None and e_code != m_code and status_code == int(m_code):
        return False

    if e_code is not None and status_code != int(e_code):
        return False
    if e_string and e_string.lower() not in body_lower:
        return False
    return True


async def load_whatsmyname_sites(*, force_refresh: bool = False) -> list[dict[str, Any]]:
    """
    Load WhatsMyName site rules with 7-day in-memory + disk cache.
    Falls back cleanly to curated built-in rules if remote fetch fails.
    """
    now = time.time()
    ttl = settings.WHATSMYNAME_CACHE_TTL_SECONDS
    if not force_refresh and _MEM_WMN_CACHE["sites"] and (now - _MEM_WMN_CACHE["loaded_at"]) < ttl:
        return _MEM_WMN_CACHE["sites"]

    if not force_refresh and CACHE_FILE.exists():
        try:
            age = now - CACHE_FILE.stat().st_mtime
            if age < ttl:
                payload = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
                sites = payload.get("sites", []) if isinstance(payload, dict) else []
                valid_sites = [s for s in sites if isinstance(s, dict) and s.get("uri_check")]
                if valid_sites:
                    _MEM_WMN_CACHE["sites"] = valid_sites
                    _MEM_WMN_CACHE["loaded_at"] = now
                    return valid_sites
        except Exception:
            pass

    try:
        resp = await safe_get(settings.WHATSMYNAME_DATA_URL, timeout=10.0)
        if resp.status_code == 200:
            payload = resp.json()
            sites = payload.get("sites", []) if isinstance(payload, dict) else []
            valid_sites = [s for s in sites if isinstance(s, dict) and s.get("uri_check")]
            if valid_sites:
                CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
                CACHE_FILE.write_text(json.dumps({"sites": valid_sites}), encoding="utf-8")
                _MEM_WMN_CACHE["sites"] = valid_sites
                _MEM_WMN_CACHE["loaded_at"] = now
                return valid_sites
    except Exception:
        pass

    _MEM_WMN_CACHE["sites"] = FALLBACK_WMN_SITES
    _MEM_WMN_CACHE["loaded_at"] = now
    return FALLBACK_WMN_SITES


_PRIORITY_SITE_NAMES = [
    "github (user)", "github", "gitlab", "reddit", "medium", "dev.to", "keybase",
    "hackernews", "pypi", "dockerhub", "steam", "twitch", "youtube user",
    "youtube channel", "youtube", "pinterest", "duolingo", "hackerrank", "codepen",
    "replit", "huggingface", "behance", "dribbble", "etsy", "vimeo", "soundcloud",
    "linktree", "gravatar", "about.me", "substack", "patreon", "npm", "bitbucket",
    "kaggle", "leetcode", "spotify", "figma", "community adobe", "stackoverflow",
    "quora", "tiktok", "telegram", "wordpress", "flickr", "producthunt",
    "hackerone", "bugcrowd", "tryhackme", "hackthebox", "github (gists)", "instagram",
]
_PRIORITY_RANK = {name: idx for idx, name in enumerate(_PRIORITY_SITE_NAMES)}


def _prioritize_sites(sites: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Put high-signal major platforms first instead of slicing arbitrarily by alphabet."""
    return sorted(
        sites,
        key=lambda s: _PRIORITY_RANK.get(str(s.get("name") or "").strip().lower(), len(_PRIORITY_RANK)),
    )


class IdentityUsernameModule(BaseModule):
    """
    Checks public profile URL existence across WhatsMyName sites using
    SSRFSafeTransport, bounded concurrency, and random-handle FP suppression.
    """

    name = "identity_username"
    description = "Checks public profile URL existence for a username across supported platforms"
    mode = ModuleMode.PASSIVE
    timeout = 45

    def __init__(self, concurrency: int = 16, per_site_timeout: float = 6.0, max_sites: int = 120):
        self.concurrency = concurrency
        self.per_site_timeout = per_site_timeout
        self.max_sites = max_sites

    @staticmethod
    def build_check_url(uri_template: str, handle: str) -> str:
        safe_handle = urllib.parse.quote(handle.strip(), safe="._-")
        url = uri_template.replace("{account}", safe_handle)
        validate_url(url)
        parsed = urllib.parse.urlparse(url)
        if parsed.hostname:
            resolve_and_validate(parsed.hostname)
        return url

    async def check_single_site(
        self,
        site: dict[str, Any],
        handle: str,
        client: httpx.AsyncClient,
        sem: asyncio.Semaphore,
    ) -> dict[str, Any]:
        """Execute target lookup + nonexistent random-handle control check for one site."""
        site_name = site.get("name", "Unknown")
        category = site.get("cat") or site.get("category") or "other"
        uri_template = site.get("uri_check", "")
        pretty_template = site.get("uri_pretty") or uri_template
        started = time.perf_counter()

        try:
            target_url = self.build_check_url(uri_template, handle)
            random_handle = f"fph-nope-{secrets.token_hex(6)}"
            control_url = self.build_check_url(uri_template, random_handle)
        except (SSRFError, ValueError) as exc:
            return {
                "site": site_name,
                "category": category,
                "status": "error",
                "url": "",
                "elapsed_ms": int((time.perf_counter() - started) * 1000),
                "reason": f"Blocked/invalid URL: {exc}",
            }

        async with sem:
            try:
                target_resp, control_resp = await asyncio.gather(
                    client.get(target_url, timeout=self.per_site_timeout),
                    client.get(control_url, timeout=self.per_site_timeout),
                )
                elapsed_ms = int((time.perf_counter() - started) * 1000)

                target_match = evaluate_detection_rule(
                    site, target_resp.status_code, target_resp.text[:100_000]
                )
                control_match = evaluate_detection_rule(
                    site, control_resp.status_code, control_resp.text[:100_000]
                )

                if target_match and control_match:
                    return {
                        "site": site_name,
                        "category": category,
                        "status": "excluded_unreliable",
                        "url": "",
                        "elapsed_ms": elapsed_ms,
                        "reason": "Random nonexistent username also matched; excluded as false-positive prone.",
                    }

                display_url = pretty_template.replace(
                    "{account}", urllib.parse.quote(handle.strip(), safe="._-")
                )
                return {
                    "site": site_name,
                    "category": category,
                    "status": "found" if target_match else "not_found",
                    "url": display_url if target_match else "",
                    "http_status": target_resp.status_code,
                    "elapsed_ms": elapsed_ms,
                    "reason": "Matched status + response rules" if target_match else "Profile not present",
                }
            except SSRFError as exc:
                return {
                    "site": site_name,
                    "category": category,
                    "status": "error",
                    "url": "",
                    "elapsed_ms": int((time.perf_counter() - started) * 1000),
                    "reason": f"SSRF/redirect blocked: {exc}",
                }
            except Exception as exc:
                return {
                    "site": site_name,
                    "category": category,
                    "status": "error",
                    "url": "",
                    "elapsed_ms": int((time.perf_counter() - started) * 1000),
                    "reason": type(exc).__name__,
                }

    async def run(
        self,
        target: str,
        on_progress: Optional[ProgressCallback] = None,
        *,
        on_event: Optional[StreamCallback] = None,
        sites: Optional[list[dict[str, Any]]] = None,
        categories: Optional[list[str]] = None,
    ) -> ModuleResult:
        handle = (target or "").strip().lstrip("@")
        if not handle:
            return ModuleResult(
                module_name=self.name,
                mode=self.mode,
                status="error",
                data={},
                error_message="Username cannot be empty",
            )

        all_sites = sites if sites is not None else await load_whatsmyname_sites()
        if categories:
            wanted = {c.strip().lower() for c in categories if c.strip()}
            selected = [
                s for s in all_sites
                if (s.get("cat") or s.get("category") or "other").lower() in wanted
            ]
        else:
            selected = list(all_sites)
        if sites is None:
            selected = _prioritize_sites(selected)
        selected = selected[: self.max_sites]

        sem = asyncio.Semaphore(self.concurrency)
        results: list[dict[str, Any]] = []
        found_list: list[dict[str, Any]] = []
        excluded_sites: list[str] = []

        transport = SSRFSafeTransport()
        async with httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(self.per_site_timeout),
            follow_redirects=True,
            max_redirects=5,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            tasks = [
                asyncio.create_task(self.check_single_site(site, handle, client, sem))
                for site in selected
            ]
            total = len(tasks)
            done_count = 0
            for fut in asyncio.as_completed(tasks):
                item = await fut
                done_count += 1
                results.append(item)
                if item["status"] == "found":
                    found_list.append(item)
                elif item["status"] == "excluded_unreliable":
                    excluded_sites.append(item["site"])

                if on_event is not None:
                    event_payload = {
                        "type": "site_result",
                        "checked": done_count,
                        "total": total,
                        "found_count": len(found_list),
                        **item,
                    }
                    maybe_coro = on_event(event_payload)
                    if asyncio.iscoroutine(maybe_coro):
                        await maybe_coro

                if on_progress and (done_count % 5 == 0 or done_count == total):
                    pct = int((done_count / max(1, total)) * 100)
                    on_progress(pct, f"Checked {done_count}/{total} platforms ({len(found_list)} leads)")

        findings: list[ModuleFinding] = []
        if found_list:
            findings.append(
                ModuleFinding(
                    severity=FindingSeverity.INFO,
                    title=f"Public Username Leads Discovered ({len(found_list)} platforms)",
                    description=(
                        f"Handle '{handle}' resolved on {len(found_list)} of {len(selected)} checked public platforms. "
                        "Matches are leads, not proof of identity."
                    ),
                    remediation="Review listed public accounts and remove or unlink unneeded profiles sharing this handle.",
                )
            )

        return ModuleResult(
            module_name=self.name,
            mode=self.mode,
            status="success",
            data={
                "username": handle,
                "attribution": WHATSMYNAME_ATTRIBUTION,
                "checked_count": len(results),
                "found_count": len(found_list),
                "excluded_unreliable_count": len(excluded_sites),
                "excluded_unreliable_sites": excluded_sites,
                "matches": found_list,
                "all_checks": results,
            },
            findings=findings,
        )
