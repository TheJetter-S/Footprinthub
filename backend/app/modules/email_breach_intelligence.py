# =============================================================================
# FootprintHub — Consolidated Email Breach Intelligence Engine
# =============================================================================
# Integrates legitimate free/authorized breach datasets (XposedOrNot, HackMyIP,
# optional HIBP v3, HIBP Pwned Passwords k-anonymity). Keeps historical breach
# records strictly separate from live public accounts and strips any secrets.
# =============================================================================

import asyncio
import hashlib
import re
import urllib.parse
from typing import Any, Optional

from app.config import settings
from app.core.safe_request import safe_get
from app.core.ssrf_guard import SSRFError, validate_url


async def safe_get_with_retry(
    url: str,
    *,
    params: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 8.0,
    retries: int = 1,
):
    """SSRF-guarded GET with bounded backoff on transient 429/5xx network responses."""
    last_exc: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            resp = await safe_get(url, params=params, headers=headers, timeout=timeout)
            if resp.status_code in (429, 502, 503, 504) and attempt < retries:
                await asyncio.sleep(0.4 * (attempt + 1))
                continue
            return resp
        except SSRFError:
            raise
        except Exception as exc:
            last_exc = exc
            if attempt < retries:
                await asyncio.sleep(0.3 * (attempt + 1))
                continue
    if last_exc:
        raise last_exc
    return None


def _safe_logo_url(url: Any) -> Optional[str]:
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        validate_url(url.strip())
        return url.strip()
    except SSRFError:
        return None


async def fetch_xposedornot_breaches(email: str) -> dict[str, Any]:
    """Query XposedOrNot free public analytics & email-check endpoints."""
    breaches: list[dict[str, Any]] = []
    risk_info: dict[str, Any] = {}
    password_strength: dict[str, Any] = {}
    pastes_summary: dict[str, Any] = {}
    provider_state = "no_match"
    status_label = "XposedOrNot API"

    try:
        resp = await safe_get_with_retry(
            "https://api.xposedornot.com/v1/breach-analytics",
            params={"email": email},
            timeout=9.0,
        )
        if resp is not None and resp.status_code == 429:
            return {
                "breaches": [],
                "risk": {},
                "password_strength": {},
                "pastes": {},
                "state": "rate_limited",
                "status": "XposedOrNot rate limited (HTTP 429)",
            }
        if resp is not None and resp.status_code == 200:
            payload = resp.json() or {}
            if payload.get("Error") == "Not found":
                return {
                    "breaches": [],
                    "risk": {},
                    "password_strength": {},
                    "pastes": {},
                    "state": "no_match",
                    "status": "XposedOrNot API (no breaches found)",
                }

            details = (payload.get("ExposedBreaches") or {}).get("breaches_details") or []
            for item in details:
                if not isinstance(item, dict):
                    continue
                raw_data = item.get("xposed_data") or item.get("exposed_data") or ""
                data_classes = [
                    part.strip()
                    for part in str(raw_data).replace(",", ";").split(";")
                    if part.strip()
                ]
                breaches.append(
                    {
                        "breach_name": item.get("breach") or "Unknown Breach",
                        "service": item.get("breach") or "Unknown Breach",
                        "name": item.get("breach") or "",
                        "domain": item.get("domain") or "",
                        "industry": item.get("industry") or "",
                        "logo": _safe_logo_url(item.get("logo")),
                        "breach_date": str(item.get("xposed_date") or item.get("exposed_date") or ""),
                        "pwn_count": item.get("xposed_records") or item.get("exposed_records"),
                        "data_classes": data_classes,
                        "password_risk": item.get("password_risk") or "unknown",
                        "details": item.get("details") or "",
                        "references": item.get("references") or "",
                        "is_verified": str(item.get("verified", "Yes")).lower() in ("yes", "true", "1"),
                        "source": "XposedOrNot API",
                        "source_url": "https://xposedornot.com/api_doc",
                    }
                )

            bm = payload.get("BreachMetrics") or {}
            if isinstance(bm.get("risk"), list) and bm["risk"] and isinstance(bm["risk"][0], dict):
                risk_info = bm["risk"][0]
            elif isinstance(payload.get("Risk"), dict):
                risk_info = payload["Risk"]

            if isinstance(bm.get("passwords_strength"), list) and bm["passwords_strength"]:
                ps = bm["passwords_strength"][0]
                if isinstance(ps, dict):
                    password_strength = ps

            pastes_summary = payload.get("PastesSummary") or {}
            if breaches:
                return {
                    "breaches": breaches,
                    "risk": risk_info,
                    "password_strength": password_strength,
                    "pastes": pastes_summary,
                    "state": "match_found",
                    "status": "XposedOrNot API",
                }
    except Exception as exc:
        provider_state = "failed"
        status_label = f"XposedOrNot analytics error: {type(exc).__name__}"

    try:
        r2 = await safe_get_with_retry(
            f"https://api.xposedornot.com/v1/check-email/{urllib.parse.quote(email)}",
            timeout=7.0,
        )
        if r2 is not None and r2.status_code == 200:
            p2 = r2.json() or {}
            raw_list = p2.get("breaches") or []
            flat_names: list[str] = []
            for entry in raw_list:
                if isinstance(entry, list):
                    flat_names.extend(str(x) for x in entry if x)
                elif isinstance(entry, str):
                    flat_names.append(entry)
            for name in flat_names:
                breaches.append(
                    {
                        "breach_name": name,
                        "service": name,
                        "name": name,
                        "domain": "",
                        "industry": "",
                        "logo": None,
                        "breach_date": "",
                        "pwn_count": None,
                        "data_classes": ["Email addresses"],
                        "password_risk": "unknown",
                        "details": f"Listed in XposedOrNot breach index under '{name}'.",
                        "references": "",
                        "is_verified": True,
                        "source": "XposedOrNot API",
                        "source_url": "https://xposedornot.com/api_doc",
                    }
                )
            if breaches:
                provider_state = "match_found"
                status_label = "XposedOrNot API (check-email)"
    except Exception:
        pass

    return {
        "breaches": breaches,
        "risk": risk_info,
        "password_strength": password_strength,
        "pastes": pastes_summary,
        "state": provider_state,
        "status": status_label,
    }


async def fetch_hackmyip_breaches(email: str) -> dict[str, Any]:
    """Query HackMyIP unauthenticated email breach endpoint cleanly."""
    try:
        resp = await safe_get_with_retry(
            "https://hackmyip.com/api/breach",
            params={"email": email},
            timeout=7.0,
        )
        if resp is None:
            return {"breaches": [], "passwords": None, "state": "failed", "status": "HackMyIP failed"}
        if resp.status_code == 429:
            return {"breaches": [], "passwords": None, "state": "rate_limited", "status": "HackMyIP rate limited"}
        if resp.status_code != 200:
            return {"breaches": [], "passwords": None, "state": "unavailable", "status": f"HackMyIP HTTP {resp.status_code}"}
        payload = resp.json() or {}
        d = payload.get("data") or {}
        if d.get("status") == "unavailable":
            return {"breaches": [], "passwords": None, "state": "unavailable", "status": "HackMyIP temporarily unavailable"}

        services = [str(s) for s in (d.get("services") or []) if s]
        breaches = [
            {
                "breach_name": svc,
                "service": svc,
                "name": svc,
                "domain": "",
                "industry": "",
                "logo": None,
                "breach_date": "",
                "pwn_count": None,
                "data_classes": ["Email addresses"],
                "password_risk": "unknown",
                "details": f"Matched in HackMyIP breach aggregator under '{svc}'.",
                "references": "",
                "is_verified": True,
                "source": "HackMyIP API",
                "source_url": "https://hackmyip.com/api/breach",
            }
            for svc in services
        ]
        return {
            "breaches": breaches,
            "breaches_count": d.get("breaches") or len(breaches),
            "risk": d.get("risk") or {},
            "passwords": d.get("passwords"),
            "state": "match_found" if breaches else "no_match",
            "status": "HackMyIP API",
        }
    except Exception as exc:
        return {"breaches": [], "passwords": None, "state": "failed", "status": f"HackMyIP error: {type(exc).__name__}"}


async def fetch_hibp_v3_breaches(email: str) -> dict[str, Any]:
    """Query HaveIBeenPwned v3 official API when HIBP_API_KEY is configured."""
    if not settings.HIBP_API_KEY:
        return {
            "breaches": [],
            "state": "unavailable",
            "status": "HIBP_API_KEY not configured (skipped; free XposedOrNot & HackMyIP active)",
        }

    try:
        resp = await safe_get_with_retry(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}",
            params={"truncateResponse": "false"},
            headers={"hibp-api-key": settings.HIBP_API_KEY, "Accept": "application/json"},
            timeout=8.0,
        )
        if resp is None:
            return {"breaches": [], "state": "failed", "status": "HIBP lookup failed"}
        if resp.status_code == 429:
            return {"breaches": [], "state": "rate_limited", "status": "HIBP rate limited (HTTP 429)"}
        if resp.status_code == 404:
            return {"breaches": [], "state": "no_match", "status": "No breaches returned by HaveIBeenPwned"}
        if resp.status_code == 200:
            raw = resp.json() or []
            breaches = [
                {
                    "breach_name": b.get("Title") or b.get("Name") or "Unknown Breach",
                    "service": b.get("Title") or b.get("Name") or "Unknown Breach",
                    "name": b.get("Name") or "",
                    "domain": b.get("Domain") or "",
                    "industry": "",
                    "logo": _safe_logo_url(b.get("LogoPath")),
                    "breach_date": b.get("BreachDate") or "",
                    "pwn_count": b.get("PwnCount"),
                    "data_classes": b.get("DataClasses") or [],
                    "password_risk": "unknown",
                    "details": b.get("Description") or "",
                    "is_verified": bool(b.get("IsVerified", True)),
                    "source": "HaveIBeenPwned v3 API",
                    "source_url": "https://haveibeenpwned.com/API/V3",
                }
                for b in raw
                if isinstance(b, dict)
            ]
            return {"breaches": breaches, "state": "match_found" if breaches else "no_match", "status": "HaveIBeenPwned v3 API"}
        return {"breaches": [], "state": "failed", "status": f"HIBP returned HTTP {resp.status_code}"}
    except Exception as exc:
        return {"breaches": [], "state": "failed", "status": f"HIBP lookup error: {type(exc).__name__}"}


async def check_pwned_password_kanon(
    *, password: Optional[str] = None, sha1_prefix: Optional[str] = None, sha1_suffix: Optional[str] = None
) -> dict[str, Any]:
    """Free HaveIBeenPwned Pwned Passwords k-anonymity lookup (5-char SHA-1 prefix only)."""
    if sha1_prefix and sha1_suffix:
        prefix = sha1_prefix.strip().upper()[:5]
        suffix = sha1_suffix.strip().upper()
    elif password is not None:
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]
    else:
        raise ValueError("Provide sha1_prefix+sha1_suffix or password for k-anonymity check")

    if not re.match(r"^[0-9A-F]{5}$", prefix) or not re.match(r"^[0-9A-F]{35}$", suffix):
        raise ValueError("Invalid SHA-1 hash format")

    resp = await safe_get(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"Add-Padding": "true"},
        timeout=8.0,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"HIBP Pwned Passwords returned HTTP {resp.status_code}")

    matched_count = 0
    for line in resp.text.splitlines():
        if ":" not in line:
            continue
        line_suf, cnt_str = line.strip().split(":", 1)
        if line_suf.upper() == suffix:
            try:
                matched_count = int(cnt_str.strip())
            except ValueError:
                matched_count = 1
            break

    return {
        "pwned": matched_count > 0,
        "exposure_count": matched_count,
        "sha1_prefix": prefix,
        "k_anonymity": True,
        "source": "HaveIBeenPwned Pwned Passwords v3 (k-anonymity)",
    }


def merge_breach_records(provider_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate historical breaches across HIBP, XposedOrNot, and HackMyIP."""
    merged: list[dict[str, Any]] = []
    by_key: dict[str, dict[str, Any]] = {}

    for prov in provider_results:
        for b in prov.get("breaches") or []:
            key = re.sub(r"[^a-z0-9]", "", (b.get("service") or b.get("name") or "").lower())
            if not key:
                continue
            if key not in by_key:
                entry = {**b, "sources": [b.get("source") or "Breach Feed"]}
                by_key[key] = entry
                merged.append(entry)
            else:
                ex = by_key[key]
                src = b.get("source")
                if src and src not in ex["sources"]:
                    ex["sources"].append(src)
                for dc in b.get("data_classes") or []:
                    if dc not in ex["data_classes"]:
                        ex["data_classes"].append(dc)
                if b.get("breach_date") and not ex.get("breach_date"):
                    ex["breach_date"] = b["breach_date"]
                if b.get("logo") and not ex.get("logo"):
                    ex["logo"] = b["logo"]
                if b.get("details") and len(str(b["details"])) > len(str(ex.get("details") or "")):
                    ex["details"] = b["details"]
    return merged


async def collect_email_breach_intelligence(email: str) -> dict[str, Any]:
    """Run all authorized breach intelligence providers concurrently and merge results."""
    hibp_res, xon_res, hack_res = await asyncio.gather(
        fetch_hibp_v3_breaches(email),
        fetch_xposedornot_breaches(email),
        fetch_hackmyip_breaches(email),
    )
    merged = merge_breach_records([hibp_res, xon_res, hack_res])
    provider_statuses = [
        {"source": "XposedOrNot", "state": xon_res.get("state"), "detail": xon_res.get("status")},
        {"source": "HackMyIP", "state": hack_res.get("state"), "detail": hack_res.get("status")},
        {"source": "HaveIBeenPwned v3", "state": hibp_res.get("state"), "detail": hibp_res.get("status")},
    ]
    return {
        "total_breaches": len(merged),
        "services": merged,
        "provider_status": " | ".join(p["detail"] for p in provider_statuses if p.get("detail")),
        "provider_statuses": provider_statuses,
        "password_strength": xon_res.get("password_strength") or hack_res.get("passwords") or {},
        "xposedornot_risk": xon_res.get("risk") or {},
        "pastes": xon_res.get("pastes") or {},
    }
