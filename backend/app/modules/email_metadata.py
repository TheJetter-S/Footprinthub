# =============================================================================
# FootprintHub — Email Domain & Technical Metadata Collector
# =============================================================================
# Reuses FootprintHub's DNSModule and email-validator to extract syntax
# validity, MX records, mail provider classification, SPF, DMARC, and WHOIS
# domain registration metadata with in-memory TTL caching.
# =============================================================================

import asyncio
import time
from typing import Any, Optional

from email_validator import EmailNotValidError, validate_email

from app.modules.dns_module import DNSModule

_META_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_META_CACHE_TTL = 1800.0


def clear_metadata_cache() -> None:
    """Clear in-memory email domain metadata cache (useful in tests)."""
    _META_CACHE.clear()


def detect_mail_provider(mx_hosts: list[str]) -> str:
    joined = " ".join(mx_hosts).lower()
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace / Gmail"
    if "outlook.com" in joined or "protection.outlook.com" in joined:
        return "Microsoft 365"
    if "protonmail" in joined or "proton.ch" in joined:
        return "Proton Mail"
    if "fastmail" in joined or "messagingengine.com" in joined:
        return "Fastmail"
    if "zoho" in joined:
        return "Zoho Mail"
    if "icloud" in joined or "me.com" in joined:
        return "Apple iCloud Mail"
    if "yahoodns" in joined or "yahoo.com" in joined:
        return "Yahoo Mail"
    if mx_hosts:
        return f"Custom / Self-Hosted ({mx_hosts[0]})"
    return "No MX records detected"


async def collect_email_metadata(
    raw_email: str, *, include_whois: bool = True
) -> dict[str, Any]:
    """
    Collect non-identifying email & domain DNS/SPF/DMARC/MX/WHOIS intelligence.
    Reuses DNSModule async methods safely with timeout & caching.
    """
    try:
        parsed = validate_email(raw_email.strip(), check_deliverability=False)
        norm_email = parsed.normalized.lower()
        domain = parsed.domain.lower()
    except EmailNotValidError as exc:
        return {
            "email": raw_email.strip(),
            "syntax_valid": False,
            "error": str(exc),
            "domain": None,
            "mx_valid": False,
            "mx_hosts": [],
            "provider_name": "Invalid email syntax",
            "spf": {"present": False, "record": None, "policy": None},
            "dmarc": {"present": False, "record": None, "policy": None},
            "whois": {},
        }

    now = time.time()
    cached = _META_CACHE.get(domain)
    if cached and (now - cached[0]) < _META_CACHE_TTL:
        dom_info = dict(cached[1])
        return {"email": norm_email, "syntax_valid": True, **dom_info}

    dns_mod = DNSModule()
    findings_buf: list[Any] = []

    try:
        records = await asyncio.wait_for(
            dns_mod._query_records(domain, ["MX", "TXT"]), timeout=8.0
        )
    except Exception:
        records = {"MX": [], "TXT": []}

    raw_mx = records.get("MX") or []
    # DNSModule returns MX dicts {"preference": int, "exchange": str} or strings "10 host.example.com"
    mx_pairs: list[tuple[int, str]] = []
    for item in raw_mx:
        if isinstance(item, dict):
            pref = item.get("preference", 99)
            exch = str(item.get("exchange") or "").strip().rstrip(".")
            if exch:
                try:
                    pref_int = int(pref)
                except (TypeError, ValueError):
                    pref_int = 99
                mx_pairs.append((pref_int, exch))
            continue
        parts = str(item).split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            exch = parts[1].strip().rstrip(".")
            if exch:
                mx_pairs.append((int(parts[0]), exch))
        elif parts:
            exch = parts[-1].strip().rstrip(".")
            if exch:
                mx_pairs.append((99, exch))
    mx_pairs.sort(key=lambda x: x[0])
    mx_hosts = [h for _, h in mx_pairs if h]

    txt_records = records.get("TXT") or []

    async def _dmarc_task():
        try:
            return await asyncio.wait_for(
                dns_mod._audit_email_security(domain, txt_records, findings_buf),
                timeout=6.0,
            )
        except Exception:
            return {"spf": {"present": False}, "dmarc": {"present": False}}

    async def _whois_task():
        if not include_whois:
            return {}
        try:
            return await dns_mod._query_whois(domain, findings_buf)
        except Exception:
            return {}

    sec_info, whois_info = await asyncio.gather(_dmarc_task(), _whois_task())

    dom_info = {
        "domain": domain,
        "mx_valid": len(mx_hosts) > 0,
        "mx_hosts": mx_hosts[:6],
        "provider_name": detect_mail_provider(mx_hosts),
        "spf": sec_info.get("spf") or {"present": False, "record": None, "policy": None},
        "dmarc": sec_info.get("dmarc") or {"present": False, "record": None, "policy": None},
        "whois": {
            "registrar": whois_info.get("registrar"),
            "creation_date": whois_info.get("creation_date"),
            "expiration_date": whois_info.get("expiration_date"),
            "org": whois_info.get("org"),
            "country": whois_info.get("country"),
        }
        if isinstance(whois_info, dict)
        else {},
    }
    _META_CACHE[domain] = (now, dom_info)
    return {"email": norm_email, "syntax_valid": True, **dom_info}
