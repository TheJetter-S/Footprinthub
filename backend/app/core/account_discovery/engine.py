# =============================================================================
# FootprintHub — Pluggable Email Discovery Engine (Semaphore, Rate Limit,
# Circuit Breaker, 429/Retry-After Backoff, HMAC-Keyed 24h Cache, Streaming)
# =============================================================================

import asyncio
import json
import logging
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import httpx

from app.config import settings
from app.core.account_discovery.base import (
    AccountHit,
    CheckStatus,
    DiscoveryContext,
    EmailAccountProvider,
    PlatformCheckOutcome,
)
from app.core.account_discovery.catalog import get_platform_coverage, load_platform_catalog
from app.core.identity_privacy import hash_identifier
from app.core.rate_limiter import rate_limiter
from app.core.safe_request import USER_AGENT, SSRFSafeTransport, safe_get
from app.core.ssrf_guard import SSRFError, resolve_and_validate, validate_url

logger = logging.getLogger(__name__)


class HostTokenBucket:
    """Async per-host token bucket rate limiter."""

    def __init__(self, rate_per_sec: float = 5.0, capacity: float = 10.0):
        self.rate = max(0.2, rate_per_sec)
        self.capacity = max(1.0, capacity)
        self._buckets: dict[str, tuple[float, float]] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def acquire(self, host: str) -> None:
        clean_host = (host or "default").lower()
        lock = self._locks.setdefault(clean_host, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            tokens, updated_at = self._buckets.get(clean_host, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - updated_at) * self.rate)
            if tokens < 1.0:
                wait_for = (1.0 - tokens) / self.rate
                await asyncio.sleep(min(wait_for, 2.0))
                now = time.monotonic()
                tokens = min(self.capacity, tokens + (now - updated_at) * self.rate)
            self._buckets[clean_host] = (max(0.0, tokens - 1.0), time.monotonic())


class ModuleCircuitBreaker:
    """Circuit breaker per provider/module to fail fast on repeated outages."""

    def __init__(self, failure_threshold: int = 5, reset_timeout: float = 60.0):
        self.failure_threshold = failure_threshold
        self.reset_timeout = reset_timeout
        self._failures: dict[str, int] = {}
        self._opened_at: dict[str, float] = {}

    def is_open(self, key: str) -> bool:
        opened = self._opened_at.get(key)
        if opened is None:
            return False
        if (time.monotonic() - opened) >= self.reset_timeout:
            self._opened_at.pop(key, None)
            self._failures[key] = 0
            return False
        return True

    def record_success(self, key: str) -> None:
        self._failures[key] = 0
        self._opened_at.pop(key, None)

    def record_failure(self, key: str) -> None:
        count = self._failures.get(key, 0) + 1
        self._failures[key] = count
        if count >= self.failure_threshold:
            self._opened_at[key] = time.monotonic()


class DiscoveryCache:
    """
    24h cache keyed strictly by `acctdisc:<HMAC(email)>:<platform_id>`.
    Never stores raw email addresses in cache keys or logs.
    """

    def __init__(self, ttl_seconds: int = 86400):
        self.ttl_seconds = ttl_seconds
        self._mem: dict[str, tuple[float, dict[str, Any]]] = {}

    @staticmethod
    def build_key(email_hmac: str, platform_id: str) -> str:
        safe_hmac = (email_hmac or "").strip().lower()
        safe_pid = (platform_id or "unknown").strip().lower()
        return f"acctdisc:{safe_hmac}:{safe_pid}"

    async def get(self, email_hmac: str, platform_id: str) -> Optional[dict[str, Any]]:
        key = self.build_key(email_hmac, platform_id)
        redis_cli = getattr(rate_limiter, "_redis", None)
        if redis_cli is not None:
            try:
                raw = await redis_cli.get(key)
                if raw:
                    return json.loads(raw)
            except Exception:
                pass
        entry = self._mem.get(key)
        if entry and (time.monotonic() - entry[0]) < self.ttl_seconds:
            return entry[1]
        if entry:
            self._mem.pop(key, None)
        return None

    async def set(self, email_hmac: str, platform_id: str, payload: dict[str, Any]) -> None:
        key = self.build_key(email_hmac, platform_id)
        self._mem[key] = (time.monotonic(), payload)
        redis_cli = getattr(rate_limiter, "_redis", None)
        if redis_cli is not None:
            try:
                await redis_cli.setex(key, self.ttl_seconds, json.dumps(payload))
            except Exception:
                pass


async def fetch_with_policy(
    url: str,
    *,
    params: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 8.0,
    max_retries: int = 2,
    rate_limiter_bucket: Optional[HostTokenBucket] = None,
) -> tuple[Optional[httpx.Response], CheckStatus, Optional[str]]:
    """
    SSRF-safe HTTP GET with per-host token bucket and 429/Retry-After backoff.
    Returns (response, inferred_non_found_status, detail).
    """
    try:
        validate_url(url)
        host = urllib.parse.urlparse(url).hostname or ""
        if host:
            resolve_and_validate(host)
    except SSRFError as exc:
        return None, "error", f"SSRF blocked: {exc}"

    host = urllib.parse.urlparse(url).hostname or ""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)

    for attempt in range(max_retries + 1):
        if rate_limiter_bucket and host:
            await rate_limiter_bucket.acquire(host)
        try:
            from app.core import safe_request as _sr
            from app.modules import email_breach_intelligence as _ebi

            http_get = safe_get if safe_get is not _sr.safe_get else _ebi.safe_get
            resp = await http_get(
                url,
                params=params,
                headers=req_headers,
                timeout=timeout,
                follow_redirects=True,
            )
            if resp.status_code == 429:
                if attempt < max_retries:
                    retry_after = resp.headers.get("Retry-After") or resp.headers.get("retry-after")
                    try:
                        delay = float(retry_after) if retry_after else (0.5 * (2**attempt))
                    except ValueError:
                        delay = 0.5 * (2**attempt)
                    await asyncio.sleep(min(max(0.05, delay), 2.5))
                    continue
                return resp, "rate_limited", "HTTP 429 (Retry-After exhausted)"
            if 500 <= resp.status_code < 600:
                if attempt < max_retries:
                    await asyncio.sleep(0.25 * (attempt + 1))
                    continue
                return resp, "unknown", f"Upstream HTTP {resp.status_code}"
            return resp, "found" if resp.status_code == 200 else "not_found", None
        except httpx.TimeoutException:
            if attempt < max_retries:
                await asyncio.sleep(0.2 * (attempt + 1))
                continue
            return None, "unknown", "Request timeout"
        except SSRFError as exc:
            return None, "error", f"SSRF blocked: {exc}"
        except Exception as exc:
            if attempt < max_retries:
                await asyncio.sleep(0.2 * (attempt + 1))
                continue
            return None, "error", type(exc).__name__

    return None, "error", "Max retries exceeded"


@dataclass
class DiscoveryEngineResult:
    hits: list[AccountHit]
    outcomes: list[PlatformCheckOutcome]
    checked_count: int
    total_target_platforms: int
    found_count: int
    unavailable_count: int
    unknown_count: int
    rate_limited_count: int
    error_count: int
    verified_ownership: bool
    ownership_gate_notice: Optional[str] = None
    coverage: dict[str, Any] = field(default_factory=dict)


class EmailDiscoveryEngine:
    """
    Concurrent orchestrator running EmailAccountProvider instances under
    semaphore(20), per-host token bucket, circuit breaker, HMAC 24h cache,
    ownership gating, and real-time WebSocket progress streaming.
    """

    def __init__(
        self,
        providers: Optional[list[EmailAccountProvider]] = None,
        *,
        concurrency: int = 20,
        cache: Optional[DiscoveryCache] = None,
        rate_bucket: Optional[HostTokenBucket] = None,
        circuit_breaker: Optional[ModuleCircuitBreaker] = None,
    ):
        self.providers = providers or []
        self.concurrency = max(1, min(50, concurrency))
        self.cache = cache or DiscoveryCache(ttl_seconds=settings.IDENTITY_DISCOVERY_CACHE_TTL)
        self.rate_bucket = rate_bucket or HostTokenBucket()
        self.circuit_breaker = circuit_breaker or ModuleCircuitBreaker()

    async def run(
        self,
        email: str,
        *,
        verified_ownership: bool = False,
        on_event: Optional[Callable[[dict[str, Any]], Any]] = None,
        provider_timeout: float = 15.0,
    ) -> DiscoveryEngineResult:
        clean_email = email.strip().lower()
        email_hmac = hash_identifier("email", clean_email)
        coverage = get_platform_coverage()
        catalog = load_platform_catalog()

        # Never log raw email; log HMAC prefix only
        logger.info(
            "Starting account discovery hmac=%s verified=%s catalog_enabled=%s/%s",
            email_hmac[:12],
            verified_ownership,
            coverage["enabled"],
            coverage["total"],
        )

        ctx = DiscoveryContext(
            email_hmac=email_hmac,
            verified_ownership=verified_ownership,
            timeout=min(10.0, provider_timeout),
            on_event=on_event,
        )

        async def _emit(payload: dict[str, Any]) -> None:
            if on_event is None:
                return
            res = on_event(payload)
            if asyncio.iscoroutine(res):
                await res

        sem = asyncio.Semaphore(self.concurrency)
        all_hits: list[AccountHit] = []
        all_outcomes: list[PlatformCheckOutcome] = []

        # Partition providers cleanly by configuration + ownership gate
        active_providers: list[EmailAccountProvider] = []
        gated_skipped = 0
        for prov in self.providers:
            if not prov.is_configured():
                all_outcomes.append(
                    PlatformCheckOutcome(
                        platform_id=prov.provider_id,
                        platform_name=prov.display_name,
                        method=prov.method,
                        status="unavailable",
                        detail="Provider not configured / disabled by default",
                    )
                )
                continue
            if prov.requires_verified_ownership and not verified_ownership:
                gated_skipped += 1
                all_outcomes.append(
                    PlatformCheckOutcome(
                        platform_id=prov.provider_id,
                        platform_name=prov.display_name,
                        method=prov.method,
                        status="unavailable",
                        detail="Requires OTP or Admin Organization verification",
                    )
                )
                continue
            active_providers.append(prov)

        total_units = max(len(active_providers), 1)
        completed_units = 0

        async def _exec_provider(prov: EmailAccountProvider) -> None:
            nonlocal completed_units
            pid = prov.provider_id

            if self.circuit_breaker.is_open(pid):
                completed_units += 1
                out = PlatformCheckOutcome(
                    platform_id=pid,
                    platform_name=prov.display_name,
                    method=prov.method,
                    status="unknown",
                    detail="Circuit breaker open after repeated errors",
                )
                all_outcomes.append(out)
                await _emit(
                    {
                        "type": "source_status",
                        "source": prov.display_name,
                        "status": out.status,
                        "detail": out.detail,
                    }
                )
                return

            cached = await self.cache.get(email_hmac, f"provider:{pid}")
            if cached is not None:
                hits = [AccountHit(**h) for h in cached.get("hits", [])]
                outcomes = [PlatformCheckOutcome(**o) for o in cached.get("outcomes", [])]
                all_hits.extend(hits)
                all_outcomes.extend(outcomes)
                completed_units += 1
                for h in hits:
                    await _emit({"type": "hit_discovered", "hit": h.model_dump()})
                await _emit(
                    {
                        "type": "discovery_progress",
                        "checked": completed_units,
                        "total": total_units,
                        "message": f"checked {completed_units} / {total_units} providers (cached)",
                    }
                )
                return

            await _emit(
                {
                    "type": "source_status",
                    "source": prov.display_name,
                    "status": "searching",
                }
            )

            async with sem:
                try:
                    hits, outcomes = await asyncio.wait_for(
                        prov.check_with_outcomes(clean_email, ctx),
                        timeout=provider_timeout,
                    )
                    has_hard_fail = outcomes and all(o.status == "error" for o in outcomes)
                    if has_hard_fail:
                        self.circuit_breaker.record_failure(pid)
                    else:
                        self.circuit_breaker.record_success(pid)
                except asyncio.TimeoutError:
                    self.circuit_breaker.record_failure(pid)
                    hits = []
                    outcomes = [
                        PlatformCheckOutcome(
                            platform_id=pid,
                            platform_name=prov.display_name,
                            method=prov.method,
                            status="unknown",
                            detail="Provider timeout",
                        )
                    ]
                except Exception as exc:
                    self.circuit_breaker.record_failure(pid)
                    hits = []
                    outcomes = [
                        PlatformCheckOutcome(
                            platform_id=pid,
                            platform_name=prov.display_name,
                            method=prov.method,
                            status="error",
                            detail=type(exc).__name__,
                        )
                    ]

            all_hits.extend(hits)
            all_outcomes.extend(outcomes)
            completed_units += 1

            # Cache per HMAC(email)+platform for 24h (never cache unknown/rate_limited/error)
            for o in outcomes:
                if o.status in ("found", "not_found"):
                    await self.cache.set(
                        email_hmac,
                        o.platform_id,
                        {
                            "status": o.status,
                            "detail": o.detail,
                            "hits": [h.model_dump() for h in o.hits],
                        },
                    )
            cacheable = all(o.status in ("found", "not_found", "unavailable") for o in outcomes)
            if cacheable:
                await self.cache.set(
                    email_hmac,
                    f"provider:{pid}",
                    {
                        "hits": [h.model_dump() for h in hits],
                        "outcomes": [
                            {
                                "platform_id": o.platform_id,
                                "platform_name": o.platform_name,
                                "method": o.method,
                                "status": o.status,
                                "detail": o.detail,
                                "cached": True,
                            }
                            for o in outcomes
                        ],
                    },
                )

            for h in hits:
                await _emit({"type": "hit_discovered", "hit": h.model_dump()})
            for o in outcomes:
                await _emit(
                    {
                        "type": "source_status",
                        "source": o.platform_name,
                        "status": o.status,
                        "detail": o.detail,
                    }
                )
            await _emit(
                {
                    "type": "discovery_progress",
                    "checked": completed_units,
                    "total": total_units,
                    "message": f"checked {completed_units} / {total_units} providers",
                }
            )

        await asyncio.gather(*[_exec_provider(p) for p in active_providers])

        # Mark remaining unenabled catalog platforms cleanly as unavailable
        seen_outcome_pids = {o.platform_id.lower() for o in all_outcomes}
        unavailable_catalog = [
            entry
            for entry in catalog
            if not entry["runtime_enabled"] and entry["id"].lower() not in seen_outcome_pids
        ]

        checked_count = sum(
            1 for o in all_outcomes if o.status in ("found", "not_found", "unknown", "rate_limited", "error")
        )
        found_count = len(all_hits)
        unknown_count = sum(1 for o in all_outcomes if o.status == "unknown")
        rate_limited_count = sum(1 for o in all_outcomes if o.status == "rate_limited")
        error_count = sum(1 for o in all_outcomes if o.status == "error")
        unavailable_count = sum(1 for o in all_outcomes if o.status == "unavailable") + len(unavailable_catalog)

        gate_notice: Optional[str] = None
        if not verified_ownership:
            gate_notice = (
                f"Verify ownership to run deep account discovery across {coverage['total']} catalog platforms "
                f"({coverage['enabled']} enabled checks + licensed/verified plugins)."
            )

        return DiscoveryEngineResult(
            hits=all_hits,
            outcomes=all_outcomes,
            checked_count=checked_count,
            total_target_platforms=coverage["total"],
            found_count=found_count,
            unavailable_count=unavailable_count,
            unknown_count=unknown_count,
            rate_limited_count=rate_limited_count,
            error_count=error_count,
            verified_ownership=verified_ownership,
            ownership_gate_notice=gate_notice,
            coverage=coverage,
        )
