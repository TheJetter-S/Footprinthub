# =============================================================================
# FootprintHub — WebSocket Endpoint for Scan Progress
# =============================================================================
# Falls back gracefully when Redis is unavailable (no Celery worker).
# When running in local dev mode, publishes progress via in-process queue.
# =============================================================================

import json
import asyncio
import logging
import time
from typing import Any, Optional

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder

logger = logging.getLogger(__name__)
router = APIRouter(tags=["WebSocket"])

# In-process progress store for local dev mode (no Redis)
# Maps scan_id -> list of progress dicts
_progress_store: dict[str, list[dict]] = {}
_progress_queues: dict[str, asyncio.Queue] = {}
_identity_queues: dict[str, list[asyncio.Queue]] = {}
_identity_buffers: dict[str, list[dict]] = {}
_identity_buffer_ts: dict[str, float] = {}
_identity_owners: dict[str, str] = {}
_IDENTITY_TTL_SECONDS = 600.0


def _prune_identity_buffers() -> None:
    now = time.time()
    stale = [sid for sid, ts in _identity_buffer_ts.items() if (now - ts) > _IDENTITY_TTL_SECONDS]
    for sid in stale:
        _identity_buffer_ts.pop(sid, None)
        _identity_buffers.pop(sid, None)
        _identity_queues.pop(sid, None)
        _identity_owners.pop(sid, None)


def register_identity_stream(search_id: str, owner_user_id: Optional[str] = None) -> None:
    """Register an identity investigation stream buffer with optional owner check."""
    _prune_identity_buffers()
    _identity_buffers.setdefault(search_id, [])
    _identity_buffer_ts[search_id] = time.time()
    if owner_user_id:
        _identity_owners[search_id] = owner_user_id


def get_identity_stream_snapshot(search_id: str) -> Optional[dict[str, Any]]:
    """Return buffered live events and final report for polling fallback."""
    _prune_identity_buffers()
    if search_id not in _identity_buffers and search_id not in _identity_owners:
        return None
    events = list(_identity_buffers.get(search_id, []))
    complete_ev = next((e for e in reversed(events) if e.get("type") == "search_complete"), None)
    status = "running"
    report = None
    error = None
    if complete_ev:
        error = complete_ev.get("error")
        report = complete_ev.get("report")
        status = "error" if error else "complete"
    return {
        "investigation_id": search_id,
        "owner_user_id": _identity_owners.get(search_id),
        "status": status,
        "events": events,
        "report": report,
        "error": error,
    }


def get_or_create_queue(scan_id: str) -> asyncio.Queue:
    """Get or create an asyncio Queue for a scan's progress messages."""
    if scan_id not in _progress_queues:
        _progress_queues[scan_id] = asyncio.Queue()
    return _progress_queues[scan_id]


def push_progress(scan_id: str, data: dict) -> None:
    """Push a progress message to the scan's in-process queue (thread-safe)."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            loop.call_soon_threadsafe(_progress_queues.get(scan_id, asyncio.Queue()).put_nowait, data)
    except Exception:
        pass


def push_identity_event(search_id: str, data: dict) -> None:
    """Buffer and publish a real-time Identity Exposure event to /ws/identity/{search_id}."""
    _prune_identity_buffers()
    _identity_buffer_ts[search_id] = time.time()
    buf = _identity_buffers.setdefault(search_id, [])
    if len(buf) < 600:
        buf.append(data)
    for q in list(_identity_queues.get(search_id, [])):
        try:
            q.put_nowait(data)
        except Exception:
            pass


@router.websocket("/ws/identity/{search_id}")
async def identity_progress_ws(websocket: WebSocket, search_id: str):
    """WebSocket endpoint streaming per-site Identity Exposure checks live with reconnect replay."""
    await websocket.accept()
    await websocket.send_json({
        "type": "connected",
        "search_id": search_id,
    })

    sub_queue: asyncio.Queue = asyncio.Queue()
    subs = _identity_queues.setdefault(search_id, [])
    subs.append(sub_queue)
    buffered = list(_identity_buffers.get(search_id, []))
    sent_done = False

    try:
        for ev in buffered:
            await websocket.send_text(json.dumps(jsonable_encoder(ev)))
            if ev.get("type") == "search_complete":
                sent_done = True
                break

        while not sent_done:
            try:
                ev = await asyncio.wait_for(sub_queue.get(), timeout=2.0)
                if len(buffered) > 0 and ev in buffered:
                    continue
                await websocket.send_text(json.dumps(jsonable_encoder(ev)))
                if ev.get("type") == "search_complete":
                    sent_done = True
                    break
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "heartbeat", "search_id": search_id})

        if sent_done:
            try:
                await websocket.close(code=1000)
            except Exception:
                pass
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.warning("Identity WS stream error for %s: %s: %s", search_id, type(exc).__name__, exc)
    finally:
        if search_id in _identity_queues and sub_queue in _identity_queues[search_id]:
            _identity_queues[search_id].remove(sub_queue)
            if not _identity_queues[search_id]:
                _identity_queues.pop(search_id, None)


@router.websocket("/ws/scans/{scan_id}")
async def scan_progress_ws(websocket: WebSocket, scan_id: str):
    """
    WebSocket endpoint that streams real-time scan progress.

    Tries Redis Pub/Sub first; falls back to in-process asyncio Queue
    for local dev mode without Redis.
    """
    await websocket.accept()

    # Send initial confirmation
    await websocket.send_json({
        "type": "connected",
        "scan_id": scan_id,
        "message": "Connected to scan progress stream",
    })

    # Try Redis first
    try:
        from app.config import settings
        import redis.asyncio as aioredis

        redis_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        await redis_client.ping()  # Test connection

        pubsub = redis_client.pubsub()
        channel = f"scan:{scan_id}"
        await pubsub.subscribe(channel)

        try:
            while True:
                message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if message and message["type"] == "message":
                    try:
                        data = json.loads(message["data"])
                        await websocket.send_json(data)
                        if data.get("status") in ("completed", "failed"):
                            await websocket.send_json({"type": "scan_complete", "scan_id": scan_id, "status": data["status"]})
                            break
                    except json.JSONDecodeError:
                        pass
                await asyncio.sleep(0.1)
        finally:
            await pubsub.unsubscribe(channel)
            await pubsub.close()
            await redis_client.close()

    except Exception:
        # Redis unavailable — use in-process asyncio queue
        queue = get_or_create_queue(scan_id)
        try:
            while True:
                try:
                    data = await asyncio.wait_for(queue.get(), timeout=2.0)
                    await websocket.send_json(data)
                    if data.get("status") in ("completed", "failed"):
                        await websocket.send_json({"type": "scan_complete", "scan_id": scan_id, "status": data["status"]})
                        break
                except asyncio.TimeoutError:
                    # Send a heartbeat so the client knows we're alive
                    try:
                        await websocket.send_json({"type": "heartbeat", "scan_id": scan_id})
                    except Exception:
                        break
        except WebSocketDisconnect:
            pass
        finally:
            _progress_queues.pop(scan_id, None)

    except WebSocketDisconnect:
        pass
