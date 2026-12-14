"""Real-time security event streaming via WebSocket and SSE.

Endpoints:
  WS  /api/v1/ws/events   - Authenticated WebSocket event stream
  GET /api/v1/events/stream - Server-Sent Events stream (authenticated)
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Optional

from fastapi import APIRouter, Depends, Request, WebSocket, WebSocketDisconnect, status

from backend.policies.auth_dependencies import get_current_user

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Real-time Events"])

# Connected WebSocket clients
_ws_clients: set[WebSocket] = set()
# SSE client queues
_sse_queues: list[asyncio.Queue[str]] = []

# Max queue size per SSE client before dropping
_SSE_MAX_QUEUE = 100


# ---------------------------------------------------------------------------
# Internal publish helper (called by event dispatcher / threat service)
# ---------------------------------------------------------------------------

async def publish_event(event: dict[str, Any]) -> None:
    """Publish a security event to all connected WebSocket and SSE clients."""
    payload = json.dumps(event, default=str)

    # WebSocket clients
    disconnected: list[WebSocket] = []
    for ws in list(_ws_clients):
        try:
            await ws.send_text(payload)
        except Exception:
            disconnected.append(ws)
    for ws in disconnected:
        _ws_clients.discard(ws)

    # SSE clients
    for q in list(_sse_queues):
        try:
            if q.qsize() >= _SSE_MAX_QUEUE:
                q.get_nowait()  # drop oldest
            q.put_nowait(payload)
        except Exception:
            _sse_queues.remove(q)


# ---------------------------------------------------------------------------
# WebSocket endpoint
# ---------------------------------------------------------------------------

@router.websocket("/ws/events")
async def websocket_events(websocket: WebSocket) -> None:
    """Authenticated WebSocket stream of security events.

    Clients must provide a valid JWT via the ``Authorization: Bearer <token>``
    header or the ``access_token`` query parameter.
    """
    # Extract and validate token
    token: Optional[str] = None
    auth_header = websocket.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    if not token:
        token = websocket.query_params.get("access_token")

    if not token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # Validate the token by resolving the user
    from backend.security.jwt import decode_token

    try:
        payload = decode_token(token)
    except Exception:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    if payload.get("type") != "access":
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()
    _ws_clients.add(websocket)
    logger.info("WebSocket client connected (%d total)", len(_ws_clients))

    try:
        # Keep connection alive; ignore incoming messages but maintain the link
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        _ws_clients.discard(websocket)
        logger.info("WebSocket client disconnected (%d total)", len(_ws_clients))


# ---------------------------------------------------------------------------
# SSE endpoint
# ---------------------------------------------------------------------------

@router.get("/events/stream")
async def sse_events(
    request: Request,
    current_user=Depends(get_current_user),
) -> Any:
    """Server-Sent Events stream of security events (authenticated)."""

    async def event_generator():
        queue: asyncio.Queue[str] = asyncio.Queue()
        _sse_queues.append(queue)
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    payload = await asyncio.wait_for(queue.get(), timeout=30.0)
                    yield f"data: {payload}\n\n"
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            if queue in _sse_queues:
                _sse_queues.remove(queue)

    from fastapi.responses import StreamingResponse

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
