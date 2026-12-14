"""Non-blocking asynchronous security event & traffic metric batch dispatcher."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from backend.database.models import SecurityEvent, TrafficMetric
from backend.database.session import DatabaseManager

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class QueuedSecurityEvent:
    """In-memory DTO queued on the hot path without waiting for database I/O."""

    organization_id: uuid.UUID
    request_id: str
    endpoint: str
    method: str
    event_type: str
    severity: str
    risk_score: float
    mitigation_action: str
    explanation: str = ""
    client_profile_id: Optional[uuid.UUID] = None
    details: dict[str, Any] = field(default_factory=dict)
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass(frozen=True)
class QueuedTrafficMetric:
    """In-memory traffic rollup queued asynchronously."""

    organization_id: uuid.UUID
    bucket_start: datetime
    endpoint: str
    total_requests: int
    allowed_requests: int
    blocked_requests: int
    avg_latency_ms: float
    p95_latency_ms: float


class AsyncEventDispatcher:
    """Buffers security telemetry in a bounded queue and flushes in async batches."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        maxsize: int = 5000,
        flush_interval_seconds: float = 1.0,
        batch_size: int = 100,
        event_publisher: Optional[Any] = None,
    ) -> None:
        self._db = db_manager
        self._queue: asyncio.Queue[Any] = asyncio.Queue(maxsize=maxsize)
        self._flush_interval = flush_interval_seconds
        self._batch_size = batch_size
        self._worker_task: Optional[asyncio.Task[None]] = None
        self._dropped_count = 0
        self._flushed_count = 0
        self._event_publisher = event_publisher

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    @property
    def flushed_count(self) -> int:
        return self._flushed_count

    @property
    def pending_count(self) -> int:
        return self._queue.qsize()

    def enqueue_event(self, event: QueuedSecurityEvent) -> bool:
        """Enqueue a security event without awaiting DB I/O."""
        try:
            self._queue.put_nowait(event)
            return True
        except asyncio.QueueFull:
            self._dropped_count += 1
            return False

    def enqueue_metric(self, metric: QueuedTrafficMetric) -> bool:
        """Enqueue a traffic metric rollup without awaiting DB I/O."""
        try:
            self._queue.put_nowait(metric)
            return True
        except asyncio.QueueFull:
            self._dropped_count += 1
            return False

    def start(self) -> None:
        """Start background flush task if not already running."""
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(self._run_loop())

    async def stop(self) -> None:
        """Stop background task cleanly and flush remaining buffered items."""
        if self._worker_task is not None:
            self._worker_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._worker_task
            self._worker_task = None
        await self.flush()

    async def _run_loop(self) -> None:
        while True:
            await asyncio.sleep(self._flush_interval)
            try:
                await self.flush()
            except Exception as exc:
                logger.warning("AsyncEventDispatcher flush failed: %s", type(exc).__name__)

    async def flush(self) -> int:
        """Drain queued items in batches and persist them asynchronously."""
        written = 0
        while not self._queue.empty():
            batch: list[Any] = []
            while len(batch) < self._batch_size and not self._queue.empty():
                batch.append(self._queue.get_nowait())

            if not batch:
                break

            orm_objects: list[Any] = []
            for item in batch:
                if isinstance(item, QueuedSecurityEvent):
                    orm_objects.append(
                        SecurityEvent(
                            organization_id=item.organization_id,
                            client_profile_id=item.client_profile_id,
                            request_id=item.request_id,
                            endpoint=item.endpoint,
                            method=item.method,
                            event_type=item.event_type,
                            severity=item.severity,
                            risk_score=item.risk_score,
                            mitigation_action=item.mitigation_action,
                            explanation=item.explanation,
                            details=item.details,
                            occurred_at=item.occurred_at,
                        )
                    )
                elif isinstance(item, QueuedTrafficMetric):
                    orm_objects.append(
                        TrafficMetric(
                            organization_id=item.organization_id,
                            bucket_start=item.bucket_start,
                            endpoint=item.endpoint,
                            total_requests=item.total_requests,
                            allowed_requests=item.allowed_requests,
                            blocked_requests=item.blocked_requests,
                            avg_latency_ms=item.avg_latency_ms,
                            p95_latency_ms=item.p95_latency_ms,
                        )
                    )

            async with self._db.session_scope() as session:
                session.add_all(orm_objects)
            written += len(orm_objects)
            self._flushed_count += len(orm_objects)

            # Publish persisted events to real-time subscribers (WebSocket/SSE).
            if self._event_publisher is not None:
                for item in batch:
                    if isinstance(item, QueuedSecurityEvent):
                        try:
                            await self._event_publisher(
                                {
                                    "id": str(item.organization_id),
                                    "organization_id": str(item.organization_id),
                                    "client_profile_id": (
                                        str(item.client_profile_id)
                                        if item.client_profile_id
                                        else None
                                    ),
                                    "request_id": item.request_id,
                                    "endpoint": item.endpoint,
                                    "method": item.method,
                                    "event_type": item.event_type,
                                    "severity": item.severity,
                                    "risk_score": item.risk_score,
                                    "mitigation_action": item.mitigation_action,
                                    "explanation": item.explanation,
                                    "details": item.details,
                                    "occurred_at": item.occurred_at.isoformat()
                                    if hasattr(item.occurred_at, "isoformat")
                                    else str(item.occurred_at),
                                }
                            )
                        except Exception as exc:  # pragma: no cover - defensive
                            logger.warning("Event publisher failed: %s", exc)
        return written
