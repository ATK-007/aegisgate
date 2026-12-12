"""Data retention policies and automated cleanup for expired persistent records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, delete
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import (
    BlockedClient,
    RiskScoreHistory,
    SecurityEvent,
    TrafficMetric,
)


@dataclass(frozen=True)
class RetentionPolicyConfig:
    """Retention durations (in days) for high-volume security telemetry tables."""

    security_events_days: int = 90
    traffic_metrics_days: int = 30
    risk_history_days: int = 90
    expired_blocks_grace_days: int = 30


async def cleanup_expired_records(
    session: AsyncSession,
    policy: RetentionPolicyConfig,
    now: Optional[datetime] = None,
) -> dict[str, int]:
    """Delete expired telemetry/history rows while preserving tamper-evident audit logs."""
    ref_now = now or datetime.now(timezone.utc)

    sec_cutoff = ref_now - timedelta(days=policy.security_events_days)
    metrics_cutoff = ref_now - timedelta(days=policy.traffic_metrics_days)
    risk_cutoff = ref_now - timedelta(days=policy.risk_history_days)
    blocks_cutoff = ref_now - timedelta(days=policy.expired_blocks_grace_days)

    sec_res = await session.execute(
        delete(SecurityEvent)
        .where(SecurityEvent.occurred_at < sec_cutoff)
        .execution_options(synchronize_session=False)
    )
    met_res = await session.execute(
        delete(TrafficMetric)
        .where(TrafficMetric.bucket_start < metrics_cutoff)
        .execution_options(synchronize_session=False)
    )
    risk_res = await session.execute(
        delete(RiskScoreHistory)
        .where(RiskScoreHistory.recorded_at < risk_cutoff)
        .execution_options(synchronize_session=False)
    )
    blk_res = await session.execute(
        delete(BlockedClient)
        .where(and_(BlockedClient.expires_at < blocks_cutoff))
        .execution_options(synchronize_session=False)
    )
    session.expire_all()

    return {
        "security_events_deleted": int(sec_res.rowcount or 0),
        "traffic_metrics_deleted": int(met_res.rowcount or 0),
        "risk_history_deleted": int(risk_res.rowcount or 0),
        "blocked_clients_deleted": int(blk_res.rowcount or 0),
    }
