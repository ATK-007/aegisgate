"""Pydantic schemas for threat detection, risk scoring, and client management."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class ThreatSignalSchema(BaseModel):
    """A single detected threat signal."""

    reason_code: str
    severity: str
    signal_score: float
    explanation: str
    details: dict[str, Any] = Field(default_factory=dict)


class RiskScoreResultSchema(BaseModel):
    """Result of a risk score evaluation."""

    previous_score: float
    new_score: float
    delta: float
    reason_code: str
    signal_breakdown: dict[str, Any]
    exceeded_threshold: bool
    threshold: float


class ThreatEvaluationSchema(BaseModel):
    """Full threat evaluation result for a request."""

    client_id: str
    risk_score: float
    previous_risk_score: float
    risk_delta: float
    signals: list[ThreatSignalSchema]
    risk_score_result: RiskScoreResultSchema
    is_blocked: bool
    mitigation_action: str
    should_respond_429: bool


class ClientRiskSchema(BaseModel):
    """Client profile risk information for SOC views."""

    id: UUID
    identifier_hash: str
    identifier_type: str
    fingerprint_level: str
    current_risk_score: float
    adaptive_multiplier: float
    is_allowlisted: bool
    last_seen_at: datetime
    created_at: datetime


class BlockClientRequest(BaseModel):
    """Request to manually block a client."""

    reason: str = Field(min_length=1, max_length=256)
    duration_seconds: int = Field(default=3600, ge=60, le=604800)  # 1 min to 7 days


class BlockClientResponse(BaseModel):
    """Response after blocking a client."""

    blocked: bool
    client_id: UUID
    reason: str
    expires_at: datetime


class UnblockClientResponse(BaseModel):
    """Response after unblocking a client."""

    unblocked: bool
    client_id: UUID


class SecurityEventSummary(BaseModel):
    """Summarized security event for SOC dashboard."""

    id: UUID
    request_id: str
    endpoint: str
    method: str
    event_type: str
    severity: str
    risk_score: float
    mitigation_action: str
    explanation: str
    occurred_at: datetime


class SecurityEventsList(BaseModel):
    """Paginated security events list."""

    items: list[SecurityEventSummary]
    total: int
    limit: int
    offset: int


class ClientListItem(BaseModel):
    """Client profile summary for SOC client management."""

    id: UUID
    identifier_hash: str
    current_risk_score: float
    is_allowlisted: bool
    is_blocked: bool
    last_seen_at: datetime


class ClientsList(BaseModel):
    """Paginated client list."""

    items: list[ClientListItem]
    total: int
    limit: int
    offset: int


class ThreatOverview(BaseModel):
    """SOC threat overview dashboard data."""

    total_clients: int
    blocked_clients: int
    high_risk_clients: int
    events_last_24h: int
    critical_events_last_24h: int
    top_threat_types: list[dict[str, Any]]
    recent_events: list[SecurityEventSummary]
