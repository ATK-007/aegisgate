"""Pydantic schemas for adaptive rate limiting, shadow mode, and policy simulation."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field


class AdaptiveConfigSchema(BaseModel):
    """Configuration for adaptive rate limiting."""

    enabled: bool = True
    min_multiplier: float = Field(default=0.1, ge=0.01, le=1.0)
    max_multiplier: float = Field(default=2.0, ge=1.0, le=10.0)
    risk_threshold_low: float = Field(default=25.0, ge=0.0, le=100.0)
    risk_threshold_high: float = Field(default=75.0, ge=0.0, le=100.0)
    cooldown_seconds: float = Field(default=300.0, ge=0.0, le=86400.0)
    damping_factor: float = Field(default=0.5, ge=0.0, le=1.0)
    risk_decay_factor: float = Field(default=0.9, ge=0.0, le=1.0)


class AdaptiveMultiplierResponse(BaseModel):
    """Response containing the computed adaptive multiplier for a client."""

    client_id: str
    multiplier: float
    target_multiplier: float
    risk_score: float
    changed: bool
    reason: str


class AdjustQuotaRequest(BaseModel):
    """Request to adjust a policy's quota with an adaptive multiplier."""

    multiplier: float = Field(ge=0.01, le=10.0)


class ShadowModeToggle(BaseModel):
    """Request to toggle shadow mode on a policy."""

    shadow_mode: bool


class TrafficSampleSchema(BaseModel):
    """A single historical traffic sample for simulation."""

    client_id: str
    path: str
    method: str = "GET"
    timestamp: float
    tenant_id: str = "default"
    user_id: Optional[str] = None
    api_key_id: Optional[str] = None
    is_sensitive: bool = False


class PolicySimulationResultSchema(BaseModel):
    """Result of simulating one policy configuration."""

    policy_id: str
    policy_name: str
    total_requests: int
    allowed_requests: int
    blocked_requests: int
    block_rate: float
    avg_remaining: float


class SimulationComparisonSchema(BaseModel):
    """Side-by-side comparison of current vs proposed policy."""

    current: PolicySimulationResultSchema
    proposed: PolicySimulationResultSchema
    delta_blocked: int
    delta_block_rate: float
    recommendation: str


class SimulatePolicyRequest(BaseModel):
    """Request to simulate a policy against historical traffic."""

    policy_id: str
    quota: int = Field(ge=1, le=10_000_000)
    window_seconds: int = Field(ge=1, le=86_400)
    algorithm: str
    burst_capacity: Optional[int] = None
    cost: int = Field(default=1, ge=1, le=10_000)
    traffic: list[TrafficSampleSchema]
    risk_score_by_client: Optional[dict[str, float]] = None
    use_adaptive: bool = False


class ComparePoliciesRequest(BaseModel):
    """Request to compare current vs proposed policy."""

    current_policy_id: str
    proposed_policy_id: str
    proposed_quota: int = Field(ge=1, le=10_000_000)
    proposed_window_seconds: int = Field(ge=1, le=86_400)
    proposed_algorithm: str
    proposed_burst_capacity: Optional[int] = None
    proposed_cost: int = Field(default=1, ge=1, le=10_000)
    traffic: list[TrafficSampleSchema]
    risk_score_by_client: Optional[dict[str, float]] = None
    use_adaptive: bool = False


class AdaptiveStatusResponse(BaseModel):
    """Current adaptive rate-limiting status."""

    enabled: bool
    client_count: int
    config: AdaptiveConfigSchema
    multipliers: dict[str, float]
