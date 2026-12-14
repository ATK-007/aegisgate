"""Adaptive rate limiting, shadow mode, and policy simulation routes.

Endpoints:
  GET    /api/v1/adaptive/config           - Get adaptive limiter config
  POST   /api/v1/adaptive/config           - Update adaptive limiter config
  GET    /api/v1/adaptive/multiplier/{cid} - Get client adaptive multiplier
  GET    /api/v1/adaptive/status           - Get adaptive status
  POST   /api/v1/policies/{id}/shadow-mode - Toggle shadow mode on a policy
  POST   /api/v1/simulator/run             - Simulate a policy against traffic
  POST   /api/v1/simulator/compare         - Compare current vs proposed policy
"""

from __future__ import annotations

from typing import Any, Optional, cast
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Path, Request, status

from backend.middleware.exceptions import AppError
from backend.policies.auth_dependencies import get_current_user
from backend.policies.models import AlgorithmType, PolicyScope, RateLimitPolicy
from backend.policies.policy_simulator import (
    PolicySimulator,
    SimulatedTrafficSample,
)
from backend.policies.shadow_mode import ShadowModeWrapper
from backend.schemas.adaptive import (
    AdaptiveConfigSchema,
    AdaptiveStatusResponse,
    ComparePoliciesRequest,
    ShadowModeToggle,
    SimulatePolicyRequest,
)
from backend.security.adaptive_limiter import AdaptiveConfig, AdaptiveLimiter

router = APIRouter(tags=["Adaptive Rate Limiting & Simulation"])


def _get_adaptive_limiter(request: Request) -> AdaptiveLimiter:
    limiter = cast(
        Optional[AdaptiveLimiter],
        getattr(request.app.state, "adaptive_limiter", None),
    )
    if limiter is None:
        raise AppError(
            code="ADAPTIVE_NOT_CONFIGURED",
            message="Adaptive rate limiting is not configured.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    return limiter


def _get_shadow_wrapper(request: Request) -> ShadowModeWrapper:
    wrapper = cast(
        Optional[ShadowModeWrapper],
        getattr(request.app.state, "shadow_wrapper", None),
    )
    if wrapper is None:
        raise AppError(
            code="SHADOW_NOT_CONFIGURED",
            message="Shadow mode is not configured.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    return wrapper


def _get_policy_simulator(request: Request) -> PolicySimulator:
    sim = cast(
        Optional[PolicySimulator],
        getattr(request.app.state, "policy_simulator", None),
    )
    if sim is None:
        raise AppError(
            code="SIMULATOR_NOT_CONFIGURED",
            message="Policy simulator is not configured.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    return sim


@router.get(
    "/adaptive/config",
    summary="Get adaptive rate-limiting configuration",
)
async def get_adaptive_config(
    request: Request,
    current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Return the current adaptive limiter configuration."""
    limiter = _get_adaptive_limiter(request)
    cfg = limiter._config  # noqa: SLF001
    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": AdaptiveConfigSchema(
            enabled=cfg.enabled,
            min_multiplier=cfg.min_multiplier,
            max_multiplier=cfg.max_multiplier,
            risk_threshold_low=cfg.risk_threshold_low,
            risk_threshold_high=cfg.risk_threshold_high,
            cooldown_seconds=cfg.cooldown_seconds,
            damping_factor=cfg.damping_factor,
            risk_decay_factor=cfg.risk_decay_factor,
        ).model_dump(mode="json"),
    }


@router.post(
    "/adaptive/config",
    summary="Update adaptive rate-limiting configuration",
)
async def update_adaptive_config(
    request: Request,
    config: AdaptiveConfigSchema = Body(...),
    current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Update the adaptive limiter configuration."""
    limiter = _get_adaptive_limiter(request)
    limiter._config = AdaptiveConfig(  # noqa: SLF001
        enabled=config.enabled,
        min_multiplier=config.min_multiplier,
        max_multiplier=config.max_multiplier,
        risk_threshold_low=config.risk_threshold_low,
        risk_threshold_high=config.risk_threshold_high,
        cooldown_seconds=config.cooldown_seconds,
        damping_factor=config.damping_factor,
        risk_decay_factor=config.risk_decay_factor,
    )
    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {"updated": True},
    }


@router.get(
    "/adaptive/multiplier/{client_id}",
    summary="Get a client's adaptive multiplier",
)
async def get_client_multiplier(
    request: Request,
    client_id: str = Path(..., description="Client identifier hash"),
    current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Return the client's current adaptive multiplier and state."""
    limiter = _get_adaptive_limiter(request)
    multiplier, last_adjusted = limiter.get_client_state(client_id)
    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "client_id": client_id,
            "multiplier": multiplier,
            "last_adjusted_at": last_adjusted,
        },
    }


@router.get(
    "/adaptive/status",
    summary="Get adaptive rate-limiting status overview",
)
async def get_adaptive_status(
    request: Request,
    current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Return aggregate adaptive rate-limiting status."""
    limiter = _get_adaptive_limiter(request)
    cfg = limiter._config  # noqa: SLF001
    multipliers = {
        cid: m for cid, (m, _) in limiter._client_state.items()  # noqa: SLF001
    }
    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": AdaptiveStatusResponse(
            enabled=cfg.enabled,
            client_count=len(multipliers),
            config=AdaptiveConfigSchema(
                enabled=cfg.enabled,
                min_multiplier=cfg.min_multiplier,
                max_multiplier=cfg.max_multiplier,
                risk_threshold_low=cfg.risk_threshold_low,
                risk_threshold_high=cfg.risk_threshold_high,
                cooldown_seconds=cfg.cooldown_seconds,
                damping_factor=cfg.damping_factor,
                risk_decay_factor=cfg.risk_decay_factor,
            ),
            multipliers=multipliers,
        ).model_dump(mode="json"),
    }


@router.post(
    "/policies/{policy_id}/shadow-mode",
    summary="Toggle shadow mode on a rate-limit policy",
)
async def toggle_shadow_mode(
    request: Request,
    policy_id: UUID = Path(..., description="Policy ID"),
    payload: ShadowModeToggle = Body(...),
    current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Enable or disable shadow mode for a policy.

    In shadow mode, the policy is evaluated but not enforced — simulated
    decisions are logged but requests are never blocked by that policy.
    """
    # TODO: Persist shadow_mode toggle to the database via RateLimitPolicyRepository.
    # For now, update the in-memory registry.
    registry = getattr(request.app.state, "policy_registry", None)
    if registry is None:
        raise AppError(
            code="REGISTRY_NOT_CONFIGURED",
            message="Policy registry is not configured.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    policy = None
    for p in registry.list_policies():
        if p.id == str(policy_id):
            policy = p
            break
    if policy is None:
        raise AppError(
            code="POLICY_NOT_FOUND",
            message=f"Policy '{policy_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    # Update the policy in the registry (create a new instance with changed shadow_mode)
    updated = RateLimitPolicy(
        id=policy.id,
        name=policy.name,
        scope=policy.scope,
        scope_target=policy.scope_target,
        algorithm=policy.algorithm,
        quota=policy.quota,
        window_seconds=policy.window_seconds,
        burst_capacity=policy.burst_capacity,
        refill_rate=policy.refill_rate,
        priority=policy.priority,
        shadow_mode=payload.shadow_mode,
        cost=policy.cost,
        enabled=policy.enabled,
    )
    registry.unregister(str(policy_id))
    registry.register(updated)

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "policy_id": str(policy_id),
            "shadow_mode": payload.shadow_mode,
            "updated": True,
        },
    }


@router.post(
    "/simulator/run",
    summary="Simulate a policy against historical traffic",
)
async def run_simulator(
    request: Request,
    payload: SimulatePolicyRequest = Body(...),
    current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Run a policy simulation and return allowed/blocked impact preview."""
    sim = _get_policy_simulator(request)

    # Build the policy from the request

    try:
        algorithm = AlgorithmType(payload.algorithm)
    except ValueError as err:
        raise AppError(
            code="INVALID_ALGORITHM",
            message=f"Unknown algorithm: {payload.algorithm}",
            status_code=status.HTTP_400_BAD_REQUEST,
        ) from err

    policy = RateLimitPolicy(
        id=payload.policy_id,
        name=f"sim-{payload.policy_id}",
        scope=PolicyScope.ENDPOINT,
        scope_target="*",
        algorithm=algorithm,
        quota=payload.quota,
        window_seconds=payload.window_seconds,
        burst_capacity=payload.burst_capacity,
        cost=payload.cost,
        shadow_mode=True,  # simulation never enforces
    )

    traffic = [
        SimulatedTrafficSample(
            client_id=s.client_id,
            path=s.path,
            method=s.method,
            timestamp=s.timestamp,
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            api_key_id=s.api_key_id,
            is_sensitive=s.is_sensitive,
        )
        for s in payload.traffic
    ]

    risk_by_client = payload.risk_score_by_client or {}

    result = await sim.simulate_policy(
        policy,
        traffic,
        risk_score_by_client=risk_by_client if payload.use_adaptive else None,
    )

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "policy_id": result.policy_id,
            "policy_name": result.policy_name,
            "total_requests": result.total_requests,
            "allowed_requests": result.allowed_requests,
            "blocked_requests": result.blocked_requests,
            "block_rate": result.block_rate,
            "avg_remaining": result.avg_remaining,
        },
    }


@router.post(
    "/simulator/compare",
    summary="Compare current vs proposed policy impact",
)
async def compare_policies(
    request: Request,
    payload: ComparePoliciesRequest = Body(...),
    current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Compare current and proposed policies side by side."""
    sim = _get_policy_simulator(request)

    registry = getattr(request.app.state, "policy_registry", None)
    if registry is None:
        raise AppError(
            code="REGISTRY_NOT_CONFIGURED",
            message="Policy registry is not configured.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    # Find current policy
    current_policy = None
    for p in registry.list_policies():
        if p.id == payload.current_policy_id:
            current_policy = p
            break
    if current_policy is None:
        raise AppError(
            code="POLICY_NOT_FOUND",
            message=f"Current policy '{payload.current_policy_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    try:
        proposed_algorithm = AlgorithmType(payload.proposed_algorithm)
    except ValueError as err:
        raise AppError(
            code="INVALID_ALGORITHM",
            message=f"Unknown algorithm: {payload.proposed_algorithm}",
            status_code=status.HTTP_400_BAD_REQUEST,
        ) from err

    proposed_policy = RateLimitPolicy(
        id=payload.proposed_policy_id,
        name=f"proposed-{payload.proposed_policy_id}",
        scope=PolicyScope.ENDPOINT,
        scope_target="*",
        algorithm=proposed_algorithm,
        quota=payload.proposed_quota,
        window_seconds=payload.proposed_window_seconds,
        burst_capacity=payload.proposed_burst_capacity,
        cost=payload.proposed_cost,
        shadow_mode=True,
    )

    traffic = [
        SimulatedTrafficSample(
            client_id=s.client_id,
            path=s.path,
            method=s.method,
            timestamp=s.timestamp,
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            api_key_id=s.api_key_id,
            is_sensitive=s.is_sensitive,
        )
        for s in payload.traffic
    ]

    risk_by_client = payload.risk_score_by_client or {}

    comparison = await sim.compare_policies(
        current_policy,
        proposed_policy,
        traffic,
        risk_score_by_client=risk_by_client if payload.use_adaptive else None,
    )

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "current": {
                "policy_id": comparison.current.policy_id,
                "total_requests": comparison.current.total_requests,
                "allowed_requests": comparison.current.allowed_requests,
                "blocked_requests": comparison.current.blocked_requests,
                "block_rate": comparison.current.block_rate,
                "avg_remaining": comparison.current.avg_remaining,
            },
            "proposed": {
                "policy_id": comparison.proposed.policy_id,
                "total_requests": comparison.proposed.total_requests,
                "allowed_requests": comparison.proposed.allowed_requests,
                "blocked_requests": comparison.proposed.blocked_requests,
                "block_rate": comparison.proposed.block_rate,
                "avg_remaining": comparison.proposed.avg_remaining,
            },
            "delta_blocked": comparison.delta_blocked,
            "delta_block_rate": comparison.delta_block_rate,
            "recommendation": comparison.recommendation,
        },
    }
