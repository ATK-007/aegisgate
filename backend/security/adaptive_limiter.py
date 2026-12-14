"""Adaptive rate-limiting: risk-driven quota multipliers with cooldown and damping.

The AdaptiveLimiter adjusts per-client quota based on their current risk score
(from Step 8 threat detection). Higher risk tightens quotas (multiplier < 1.0),
while low risk relaxes them (multiplier > 1.0, up to a cap).

Oscillation damping prevents the multiplier from swinging wildly on every
request; a cooldown period limits how frequently the multiplier can change.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from backend.policies.models import RateLimitPolicy


@dataclass
class AdaptiveConfig:
    """Configuration for adaptive rate limiting."""

    enabled: bool = True
    min_multiplier: float = 0.1   # tightest possible quota (10% of normal)
    max_multiplier: float = 2.0   # most relaxed quota (200% of normal)
    risk_threshold_low: float = 25.0   # below this: relax quotas
    risk_threshold_high: float = 75.0  # above this: tighten quotas
    cooldown_seconds: float = 300.0    # min seconds between multiplier changes
    damping_factor: float = 0.5        # how aggressively to move toward target (0-1)
    risk_decay_factor: float = 0.9     # per-cooldown-period decay toward 1.0


@dataclass
class AdaptiveMultiplierResult:
    """Result of computing an adaptive multiplier."""

    multiplier: float         # final clamped multiplier (min_multiplier..max_multiplier)
    target_multiplier: float  # ideal multiplier before damping/cooldown
    risk_score: float         # input risk score (0-100)
    changed: bool             # whether the multiplier actually changed
    reason: str               # human-readable explanation


class AdaptiveLimiter:
    """Computes risk-driven adaptive quota multipliers with cooldown and damping."""

    def __init__(self, config: Optional[AdaptiveConfig] = None) -> None:
        self._config = config or AdaptiveConfig()
        # Persisted per-client state: client_id -> (multiplier, last_adjusted_at)
        self._client_state: dict[str, tuple[float, float]] = {}

    # ------------------------------------------------------------------
    # Core multiplier computation
    # ------------------------------------------------------------------
    def compute_multiplier(
        self,
        *,
        risk_score: float,
        current_multiplier: float = 1.0,
        last_adjusted_at: Optional[float] = None,
        now: Optional[float] = None,
    ) -> AdaptiveMultiplierResult:
        """Compute the adaptive multiplier for a client given their risk score.

        Args:
            risk_score: Client's current risk score (0-100).
            current_multiplier: The client's current adaptive multiplier.
            last_adjusted_at: Timestamp of last multiplier adjustment.
            now: Current monotonic timestamp (defaults to time.time()).

        Returns:
            AdaptiveMultiplierResult with the final clamped multiplier.
        """
        now = now if now is not None else time.time()
        cfg = self._config

        if not cfg.enabled:
            return AdaptiveMultiplierResult(
                multiplier=1.0,
                target_multiplier=1.0,
                risk_score=risk_score,
                changed=False,
                reason="adaptive_limiting_disabled",
            )

        # Step 1: compute target multiplier from risk score
        # risk 0 -> multiplier max (relax), risk 100 -> multiplier min (tighten)
        if risk_score <= cfg.risk_threshold_low:
            # Below low threshold: gradually relax toward max_multiplier
            t = risk_score / cfg.risk_threshold_low
            target = cfg.max_multiplier - (cfg.max_multiplier - 1.0) * t
        elif risk_score >= cfg.risk_threshold_high:
            # Above high threshold: tighten toward min_multiplier
            t = (risk_score - cfg.risk_threshold_high) / (100.0 - cfg.risk_threshold_high)
            target = 1.0 - (1.0 - cfg.min_multiplier) * t
        else:
            # Between thresholds: linear interpolation between 1.0 at both edges,
            # dipping slightly in the middle based on proximity to high threshold
            t = (risk_score - cfg.risk_threshold_low) / (
                cfg.risk_threshold_high - cfg.risk_threshold_low
            )
            target = 1.0 - 0.2 * t  # max 20% reduction in the middle zone

        target = max(cfg.min_multiplier, min(cfg.max_multiplier, target))

        # Step 2: apply cooldown - if adjusted recently, keep current multiplier
        if last_adjusted_at is not None and (now - last_adjusted_at) < cfg.cooldown_seconds:
            # Still decay toward target slowly during cooldown
            decay = cfg.risk_decay_factor ** ((now - last_adjusted_at) / cfg.cooldown_seconds)
            new_multiplier = current_multiplier + (target - current_multiplier) * (1.0 - decay)
        else:
            # Step 3: apply damping - move partway toward target
            new_multiplier = current_multiplier + (target - current_multiplier) * cfg.damping_factor

        # Step 4: clamp
        new_multiplier = max(cfg.min_multiplier, min(cfg.max_multiplier, new_multiplier))

        changed = abs(new_multiplier - current_multiplier) > 1e-6
        reason = self._adjust_reason(risk_score, target, new_multiplier, current_multiplier)

        return AdaptiveMultiplierResult(
            multiplier=round(new_multiplier, 4),
            target_multiplier=round(target, 4),
            risk_score=risk_score,
            changed=changed,
            reason=reason,
        )

    def adjust_policy_quota(
        self, policy: RateLimitPolicy, multiplier: float
    ) -> RateLimitPolicy:
        """Return a copy of ``policy`` with quota scaled by ``multiplier``.

        The original policy is not mutated (Pydantic models are used by the
        registry and should remain stable for other callers).
        """
        adjusted_quota = max(1, int(policy.quota * multiplier))
        adjusted_burst = None
        if policy.burst_capacity is not None:
            adjusted_burst = max(1, int(policy.burst_capacity * multiplier))

        return RateLimitPolicy(
            id=policy.id,
            name=policy.name,
            scope=policy.scope,
            scope_target=policy.scope_target,
            algorithm=policy.algorithm,
            quota=adjusted_quota,
            window_seconds=policy.window_seconds,
            burst_capacity=adjusted_burst,
            refill_rate=policy.refill_rate,
            priority=policy.priority,
            shadow_mode=policy.shadow_mode,
            enabled=policy.enabled,
            cost=policy.cost,
        )

    def get_client_state(
        self, client_id: str
    ) -> tuple[float, Optional[float]]:
        """Return (current_multiplier, last_adjusted_at) for a client."""
        state = self._client_state.get(client_id)
        if state is None:
            return 1.0, None
        return state

    def set_client_state(
        self, client_id: str, multiplier: float, last_adjusted_at: float
    ) -> None:
        """Persist the client's adaptive multiplier state."""
        self._client_state[client_id] = (multiplier, last_adjusted_at)

    @staticmethod
    def _adjust_reason(
        risk_score: float, target: float, new: float, current: float
    ) -> str:
        """Build a human-readable reason for the multiplier adjustment."""
        if risk_score <= 25:
            direction = "relaxed" if new > current else "maintained"
        elif risk_score >= 75:
            direction = "tightened" if new < current else "maintained"
        else:
            direction = "adjusted"
        return (
            f"risk_score={risk_score:.0f} target={target:.2f} "
            f"{direction} {current:.2f}->{new:.2f}"
        )
