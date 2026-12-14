"""Policy simulator: previews the impact of proposed rate-limit changes.

The PolicySimulator replays a sample of historical traffic through candidate
policies (with or without adaptive multipliers) to estimate how many requests
would be allowed or blocked under each configuration. This lets operators
compare "before" and "after" before deploying a policy change.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from backend.algorithms.base import RateLimitDecision
from backend.algorithms.engine import RateLimiterEngine
from backend.policies.models import RateLimitPolicy, RateLimitSubject
from backend.security.adaptive_limiter import AdaptiveLimiter
from backend.storage.base import RateLimitStore


@dataclass
class SimulatedTrafficSample:
    """A single historical request to replay through the simulator."""

    client_id: str
    path: str
    method: str = "GET"
    timestamp: float = 0.0
    tenant_id: str = "default"
    user_id: Optional[str] = None
    api_key_id: Optional[str] = None
    is_sensitive: bool = False


@dataclass
class PolicySimulationResult:
    """Result of simulating one policy configuration."""

    policy_id: str
    policy_name: str
    total_requests: int
    allowed_requests: int
    blocked_requests: int
    block_rate: float          # blocked / total
    avg_remaining: float       # average remaining quota at decision time
    decisions: list[RateLimitDecision] = field(default_factory=list)


@dataclass
class SimulationComparison:
    """Side-by-side comparison of current vs proposed policy."""

    current: PolicySimulationResult
    proposed: PolicySimulationResult
    delta_blocked: int         # proposed_blocked - current_blocked
    delta_block_rate: float    # proposed_rate - current_rate
    recommendation: str        # "deploy", "caution", or "abort"


class PolicySimulator:
    """Simulates policy changes against historical traffic samples."""

    def __init__(
        self,
        engine: RateLimiterEngine,
        store: RateLimitStore,
        adaptive_limiter: Optional[AdaptiveLimiter] = None,
    ) -> None:
        self._engine = engine
        self._store = store
        self._adaptive = adaptive_limiter

    # ------------------------------------------------------------------
    # Single-policy simulation
    # ------------------------------------------------------------------
    async def simulate_policy(
        self,
        policy: RateLimitPolicy,
        traffic: list[SimulatedTrafficSample],
        *,
        risk_score_by_client: Optional[dict[str, float]] = None,
        client_multipliers: Optional[dict[str, float]] = None,
        now: Optional[float] = None,
    ) -> PolicySimulationResult:
        """Replay ``traffic`` through a single policy and record decisions.

        Args:
            policy: The policy to simulate.
            traffic: Historical request samples to replay.
            risk_score_by_client: Optional per-client risk scores for
                adaptive multiplier computation.
            client_multipliers: Optional pre-computed per-client multipliers.
            now: Reference timestamp (defaults to time.time()).

        Returns:
            PolicySimulationResult with allowed/blocked counts and decisions.
        """
        now = now if now is not None else time.time()
        total = len(traffic)
        allowed = 0
        blocked = 0
        remaining_sum = 0.0
        decisions: list[RateLimitDecision] = []

        for sample in traffic:
            subject = RateLimitSubject(
                client_id=sample.client_id,
                path=sample.path,
                method=sample.method,
                tenant_id=sample.tenant_id,
                user_id=sample.user_id,
                api_key_id=sample.api_key_id,
                is_sensitive=sample.is_sensitive,
            )

            # Apply adaptive multiplier if risk scores are available
            effective_policy = policy
            if self._adaptive is not None and risk_score_by_client is not None:
                risk = risk_score_by_client.get(sample.client_id, 0.0)
                current_mult = (
                    client_multipliers.get(sample.client_id, 1.0)
                    if client_multipliers
                    else 1.0
                )
                result = self._adaptive.compute_multiplier(
                    risk_score=risk,
                    current_multiplier=current_mult,
                    now=now,
                )
                if result.changed:
                    effective_policy = self._adaptive.adjust_policy_quota(
                        policy, result.multiplier
                    )
                elif client_multipliers is not None:
                    effective_policy = self._adaptive.adjust_policy_quota(
                        policy, current_mult
                    )

            storage_key = effective_policy.build_storage_key(subject)

            algo = self._engine.get_algorithm(effective_policy.algorithm)
            outcome = await algo.evaluate(
                key=storage_key,
                quota=effective_policy.quota,
                window_seconds=effective_policy.window_seconds,
                cost=effective_policy.cost,
                now=sample.timestamp,
                consume=True,
                burst_capacity=effective_policy.burst_capacity,
                refill_rate=effective_policy.refill_rate,
                is_sensitive=subject.is_sensitive,
            )

            decision = RateLimitDecision(
                allowed=outcome.allowed,
                policy_id=effective_policy.id,
                policy_name=effective_policy.name,
                algorithm=effective_policy.algorithm,
                limit=outcome.limit,
                remaining=outcome.remaining,
                reset_after=outcome.reset_after,
                retry_after=outcome.retry_after,
                cost=effective_policy.cost,
                storage_key=storage_key,
                receipt_id=outcome.receipt_id,
                degraded=outcome.degraded,
            )
            decisions.append(decision)
            remaining_sum += outcome.remaining
            if outcome.allowed:
                allowed += 1
            else:
                blocked += 1

        block_rate = blocked / total if total > 0 else 0.0
        avg_remaining = remaining_sum / total if total > 0 else 0.0

        return PolicySimulationResult(
            policy_id=policy.id,
            policy_name=policy.name,
            total_requests=total,
            allowed_requests=allowed,
            blocked_requests=blocked,
            block_rate=round(block_rate, 4),
            avg_remaining=round(avg_remaining, 2),
            decisions=decisions,
        )

    # ------------------------------------------------------------------
    # Comparison: current vs proposed
    # ------------------------------------------------------------------
    async def compare_policies(
        self,
        current_policy: RateLimitPolicy,
        proposed_policy: RateLimitPolicy,
        traffic: list[SimulatedTrafficSample],
        *,
        risk_score_by_client: Optional[dict[str, float]] = None,
        client_multipliers: Optional[dict[str, float]] = None,
        now: Optional[float] = None,
    ) -> SimulationComparison:
        """Simulate current and proposed policies side by side.

        Returns a SimulationComparison with a recommendation:
        - ``deploy``: proposed blocks significantly fewer legitimate requests
        - ``caution``: modest change, review recommended
        - ``abort``: proposed blocks significantly more requests
        """
        now = now if now is not None else time.time()

        current = await self.simulate_policy(
            current_policy,
            traffic,
            risk_score_by_client=risk_score_by_client,
            client_multipliers=client_multipliers,
            now=now,
        )
        proposed = await self.simulate_policy(
            proposed_policy,
            traffic,
            risk_score_by_client=risk_score_by_client,
            client_multipliers=client_multipliers,
            now=now,
        )

        delta_blocked = proposed.blocked_requests - current.blocked_requests
        delta_rate = proposed.block_rate - current.block_rate

        if delta_rate < -0.05:
            recommendation = "deploy"  # proposed blocks 5%+ fewer requests
        elif delta_rate > 0.05:
            recommendation = "abort"   # proposed blocks 5%+ more requests
        else:
            recommendation = "caution"  # within 5%, review recommended

        return SimulationComparison(
            current=current,
            proposed=proposed,
            delta_blocked=delta_blocked,
            delta_block_rate=round(delta_rate, 4),
            recommendation=recommendation,
        )
