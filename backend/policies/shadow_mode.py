"""Shadow mode policy enforcement wrapper.

When a rate-limit policy has ``shadow_mode=True``, AegisGate evaluates the
policy (dry-run, no quota consumed) and logs the simulated decision, but does
NOT enforce it — the request is allowed through regardless. This lets operators
test the impact of a new policy before enabling it for real.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Optional

from backend.algorithms.base import RateLimitDecision
from backend.algorithms.engine import EngineEvaluationResult, RateLimiterEngine
from backend.policies.models import RateLimitPolicy, RateLimitSubject
from backend.storage.base import RateLimitStore


@dataclass
class ShadowDecision:
    """Result of evaluating a shadow-mode policy."""

    policy_id: str
    policy_name: str
    would_be_allowed: bool
    limit: int
    remaining: int
    retry_after: float
    algorithm: str


@dataclass
class ShadowEvaluationResult:
    """Aggregate result of evaluating policies with shadow mode support."""

    allowed: bool
    primary_decision: Optional[RateLimitDecision]
    decisions: list[RateLimitDecision] = field(default_factory=list)
    shadow_decisions: list[ShadowDecision] = field(default_factory=list)
    shadow_policies_applied: list[str] = field(default_factory=list)

    def to_headers(self) -> dict[str, str]:
        """Build standard RateLimit-* headers from the primary decision."""
        if self.primary_decision is None:
            return {}
        d = self.primary_decision
        headers = {
            "RateLimit-Limit": str(d.limit),
            "RateLimit-Remaining": str(max(0, d.remaining)),
            "RateLimit-Reset": str(max(0, int(math.ceil(d.reset_after)))),
            "X-AegisGate-Policy": d.policy_id,
        }
        if not self.allowed:
            headers["Retry-After"] = str(max(1, int(math.ceil(d.retry_after))))
        if d.degraded:
            headers["X-AegisGate-Storage-Mode"] = "degraded"
        return headers


class ShadowModeWrapper:
    """Wraps RateLimiterEngine to support shadow_mode policies.

    Shadow-mode policies are evaluated with consume=False (no quota consumed)
    and their decisions are recorded but never used to reject a request.
    Non-shadow policies are evaluated and enforced normally.
    """

    def __init__(
        self,
        engine: RateLimiterEngine,
        store: RateLimitStore,
    ) -> None:
        self._engine = engine
        self._store = store

    async def evaluate_policies(
        self,
        policies: list[RateLimitPolicy],
        subject: RateLimitSubject,
        charged_keys: Optional[set[str]] = None,
        cost_override: Optional[int] = None,
        now: Optional[float] = None,
    ) -> ShadowEvaluationResult:
        """Evaluate policies, enforcing non-shadow and simulating shadow policies.

        Returns a ShadowEvaluationResult containing both the enforcement result
        (for non-shadow policies) and the simulated shadow decisions.
        """
        now = now if now is not None else time.time()
        shadow_policies = [p for p in policies if p.shadow_mode]
        active_policies = [p for p in policies if not p.shadow_mode]

        # Evaluate shadow policies first (dry-run only, no enforcement)
        shadow_decisions: list[ShadowDecision] = []
        for policy in shadow_policies:
            storage_key = policy.build_storage_key(subject)
            effective_cost = cost_override if cost_override is not None else policy.cost
            algo = self._engine.get_algorithm(policy.algorithm)
            outcome = await algo.evaluate(
                key=storage_key,
                quota=policy.quota,
                window_seconds=policy.window_seconds,
                cost=effective_cost,
                now=now,
                consume=False,  # never consume quota in shadow mode
                burst_capacity=policy.burst_capacity,
                refill_rate=policy.refill_rate,
                is_sensitive=subject.is_sensitive,
            )
            shadow_decisions.append(
                ShadowDecision(
                    policy_id=policy.id,
                    policy_name=policy.name,
                    would_be_allowed=outcome.allowed,
                    limit=outcome.limit,
                    remaining=outcome.remaining,
                    retry_after=outcome.retry_after,
                    algorithm=policy.algorithm.value,
                )
            )

        # Evaluate active (non-shadow) policies normally through the engine
        if active_policies:
            engine_result = await self._engine.evaluate_policies(
                policies=active_policies,
                subject=subject,
                charged_keys=charged_keys,
                cost_override=cost_override,
                now=now,
            )
        else:
            engine_result = EngineEvaluationResult(
                allowed=True,
                primary_decision=None,
                decisions=[],
            )

        return ShadowEvaluationResult(
            allowed=engine_result.allowed,
            primary_decision=engine_result.primary_decision,
            decisions=engine_result.decisions,
            shadow_decisions=shadow_decisions,
            shadow_policies_applied=[p.id for p in shadow_policies],
        )
