"""Unified rate-limiting engine coordinating algorithms, stacked policies, and refunds."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from backend.algorithms.base import AlgorithmType, BaseRateLimitAlgorithm, RateLimitDecision
from backend.algorithms.fixed_window import FixedWindowAlgorithm
from backend.algorithms.sliding_window import SlidingWindowAlgorithm
from backend.algorithms.token_bucket import TokenBucketAlgorithm
from backend.policies.models import RateLimitPolicy, RateLimitSubject
from backend.storage.base import RateLimitStore


@dataclass
class EngineEvaluationResult:
    """Aggregate result of evaluating one or more stacked policies."""

    allowed: bool
    primary_decision: Optional[RateLimitDecision]
    decisions: list[RateLimitDecision] = field(default_factory=list)

    def to_headers(self) -> dict[str, str]:
        """Build standard RateLimit-* and Retry-After headers."""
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


class RateLimiterEngine:
    """Coordinates rate-limit algorithms with race-safe stacked policy evaluation."""

    def __init__(
        self,
        store: RateLimitStore,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._store = store
        self._clock = clock
        self._algorithms: dict[AlgorithmType, BaseRateLimitAlgorithm] = {
            AlgorithmType.FIXED_WINDOW: FixedWindowAlgorithm(store),
            AlgorithmType.SLIDING_WINDOW: SlidingWindowAlgorithm(store),
            AlgorithmType.TOKEN_BUCKET: TokenBucketAlgorithm(store),
        }

    @property
    def store(self) -> RateLimitStore:
        return self._store

    def get_algorithm(self, algorithm_type: AlgorithmType) -> BaseRateLimitAlgorithm:
        return self._algorithms[algorithm_type]

    async def evaluate_policies(
        self,
        policies: list[RateLimitPolicy],
        subject: RateLimitSubject,
        charged_keys: Optional[set[str]] = None,
        cost_override: Optional[int] = None,
        now: Optional[float] = None,
    ) -> EngineEvaluationResult:
        """Evaluate stacked policies atomically without partial or duplicate charging.

        Phase 1 performs a non-mutating check across all uncharged policies.
        Phase 2 commits quota for each policy; if a concurrent race rejects a later
        policy during commit, earlier policies committed in this call are refunded.
        """
        eval_now = self._clock() if now is None else now
        seen_keys = charged_keys if charged_keys is not None else set()

        candidates: list[tuple[RateLimitPolicy, str, int]] = []
        for policy in policies:
            if not policy.enabled:
                continue
            storage_key = policy.build_storage_key(subject)
            dedup_id = f"{policy.id}:{storage_key}"
            if dedup_id in seen_keys:
                continue
            effective_cost = cost_override if cost_override is not None else policy.cost
            candidates.append((policy, storage_key, effective_cost))

        if not candidates:
            return EngineEvaluationResult(allowed=True, primary_decision=None, decisions=[])

        # Phase 1: Dry-run check (no quota consumed)
        dry_decisions: list[RateLimitDecision] = []
        rejected_decisions: list[RateLimitDecision] = []
        for policy, storage_key, cost in candidates:
            algo = self._algorithms[policy.algorithm]
            outcome = await algo.evaluate(
                key=storage_key,
                quota=policy.quota,
                window_seconds=policy.window_seconds,
                cost=cost,
                now=eval_now,
                consume=False,
                burst_capacity=policy.burst_capacity,
                refill_rate=policy.refill_rate,
                is_sensitive=subject.is_sensitive,
            )
            decision = RateLimitDecision(
                allowed=outcome.allowed,
                policy_id=policy.id,
                policy_name=policy.name,
                algorithm=policy.algorithm,
                limit=outcome.limit,
                remaining=outcome.remaining,
                reset_after=outcome.reset_after,
                retry_after=outcome.retry_after,
                cost=cost,
                storage_key=storage_key,
                degraded=outcome.degraded,
            )
            dry_decisions.append(decision)
            if not outcome.allowed:
                rejected_decisions.append(decision)

        if rejected_decisions:
            primary = max(rejected_decisions, key=lambda d: (d.retry_after, -d.limit))
            return EngineEvaluationResult(
                allowed=False,
                primary_decision=primary,
                decisions=dry_decisions,
            )

        # Phase 2: Commit all candidates, rolling back if a concurrent race rejects mid-stack
        committed: list[tuple[RateLimitPolicy, RateLimitDecision]] = []
        for policy, storage_key, cost in candidates:
            algo = self._algorithms[policy.algorithm]
            outcome = await algo.evaluate(
                key=storage_key,
                quota=policy.quota,
                window_seconds=policy.window_seconds,
                cost=cost,
                now=eval_now,
                consume=True,
                burst_capacity=policy.burst_capacity,
                refill_rate=policy.refill_rate,
                is_sensitive=subject.is_sensitive,
            )
            decision = RateLimitDecision(
                allowed=outcome.allowed,
                policy_id=policy.id,
                policy_name=policy.name,
                algorithm=policy.algorithm,
                limit=outcome.limit,
                remaining=outcome.remaining,
                reset_after=outcome.reset_after,
                retry_after=outcome.retry_after,
                cost=cost,
                storage_key=storage_key,
                receipt_id=outcome.receipt_id,
                degraded=outcome.degraded,
            )
            if not outcome.allowed:
                await self._rollback_committed(committed, eval_now)
                return EngineEvaluationResult(
                    allowed=False,
                    primary_decision=decision,
                    decisions=[d for _, d in committed] + [decision],
                )
            committed.append((policy, decision))
            seen_keys.add(f"{policy.id}:{storage_key}")

        committed_decisions = [d for _, d in committed]
        primary = min(
            committed_decisions,
            key=lambda d: (d.remaining, d.limit, -d.reset_after),
        )
        return EngineEvaluationResult(
            allowed=True,
            primary_decision=primary,
            decisions=committed_decisions,
        )

    async def refund_decisions(
        self,
        policies_and_decisions: list[tuple[RateLimitPolicy, RateLimitDecision]],
        now: Optional[float] = None,
    ) -> None:
        """Refund previously committed decisions (used when downstream decorator/DI rejects)."""
        refund_now = self._clock() if now is None else now
        await self._rollback_committed(policies_and_decisions, refund_now)

    async def _rollback_committed(
        self,
        committed: list[tuple[RateLimitPolicy, RateLimitDecision]],
        now: float,
    ) -> None:
        for policy, decision in committed:
            algo = self._algorithms[policy.algorithm]
            await algo.refund(
                key=decision.storage_key,
                window_seconds=policy.window_seconds,
                cost=decision.cost,
                now=now,
                receipt_id=decision.receipt_id,
                burst_capacity=policy.burst_capacity,
                refill_rate=policy.refill_rate,
                quota=policy.quota,
            )
