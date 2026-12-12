"""Token Bucket rate-limiting algorithm."""

from __future__ import annotations

from typing import Optional

from backend.algorithms.base import AlgorithmType, BaseRateLimitAlgorithm
from backend.storage.base import StoreOutcome


class TokenBucketAlgorithm(BaseRateLimitAlgorithm):
    """Continuous-refill Token Bucket algorithm supporting configurable bursts.

    Time Complexity: O(1) per request (lazy token refill computed from elapsed time).
    Space Complexity: O(1) per active client-policy key (stores token float + timestamp).
    Trade-off: Smoothly enforces sustained refill rate while absorbing controlled bursts.
    """

    algorithm_type = AlgorithmType.TOKEN_BUCKET
    time_complexity = "O(1)"
    space_complexity = "O(1)"

    async def evaluate(
        self,
        key: str,
        quota: int,
        window_seconds: int,
        cost: int,
        now: float,
        consume: bool = True,
        burst_capacity: Optional[int] = None,
        refill_rate: Optional[float] = None,
        is_sensitive: bool = False,
    ) -> StoreOutcome:
        effective_capacity = burst_capacity if burst_capacity is not None else quota
        effective_rate = (
            refill_rate if refill_rate is not None else (quota / float(window_seconds))
        )
        return await self._store.evaluate_token_bucket(
            key=key,
            capacity=effective_capacity,
            refill_rate=effective_rate,
            cost=cost,
            now=now,
            consume=consume,
            is_sensitive=is_sensitive,
        )

    async def refund(
        self,
        key: str,
        window_seconds: int,
        cost: int,
        now: float,
        receipt_id: Optional[str] = None,
        burst_capacity: Optional[int] = None,
        refill_rate: Optional[float] = None,
        quota: Optional[int] = None,
    ) -> None:
        effective_capacity = burst_capacity if burst_capacity is not None else (quota or cost)
        effective_rate = (
            refill_rate
            if refill_rate is not None
            else ((quota or effective_capacity) / float(window_seconds))
        )
        await self._store.refund_token_bucket(
            key=key,
            capacity=effective_capacity,
            refill_rate=effective_rate,
            cost=cost,
            now=now,
        )
