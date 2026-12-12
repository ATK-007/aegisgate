"""Sliding Window Log rate-limiting algorithm."""

from __future__ import annotations

from typing import Optional

from backend.algorithms.base import AlgorithmType, BaseRateLimitAlgorithm
from backend.storage.base import StoreOutcome


class SlidingWindowAlgorithm(BaseRateLimitAlgorithm):
    """Exact sliding window log algorithm with weighted request cost support.

    Time Complexity: O(m) amortized O(1) in memory and O(m + log K) in Redis sorted sets,
    where m is expired entries evicted and K <= quota is active entries in the window.
    Space Complexity: O(K) per active client-policy key, bounded by quota.
    Trade-off: Eliminates fixed-window boundary bursts at the cost of storing timestamps.
    """

    algorithm_type = AlgorithmType.SLIDING_WINDOW
    time_complexity = "O(m) amortized O(1) memory; O(m + log K) Redis"
    space_complexity = "O(K) where K <= quota"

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
        return await self._store.evaluate_sliding_window(
            key=key,
            quota=quota,
            window_seconds=window_seconds,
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
        await self._store.refund_sliding_window(key=key, receipt_id=receipt_id)
