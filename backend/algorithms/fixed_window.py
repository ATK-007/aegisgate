"""Fixed Window Counter rate-limiting algorithm."""

from __future__ import annotations

from typing import Optional

from backend.algorithms.base import AlgorithmType, BaseRateLimitAlgorithm
from backend.storage.base import StoreOutcome


class FixedWindowAlgorithm(BaseRateLimitAlgorithm):
    """Fixed time-window counter algorithm.

    Time Complexity: O(1) per request (single window bucket lookup and increment).
    Space Complexity: O(1) per active client-policy key.
    Trade-off: Minimal memory overhead, but permits up to 2x quota across a window boundary.
    """

    algorithm_type = AlgorithmType.FIXED_WINDOW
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
        return await self._store.evaluate_fixed_window(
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
        await self._store.refund_fixed_window(
            key=key,
            window_seconds=window_seconds,
            cost=cost,
            now=now,
        )
