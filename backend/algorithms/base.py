"""Base abstractions and decision types for AegisGate rate-limiting algorithms."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from backend.storage.base import RateLimitStore, StoreOutcome


class AlgorithmType(str, Enum):
    """Supported rate-limiting algorithms."""

    FIXED_WINDOW = "fixed_window"
    SLIDING_WINDOW = "sliding_window"
    TOKEN_BUCKET = "token_bucket"  # noqa: S105


@dataclass(frozen=True)
class RateLimitDecision:
    """Result of evaluating a single rate-limiting policy."""

    allowed: bool
    policy_id: str
    policy_name: str
    algorithm: AlgorithmType
    limit: int
    remaining: int
    reset_after: float
    retry_after: float
    cost: int
    storage_key: str
    receipt_id: Optional[str] = None
    degraded: bool = False


class BaseRateLimitAlgorithm(ABC):
    """Common interface for independent rate-limiting algorithm implementations.

    Consistent quota policy across all AegisGate algorithms:
    Rejected requests DO NOT consume quota, ensuring predictable Retry-After
    recovery and preventing sustained floods from permanently locking out clients.
    """

    algorithm_type: AlgorithmType
    time_complexity: str
    space_complexity: str

    def __init__(self, store: RateLimitStore) -> None:
        self._store = store

    @abstractmethod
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
        """Evaluate request against the algorithm and optionally consume quota."""

    @abstractmethod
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
        """Compensate prior quota consumption if a stacked policy fails."""
