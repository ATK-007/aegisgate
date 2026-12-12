"""Storage abstraction and failure policies for AegisGate rate-limiting backends."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional


class FailurePolicy(str, Enum):
    """Behavior when distributed Redis storage is unavailable."""

    FAIL_OPEN = "fail_open"
    FAIL_CLOSED = "fail_closed"
    LOCAL_FALLBACK = "local_fallback"


class StorageUnavailableError(Exception):
    """Raised when rate-limit storage fails and policy requires fail-closed rejection."""

    def __init__(self, message: str, retry_after: int = 5) -> None:
        super().__init__(message)
        self.retry_after = retry_after


@dataclass(frozen=True)
class StoreOutcome:
    """Atomic evaluation outcome returned by a rate-limit storage backend."""

    allowed: bool
    limit: int
    remaining: int
    reset_after: float
    retry_after: float
    receipt_id: Optional[str] = None
    degraded: bool = False


class RateLimitStore(ABC):
    """Abstract storage backend supporting Redis, resilient fallback, and memory stores."""

    @abstractmethod
    async def evaluate_fixed_window(
        self,
        key: str,
        quota: int,
        window_seconds: int,
        cost: int,
        now: float,
        consume: bool = True,
        is_sensitive: bool = False,
    ) -> StoreOutcome:
        """Evaluate (and optionally consume) quota using a fixed time window."""

    @abstractmethod
    async def refund_fixed_window(
        self,
        key: str,
        window_seconds: int,
        cost: int,
        now: float,
    ) -> None:
        """Compensate a prior fixed-window consumption if a stacked policy rejects."""

    @abstractmethod
    async def evaluate_sliding_window(
        self,
        key: str,
        quota: int,
        window_seconds: int,
        cost: int,
        now: float,
        consume: bool = True,
        is_sensitive: bool = False,
    ) -> StoreOutcome:
        """Evaluate (and optionally consume) quota using a sliding timestamp log."""

    @abstractmethod
    async def refund_sliding_window(
        self,
        key: str,
        receipt_id: Optional[str],
    ) -> None:
        """Remove a specific sliding-window entry by receipt_id on stacked rollback."""

    @abstractmethod
    async def evaluate_token_bucket(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        now: float,
        consume: bool = True,
        is_sensitive: bool = False,
    ) -> StoreOutcome:
        """Evaluate (and optionally consume) tokens from a token bucket."""

    @abstractmethod
    async def refund_token_bucket(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        now: float,
    ) -> None:
        """Return tokens to a bucket if a stacked policy rejects concurrently."""

    @abstractmethod
    async def health_check(self) -> dict[str, Any]:
        """Return diagnostic health and capacity metrics for the storage backend."""

    @abstractmethod
    async def clear(self) -> None:
        """Reset all stored rate-limiting state (primarily for tests/isolation)."""
