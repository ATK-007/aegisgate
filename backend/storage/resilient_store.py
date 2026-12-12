"""Resilient rate-limit store with circuit breaker, failure policies, and memory fallback."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Awaitable
from enum import Enum
from typing import Any, Callable, Optional

from backend.storage.base import (
    FailurePolicy,
    RateLimitStore,
    StorageUnavailableError,
    StoreOutcome,
)
from backend.storage.memory_store import MemoryRateLimitStore

logger = logging.getLogger(__name__)


class CircuitState(str, Enum):
    """Circuit breaker states protecting Redis operations."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Thread-safe circuit breaker for Redis fault tolerance and automatic recovery."""

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1.")
        if recovery_seconds <= 0:
            raise ValueError("recovery_seconds must be > 0.")
        self._failure_threshold = failure_threshold
        self._recovery_seconds = recovery_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: Optional[float] = None
        self._trip_count = 0

    @property
    def state(self) -> CircuitState:
        with self._lock:
            if self._state == CircuitState.OPEN and self._opened_at is not None:
                if (self._clock() - self._opened_at) >= self._recovery_seconds:
                    self._state = CircuitState.HALF_OPEN
            return self._state

    def allow_primary_attempt(self) -> bool:
        return self.state in {CircuitState.CLOSED, CircuitState.HALF_OPEN}

    def record_success(self) -> None:
        with self._lock:
            if self._state != CircuitState.CLOSED:
                logger.info("Redis circuit breaker recovered and closed")
            self._state = CircuitState.CLOSED
            self._consecutive_failures = 0
            self._opened_at = None

    def record_failure(self, exc: Exception) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if (
                self._state == CircuitState.HALF_OPEN
                or self._consecutive_failures >= self._failure_threshold
            ):
                if self._state != CircuitState.OPEN:
                    self._trip_count += 1
                    logger.error(
                        "Redis circuit breaker opened",
                        extra={
                            "error_type": type(exc).__name__,
                            "consecutive_failures": self._consecutive_failures,
                            "recovery_seconds": self._recovery_seconds,
                        },
                    )
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            current_state = self.state
            return {
                "state": current_state.value,
                "consecutive_failures": self._consecutive_failures,
                "failure_threshold": self._failure_threshold,
                "recovery_seconds": self._recovery_seconds,
                "trip_count": self._trip_count,
            }


class ResilientRateLimitStore(RateLimitStore):
    """Wraps primary Redis store with circuit breaker and configurable fallback policies."""

    def __init__(
        self,
        primary: RateLimitStore,
        fallback: Optional[MemoryRateLimitStore] = None,
        circuit_breaker: Optional[CircuitBreaker] = None,
        default_policy: FailurePolicy = FailurePolicy.LOCAL_FALLBACK,
        sensitive_policy: FailurePolicy = FailurePolicy.FAIL_CLOSED,
    ) -> None:
        self._primary = primary
        self._fallback = fallback or MemoryRateLimitStore()
        self._breaker = circuit_breaker or CircuitBreaker()
        self._default_policy = default_policy
        self._sensitive_policy = sensitive_policy
        self._fallback_activations = 0
        self._fail_open_count = 0
        self._fail_closed_count = 0

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._breaker

    @property
    def fallback_store(self) -> MemoryRateLimitStore:
        return self._fallback

    def _select_policy(self, is_sensitive: bool) -> FailurePolicy:
        return self._sensitive_policy if is_sensitive else self._default_policy

    async def _execute_with_resilience(
        self,
        primary_fn: Callable[[], Awaitable[StoreOutcome]],
        fallback_fn: Callable[[], Awaitable[StoreOutcome]],
        limit_hint: int,
        is_sensitive: bool,
    ) -> StoreOutcome:
        if self._breaker.allow_primary_attempt():
            try:
                outcome = await primary_fn()
                self._breaker.record_success()
                return outcome
            except Exception as exc:
                self._breaker.record_failure(exc)
                logger.warning(
                    "Primary Redis rate-limit operation failed; applying failure policy",
                    extra={
                        "error_type": type(exc).__name__,
                        "is_sensitive": is_sensitive,
                        "circuit_state": self._breaker.state.value,
                    },
                )

        policy = self._select_policy(is_sensitive)
        if policy == FailurePolicy.FAIL_CLOSED:
            self._fail_closed_count += 1
            raise StorageUnavailableError(
                "Distributed rate-limit storage unavailable and endpoint enforces fail_closed.",
                retry_after=max(1, int(self._breaker.stats()["recovery_seconds"])),
            )
        if policy == FailurePolicy.FAIL_OPEN:
            self._fail_open_count += 1
            return StoreOutcome(
                allowed=True,
                limit=limit_hint,
                remaining=limit_hint,
                reset_after=0.0,
                retry_after=0.0,
                degraded=True,
            )

        # LOCAL_FALLBACK
        self._fallback_activations += 1
        outcome = await fallback_fn()
        return StoreOutcome(
            allowed=outcome.allowed,
            limit=outcome.limit,
            remaining=outcome.remaining,
            reset_after=outcome.reset_after,
            retry_after=outcome.retry_after,
            receipt_id=outcome.receipt_id,
            degraded=True,
        )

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
        return await self._execute_with_resilience(
            primary_fn=lambda: self._primary.evaluate_fixed_window(
                key, quota, window_seconds, cost, now, consume, is_sensitive
            ),
            fallback_fn=lambda: self._fallback.evaluate_fixed_window(
                key, quota, window_seconds, cost, now, consume, is_sensitive
            ),
            limit_hint=quota,
            is_sensitive=is_sensitive,
        )

    async def refund_fixed_window(
        self,
        key: str,
        window_seconds: int,
        cost: int,
        now: float,
    ) -> None:
        if self._breaker.allow_primary_attempt():
            try:
                await self._primary.refund_fixed_window(key, window_seconds, cost, now)
                return
            except Exception as exc:
                self._breaker.record_failure(exc)
        await self._fallback.refund_fixed_window(key, window_seconds, cost, now)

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
        return await self._execute_with_resilience(
            primary_fn=lambda: self._primary.evaluate_sliding_window(
                key, quota, window_seconds, cost, now, consume, is_sensitive
            ),
            fallback_fn=lambda: self._fallback.evaluate_sliding_window(
                key, quota, window_seconds, cost, now, consume, is_sensitive
            ),
            limit_hint=quota,
            is_sensitive=is_sensitive,
        )

    async def refund_sliding_window(
        self,
        key: str,
        receipt_id: Optional[str],
    ) -> None:
        if self._breaker.allow_primary_attempt():
            try:
                await self._primary.refund_sliding_window(key, receipt_id)
                return
            except Exception as exc:
                self._breaker.record_failure(exc)
        await self._fallback.refund_sliding_window(key, receipt_id)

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
        return await self._execute_with_resilience(
            primary_fn=lambda: self._primary.evaluate_token_bucket(
                key, capacity, refill_rate, cost, now, consume, is_sensitive
            ),
            fallback_fn=lambda: self._fallback.evaluate_token_bucket(
                key, capacity, refill_rate, cost, now, consume, is_sensitive
            ),
            limit_hint=capacity,
            is_sensitive=is_sensitive,
        )

    async def refund_token_bucket(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        now: float,
    ) -> None:
        if self._breaker.allow_primary_attempt():
            try:
                await self._primary.refund_token_bucket(key, capacity, refill_rate, cost, now)
                return
            except Exception as exc:
                self._breaker.record_failure(exc)
        await self._fallback.refund_token_bucket(key, capacity, refill_rate, cost, now)

    async def health_check(self) -> dict[str, Any]:
        primary_health = await self._primary.health_check()
        if primary_health.get("status") == "healthy":
            if self._breaker.state == CircuitState.HALF_OPEN:
                self._breaker.record_success()
        fallback_health = await self._fallback.health_check()
        breaker_stats = self._breaker.stats()
        overall = (
            "healthy"
            if primary_health.get("status") == "healthy"
            and breaker_stats["state"] == CircuitState.CLOSED.value
            else "degraded"
        )
        return {
            "backend": "resilient_redis",
            "status": overall,
            "primary": primary_health,
            "fallback": fallback_health,
            "circuit_breaker": breaker_stats,
            "policies": {
                "default": self._default_policy.value,
                "sensitive": self._sensitive_policy.value,
            },
            "counters": {
                "fallback_activations": self._fallback_activations,
                "fail_open_count": self._fail_open_count,
                "fail_closed_count": self._fail_closed_count,
            },
        }

    async def clear(self) -> None:
        try:
            await self._primary.clear()
        except Exception as exc:
            logger.debug("Ignoring primary clear failure during reset: %s", type(exc).__name__)
        await self._fallback.clear()
