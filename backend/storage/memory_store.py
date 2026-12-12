"""Bounded, concurrency-safe, TTL-expiring in-memory rate-limit store."""

from __future__ import annotations

import math
import threading
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from backend.storage.base import RateLimitStore, StoreOutcome


@dataclass
class _FixedEntry:
    window_id: int
    count: int
    expires_at: float


@dataclass
class _SlidingItem:
    timestamp: float
    cost: int
    receipt_id: str


@dataclass
class _SlidingEntry:
    items: deque[_SlidingItem] = field(default_factory=deque)
    total_cost: int = 0
    expires_at: float = 0.0


@dataclass
class _BucketEntry:
    tokens: float
    last_refill: float
    expires_at: float


class MemoryRateLimitStore(RateLimitStore):
    """Thread-safe and async-safe bounded LRU+TTL in-memory rate-limit store.

    Evicts expired entries lazily and caps total tracked keys at `max_keys` via
    OrderedDict LRU eviction to prevent memory exhaustion under key-flood attacks.
    """

    def __init__(
        self,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if max_keys < 1:
            raise ValueError("max_keys must be at least 1.")
        self._max_keys = max_keys
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: OrderedDict[str, Any] = OrderedDict()
        self._evictions = 0
        self._expirations = 0

    def _evict_if_needed(self, now: float) -> None:
        expired_keys = [
            key
            for key, entry in self._entries.items()
            if getattr(entry, "expires_at", 0.0) <= now
        ]
        for key in expired_keys:
            del self._entries[key]
            self._expirations += 1

        while len(self._entries) >= self._max_keys:
            self._entries.popitem(last=False)
            self._evictions += 1

    def _touch(self, key: str, entry: Any, now: float) -> None:
        if key not in self._entries:
            self._evict_if_needed(now)
        self._entries[key] = entry
        self._entries.move_to_end(key)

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
        with self._lock:
            window_id = int(now // window_seconds)
            window_end = (window_id + 1) * window_seconds
            reset_after = max(0.0, window_end - now)

            entry = self._entries.get(key)
            if not isinstance(entry, _FixedEntry) or entry.window_id != window_id:
                current_count = 0
                entry = _FixedEntry(
                    window_id=window_id,
                    count=0,
                    expires_at=float(window_end),
                )
            else:
                current_count = entry.count

            if current_count + cost <= quota:
                new_count = current_count + cost if consume else current_count
                if consume:
                    entry.count = new_count
                    entry.expires_at = float(window_end)
                    self._touch(key, entry, now)
                remaining = max(0, quota - (current_count + cost if consume else current_count))
                return StoreOutcome(
                    allowed=True,
                    limit=quota,
                    remaining=remaining,
                    reset_after=reset_after,
                    retry_after=0.0,
                )

            return StoreOutcome(
                allowed=False,
                limit=quota,
                remaining=max(0, quota - current_count),
                reset_after=reset_after,
                retry_after=max(1.0, float(math.ceil(reset_after))),
            )

    async def refund_fixed_window(
        self,
        key: str,
        window_seconds: int,
        cost: int,
        now: float,
    ) -> None:
        with self._lock:
            window_id = int(now // window_seconds)
            entry = self._entries.get(key)
            if isinstance(entry, _FixedEntry) and entry.window_id == window_id:
                entry.count = max(0, entry.count - cost)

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
        with self._lock:
            cutoff = now - window_seconds
            entry = self._entries.get(key)
            if not isinstance(entry, _SlidingEntry):
                entry = _SlidingEntry(expires_at=now + window_seconds)

            while entry.items and entry.items[0].timestamp <= cutoff:
                expired = entry.items.popleft()
                entry.total_cost = max(0, entry.total_cost - expired.cost)

            if entry.total_cost + cost <= quota:
                receipt_id: Optional[str] = None
                if consume:
                    receipt_id = uuid.uuid4().hex
                    entry.items.append(
                        _SlidingItem(timestamp=now, cost=cost, receipt_id=receipt_id)
                    )
                    entry.total_cost += cost
                    entry.expires_at = now + window_seconds
                    self._touch(key, entry, now)
                    remaining = max(0, quota - entry.total_cost)
                else:
                    remaining = max(0, quota - entry.total_cost)

                oldest_ts = entry.items[0].timestamp if entry.items else now
                reset_after = max(0.0, (oldest_ts + window_seconds) - now)
                return StoreOutcome(
                    allowed=True,
                    limit=quota,
                    remaining=remaining,
                    reset_after=reset_after,
                    retry_after=0.0,
                    receipt_id=receipt_id,
                )

            # Calculate earliest time enough weighted capacity expires to admit `cost`
            deficit = (entry.total_cost + cost) - quota
            freed = 0
            retry_at = now + window_seconds
            for item in entry.items:
                freed += item.cost
                if freed >= deficit:
                    retry_at = item.timestamp + window_seconds
                    break

            retry_after = max(0.001, retry_at - now)
            oldest_ts = entry.items[0].timestamp if entry.items else now
            reset_after = max(0.0, (oldest_ts + window_seconds) - now)
            return StoreOutcome(
                allowed=False,
                limit=quota,
                remaining=max(0, quota - entry.total_cost),
                reset_after=reset_after,
                retry_after=retry_after,
            )

    async def refund_sliding_window(
        self,
        key: str,
        receipt_id: Optional[str],
    ) -> None:
        if not receipt_id:
            return
        with self._lock:
            entry = self._entries.get(key)
            if not isinstance(entry, _SlidingEntry):
                return
            for idx, item in enumerate(entry.items):
                if item.receipt_id == receipt_id:
                    del entry.items[idx]
                    entry.total_cost = max(0, entry.total_cost - item.cost)
                    break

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
        with self._lock:
            entry = self._entries.get(key)
            if not isinstance(entry, _BucketEntry) or entry.expires_at <= now:
                tokens = float(capacity)
                last_refill = now
            else:
                elapsed = max(0.0, now - entry.last_refill)
                tokens = min(float(capacity), entry.tokens + elapsed * refill_rate)
                last_refill = now

            ttl_seconds = max(1.0, (capacity / refill_rate) * 2.0)

            if tokens >= cost:
                new_tokens = tokens - cost if consume else tokens
                if consume:
                    new_entry = _BucketEntry(
                        tokens=new_tokens,
                        last_refill=last_refill,
                        expires_at=now + ttl_seconds,
                    )
                    self._touch(key, new_entry, now)
                reset_after = (
                    max(0.0, (capacity - new_tokens) / refill_rate) if refill_rate > 0 else 0.0
                )
                return StoreOutcome(
                    allowed=True,
                    limit=capacity,
                    remaining=int(math.floor(new_tokens)),
                    reset_after=reset_after,
                    retry_after=0.0,
                )

            deficit = cost - tokens
            retry_after = max(0.001, deficit / refill_rate) if refill_rate > 0 else float(capacity)
            reset_after = max(0.0, (capacity - tokens) / refill_rate) if refill_rate > 0 else 0.0
            return StoreOutcome(
                allowed=False,
                limit=capacity,
                remaining=int(math.floor(tokens)),
                reset_after=reset_after,
                retry_after=retry_after,
            )

    async def refund_token_bucket(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        now: float,
    ) -> None:
        with self._lock:
            entry = self._entries.get(key)
            if isinstance(entry, _BucketEntry):
                elapsed = max(0.0, now - entry.last_refill)
                refilled = min(float(capacity), entry.tokens + elapsed * refill_rate)
                entry.tokens = min(float(capacity), refilled + cost)
                entry.last_refill = now

    async def health_check(self) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            expired_keys = [
                key
                for key, entry in self._entries.items()
                if getattr(entry, "expires_at", 0.0) <= now
            ]
            for key in expired_keys:
                del self._entries[key]
                self._expirations += 1
            return {
                "backend": "memory",
                "status": "healthy",
                "tracked_keys": len(self._entries),
                "max_keys": self._max_keys,
                "lru_evictions": self._evictions,
                "ttl_expirations": self._expirations,
            }

    async def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._evictions = 0
            self._expirations = 0
