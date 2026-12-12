"""Distributed asynchronous Redis rate-limit store with atomic Lua scripts."""

from __future__ import annotations

import time
import uuid
from typing import Any, Optional

import redis.asyncio as aioredis
from redis.asyncio.connection import ConnectionPool

from backend.storage.base import RateLimitStore, StoreOutcome

# Single-key Redis Cluster safe Lua scripts using Redis server TIME by default
# to eliminate wall-clock skew across multiple application instances.

_FIXED_WINDOW_LUA = """
local key = KEYS[1]
local quota = tonumber(ARGV[1])
local window_seconds = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local consume = tonumber(ARGV[4])
local override_now = tonumber(ARGV[5])

local now
if override_now >= 0 then
    now = override_now
else
    local t = redis.call('TIME')
    now = tonumber(t[1]) + (tonumber(t[2]) / 1000000.0)
end

local window_id = math.floor(now / window_seconds)
local window_end = (window_id + 1) * window_seconds
local reset_after = math.max(0, window_end - now)

local stored_wid = tonumber(redis.call('HGET', key, 'window_id'))
local current_count = 0
if stored_wid == window_id then
    current_count = tonumber(redis.call('HGET', key, 'count')) or 0
end

if current_count + cost <= quota then
    local effective_count = current_count
    if consume == 1 then
        effective_count = current_count + cost
        redis.call(
            'HSET', key, 'window_id', tostring(window_id), 'count', tostring(effective_count)
        )
        redis.call('EXPIRE', key, math.max(1, math.ceil(reset_after) + 1))
    end
    local remaining = math.max(0, quota - effective_count)
    return {1, quota, remaining, tostring(reset_after), '0'}
end

local retry_after = math.max(1, math.ceil(reset_after))
return {0, quota, math.max(0, quota - current_count), tostring(reset_after), tostring(retry_after)}
"""

_FIXED_WINDOW_REFUND_LUA = """
local key = KEYS[1]
local window_seconds = tonumber(ARGV[1])
local cost = tonumber(ARGV[2])
local override_now = tonumber(ARGV[3])

local now
if override_now >= 0 then
    now = override_now
else
    local t = redis.call('TIME')
    now = tonumber(t[1]) + (tonumber(t[2]) / 1000000.0)
end

local window_id = math.floor(now / window_seconds)
local stored_wid = tonumber(redis.call('HGET', key, 'window_id'))
if stored_wid == window_id then
    local current_count = tonumber(redis.call('HGET', key, 'count')) or 0
    local new_count = math.max(0, current_count - cost)
    redis.call('HSET', key, 'count', tostring(new_count))
end
return 1
"""

_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local quota = tonumber(ARGV[1])
local window_seconds = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local consume = tonumber(ARGV[4])
local receipt_id = ARGV[5]
local override_now = tonumber(ARGV[6])

local now
if override_now >= 0 then
    now = override_now
else
    local t = redis.call('TIME')
    now = tonumber(t[1]) + (tonumber(t[2]) / 1000000.0)
end

local cutoff = now - window_seconds
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)

local entries = redis.call('ZRANGE', key, 0, -1, 'WITHSCORES')
local total_cost = 0
local oldest_ts = nil
for i = 1, #entries, 2 do
    local member = entries[i]
    local score = tonumber(entries[i + 1])
    if oldest_ts == nil then
        oldest_ts = score
    end
    local w = tonumber(string.match(member, ':(%d+)$')) or 1
    total_cost = total_cost + w
end

if total_cost + cost <= quota then
    local emitted_receipt = ''
    local effective_total = total_cost
    if consume == 1 then
        emitted_receipt = receipt_id .. ':' .. tostring(cost)
        redis.call('ZADD', key, now, emitted_receipt)
        redis.call('EXPIRE', key, math.max(1, math.ceil(window_seconds) + 1))
        effective_total = total_cost + cost
        if oldest_ts == nil then
            oldest_ts = now
        end
    end
    local ref_ts = oldest_ts or now
    local reset_after = math.max(0, (ref_ts + window_seconds) - now)
    local remaining = math.max(0, quota - effective_total)
    return {1, quota, remaining, tostring(reset_after), '0', emitted_receipt}
end

local deficit = (total_cost + cost) - quota
local freed = 0
local retry_at = now + window_seconds
for i = 1, #entries, 2 do
    local member = entries[i]
    local score = tonumber(entries[i + 1])
    local w = tonumber(string.match(member, ':(%d+)$')) or 1
    freed = freed + w
    if freed >= deficit then
        retry_at = score + window_seconds
        break
    end
end

local ref_ts = oldest_ts or now
local reset_after = math.max(0, (ref_ts + window_seconds) - now)
local retry_after = math.max(0.001, retry_at - now)
return {0, quota, math.max(0, quota - total_cost), tostring(reset_after), tostring(retry_after), ''}
"""

_SLIDING_WINDOW_REFUND_LUA = """
local key = KEYS[1]
local member = ARGV[1]
if member ~= '' then
    redis.call('ZREM', key, member)
end
return 1
"""

_TOKEN_BUCKET_LUA = """
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local consume = tonumber(ARGV[4])
local override_now = tonumber(ARGV[5])

local now
if override_now >= 0 then
    now = override_now
else
    local t = redis.call('TIME')
    now = tonumber(t[1]) + (tonumber(t[2]) / 1000000.0)
end

local data = redis.call('HMGET', key, 'tokens', 'last_refill')
local tokens
if not data[1] or not data[2] then
    tokens = capacity
else
    local elapsed = math.max(0, now - tonumber(data[2]))
    tokens = math.min(capacity, tonumber(data[1]) + (elapsed * refill_rate))
end

local ttl = math.max(1, math.ceil((capacity / refill_rate) * 2))

if tokens >= cost then
    local new_tokens = tokens
    if consume == 1 then
        new_tokens = tokens - cost
        redis.call('HSET', key, 'tokens', tostring(new_tokens), 'last_refill', tostring(now))
        redis.call('EXPIRE', key, ttl)
    end
    local reset_after = math.max(0, (capacity - new_tokens) / refill_rate)
    return {1, capacity, math.floor(new_tokens), tostring(reset_after), '0'}
end

local deficit = cost - tokens
local retry_after = math.max(0.001, deficit / refill_rate)
local reset_after = math.max(0, (capacity - tokens) / refill_rate)
return {0, capacity, math.floor(tokens), tostring(reset_after), tostring(retry_after)}
"""  # noqa: S105

_TOKEN_BUCKET_REFUND_LUA = """
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local override_now = tonumber(ARGV[4])

local now
if override_now >= 0 then
    now = override_now
else
    local t = redis.call('TIME')
    now = tonumber(t[1]) + (tonumber(t[2]) / 1000000.0)
end

local data = redis.call('HMGET', key, 'tokens', 'last_refill')
if data[1] and data[2] then
    local elapsed = math.max(0, now - tonumber(data[2]))
    local refilled = math.min(capacity, tonumber(data[1]) + (elapsed * refill_rate))
    local restored = math.min(capacity, refilled + cost)
    redis.call('HSET', key, 'tokens', tostring(restored), 'last_refill', tostring(now))
end
return 1
"""  # noqa: S105


class RedisRateLimitStore(RateLimitStore):
    """Atomic Redis rate-limit store using connection pooling and Lua scripts."""

    def __init__(
        self,
        redis_client: Optional[aioredis.Redis] = None,
        redis_url: str = "",
        timeout_seconds: float = 1.5,
        max_connections: int = 50,
        use_server_time: bool = True,
    ) -> None:
        self._owns_client = redis_client is None
        self._timeout_seconds = timeout_seconds
        self._use_server_time = use_server_time

        if redis_client is not None:
            self._client = redis_client
            self._pool: Optional[ConnectionPool] = None
        else:
            if not redis_url:
                raise ValueError("Either redis_client or redis_url must be provided.")
            self._pool = ConnectionPool.from_url(
                redis_url,
                max_connections=max_connections,
                socket_timeout=timeout_seconds,
                socket_connect_timeout=timeout_seconds,
                decode_responses=True,
            )
            self._client = aioredis.Redis(connection_pool=self._pool)

        self._fw_script = self._client.register_script(_FIXED_WINDOW_LUA)
        self._fw_refund_script = self._client.register_script(_FIXED_WINDOW_REFUND_LUA)
        self._sw_script = self._client.register_script(_SLIDING_WINDOW_LUA)
        self._sw_refund_script = self._client.register_script(_SLIDING_WINDOW_REFUND_LUA)
        self._tb_script = self._client.register_script(_TOKEN_BUCKET_LUA)
        self._tb_refund_script = self._client.register_script(_TOKEN_BUCKET_REFUND_LUA)

    def _effective_now_arg(self, now: float) -> str:
        return "-1" if self._use_server_time else str(now)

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
        raw = await self._fw_script(
            keys=[key],
            args=[
                quota,
                window_seconds,
                cost,
                1 if consume else 0,
                self._effective_now_arg(now),
            ],
        )
        return StoreOutcome(
            allowed=bool(int(raw[0])),
            limit=int(raw[1]),
            remaining=int(raw[2]),
            reset_after=float(raw[3]),
            retry_after=float(raw[4]),
        )

    async def refund_fixed_window(
        self,
        key: str,
        window_seconds: int,
        cost: int,
        now: float,
    ) -> None:
        await self._fw_refund_script(
            keys=[key],
            args=[window_seconds, cost, self._effective_now_arg(now)],
        )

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
        receipt = uuid.uuid4().hex
        raw = await self._sw_script(
            keys=[key],
            args=[
                quota,
                window_seconds,
                cost,
                1 if consume else 0,
                receipt,
                self._effective_now_arg(now),
            ],
        )
        emitted = str(raw[5]) if len(raw) > 5 and raw[5] else None
        return StoreOutcome(
            allowed=bool(int(raw[0])),
            limit=int(raw[1]),
            remaining=int(raw[2]),
            reset_after=float(raw[3]),
            retry_after=float(raw[4]),
            receipt_id=emitted,
        )

    async def refund_sliding_window(
        self,
        key: str,
        receipt_id: Optional[str],
    ) -> None:
        if not receipt_id:
            return
        await self._sw_refund_script(keys=[key], args=[receipt_id])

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
        raw = await self._tb_script(
            keys=[key],
            args=[
                capacity,
                refill_rate,
                cost,
                1 if consume else 0,
                self._effective_now_arg(now),
            ],
        )
        return StoreOutcome(
            allowed=bool(int(raw[0])),
            limit=int(raw[1]),
            remaining=int(raw[2]),
            reset_after=float(raw[3]),
            retry_after=float(raw[4]),
        )

    async def refund_token_bucket(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        now: float,
    ) -> None:
        await self._tb_refund_script(
            keys=[key],
            args=[capacity, refill_rate, cost, self._effective_now_arg(now)],
        )

    async def health_check(self) -> dict[str, Any]:
        start = time.perf_counter()
        try:
            pong = await self._client.ping()
            latency_ms = round((time.perf_counter() - start) * 1000, 3)
            return {
                "backend": "redis",
                "status": "healthy" if pong else "degraded",
                "ping": bool(pong),
                "latency_ms": latency_ms,
                "use_server_time": self._use_server_time,
            }
        except Exception as exc:
            latency_ms = round((time.perf_counter() - start) * 1000, 3)
            return {
                "backend": "redis",
                "status": "unhealthy",
                "ping": False,
                "latency_ms": latency_ms,
                "error": type(exc).__name__,
            }

    async def clear(self) -> None:
        await self._client.flushdb()

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()
            if self._pool is not None:
                await self._pool.disconnect()
