"""Integration tests for Redis Lua algorithms, multi-instance accuracy, and circuit breaker."""

from __future__ import annotations

import asyncio

import fakeredis
import fakeredis.aioredis
import httpx
import pytest
import redis.exceptions
from backend.algorithms.base import AlgorithmType
from backend.algorithms.engine import RateLimiterEngine
from backend.config import Settings
from backend.main import create_app
from backend.policies.models import PolicyScope, RateLimitPolicy, RateLimitSubject
from backend.storage.base import FailurePolicy, StorageUnavailableError
from backend.storage.memory_store import MemoryRateLimitStore
from backend.storage.redis_store import RedisRateLimitStore
from backend.storage.resilient_store import CircuitBreaker, CircuitState, ResilientRateLimitStore


class ControllableClock:
    def __init__(self, initial: float = 10_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


async def test_redis_lua_algorithms_ttl_and_stacked_policies() -> None:
    server = fakeredis.FakeServer()
    client = fakeredis.aioredis.FakeRedis(server=server, decode_responses=True)
    clock = ControllableClock(initial=1000.0)
    store = RedisRateLimitStore(redis_client=client, use_server_time=False)
    engine = RateLimiterEngine(store=store, clock=clock)

    try:
        # 1. Fixed Window + TTL verification
        fw = RateLimitPolicy(
            id="redis_fw",
            name="Redis FW",
            algorithm=AlgorithmType.FIXED_WINDOW,
            quota=3,
            window_seconds=10,
        )
        subj = RateLimitSubject(client_id="client_a", path="/fw")
        for rem in (2, 1, 0):
            res = await engine.evaluate_policies([fw], subj)
            assert res.allowed is True
            assert res.primary_decision is not None
            assert res.primary_decision.remaining == rem

        assert (await engine.evaluate_policies([fw], subj)).allowed is False
        ttl = await client.ttl(fw.build_storage_key(subj))
        assert ttl > 0

        # Boundary cross resets cleanly
        clock.advance(10.0)
        assert (await engine.evaluate_policies([fw], subj)).allowed is True

        # 2. Sliding Window weighted & rolling
        sw = RateLimitPolicy(
            id="redis_sw",
            name="Redis SW",
            algorithm=AlgorithmType.SLIDING_WINDOW,
            quota=5,
            window_seconds=10,
            cost=2,
        )
        sw_subj = RateLimitSubject(client_id="client_a", path="/sw")
        assert (await engine.evaluate_policies([sw], sw_subj)).allowed is True  # cost 2 -> rem 3
        assert (await engine.evaluate_policies([sw], sw_subj)).allowed is True  # cost 2 -> rem 1
        assert (await engine.evaluate_policies([sw], sw_subj)).allowed is False  # cost 2 > 1
        assert (await engine.evaluate_policies([sw], sw_subj, cost_override=1)).allowed is True

        # 3. Token Bucket burst & refill
        tb = RateLimitPolicy(
            id="redis_tb",
            name="Redis TB",
            algorithm=AlgorithmType.TOKEN_BUCKET,
            quota=4,
            window_seconds=8,
            burst_capacity=3,
            refill_rate=0.5,
        )
        tb_subj = RateLimitSubject(client_id="client_a", path="/tb")
        for _ in range(3):
            assert (await engine.evaluate_policies([tb], tb_subj)).allowed is True
        assert (await engine.evaluate_policies([tb], tb_subj)).allowed is False
        clock.advance(2.0)
        assert (await engine.evaluate_policies([tb], tb_subj)).allowed is True

        # 4. Stacked policies without partial charging
        loose = RateLimitPolicy(
            id="stack_loose",
            name="Loose",
            scope=PolicyScope.GLOBAL,
            algorithm=AlgorithmType.SLIDING_WINDOW,
            quota=10,
            window_seconds=60,
        )
        tight = RateLimitPolicy(
            id="stack_tight",
            name="Tight",
            scope=PolicyScope.ENDPOINT,
            scope_target="/stacked",
            algorithm=AlgorithmType.FIXED_WINDOW,
            quota=1,
            window_seconds=60,
        )
        st_subj = RateLimitSubject(client_id="client_stack", path="/stacked")
        assert (await engine.evaluate_policies([loose, tight], st_subj)).allowed is True
        # 2nd fails on tight; loose must stay at 9 remaining
        assert (await engine.evaluate_policies([loose, tight], st_subj)).allowed is False
        check_loose = await engine.evaluate_policies(
            [loose], RateLimitSubject(client_id="client_stack", path="/other")
        )
        assert check_loose.primary_decision is not None
        assert check_loose.primary_decision.remaining == 8
    finally:
        await client.aclose()


async def test_multi_instance_distributed_accuracy_across_fastapi_apps() -> None:
    shared_server = fakeredis.FakeServer()
    client_1 = fakeredis.aioredis.FakeRedis(server=shared_server, decode_responses=True)
    client_2 = fakeredis.aioredis.FakeRedis(server=shared_server, decode_responses=True)

    store_1 = RedisRateLimitStore(redis_client=client_1, use_server_time=True)
    store_2 = RedisRateLimitStore(redis_client=client_2, use_server_time=True)

    settings = Settings(
        env="test",
        default_algorithm="sliding_window",
        default_quota=20,
        default_window_seconds=60,
    )
    app_1 = create_app(custom_settings=settings, custom_rate_limit_store=store_1)
    app_2 = create_app(custom_settings=settings, custom_rate_limit_store=store_2)

    try:
        t1 = httpx.ASGITransport(app=app_1)
        t2 = httpx.ASGITransport(app=app_2)
        async with (
            httpx.AsyncClient(transport=t1, base_url="http://inst1") as c1,
            httpx.AsyncClient(transport=t2, base_url="http://inst2") as c2,
        ):
            # Fire 40 concurrent requests split evenly across two FastAPI instances
            tasks = [
                c1.get("/api/v1/demo/data") if idx % 2 == 0 else c2.get("/api/v1/demo/data")
                for idx in range(40)
            ]
            responses = await asyncio.gather(*tasks)

        allowed = sum(1 for r in responses if r.status_code == 200)
        blocked = sum(1 for r in responses if r.status_code == 429)
        assert allowed == 20
        assert blocked == 20
    finally:
        await client_1.aclose()
        await client_2.aclose()


async def test_redis_disconnection_fallback_sensitive_fail_closed_and_recovery() -> None:
    server = fakeredis.FakeServer()
    redis_client = fakeredis.aioredis.FakeRedis(server=server, decode_responses=True)
    primary = RedisRateLimitStore(redis_client=redis_client, use_server_time=True)
    clock = ControllableClock(initial=500.0)
    breaker = CircuitBreaker(failure_threshold=2, recovery_seconds=10.0, clock=clock)
    fallback = MemoryRateLimitStore(max_keys=100)
    resilient = ResilientRateLimitStore(
        primary=primary,
        fallback=fallback,
        circuit_breaker=breaker,
        default_policy=FailurePolicy.LOCAL_FALLBACK,
        sensitive_policy=FailurePolicy.FAIL_CLOSED,
    )

    settings = Settings(
        env="test",
        default_quota=5,
        default_window_seconds=60,
    )
    app = create_app(custom_settings=settings, custom_rate_limit_store=resilient)

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Healthy state
            ok = await client.get("/api/v1/demo/data")
            assert ok.status_code == 200
            assert "X-AegisGate-Storage-Mode" not in ok.headers

            ready_ok = await client.get("/health/ready")
            assert ready_ok.json()["data"]["checks"]["redis"] == "healthy"

            # Break Redis connection
            original_eval = primary.evaluate_sliding_window

            async def failing_eval(*args, **kwargs):
                raise redis.exceptions.ConnectionError("Simulated Redis outage")

            primary.evaluate_sliding_window = failing_eval  # type: ignore[method-assign]

            # 1st failure trips toward threshold, uses local_fallback on non-sensitive route
            d1 = await client.get("/api/v1/demo/data")
            assert d1.status_code == 200
            assert d1.headers.get("X-AegisGate-Storage-Mode") == "degraded"

            # 2nd failure on sensitive route trips circuit OPEN and enforces fail_closed (503)
            s1 = await client.post(
                "/api/v1/auth/login",
                json={"email": "nobody@example.com", "password": "pw"},
            )
            assert s1.status_code == 503
            assert s1.json()["error"]["code"] == "STORAGE_UNAVAILABLE"
            assert "Retry-After" in s1.headers
            assert breaker.state == CircuitState.OPEN

            # While OPEN, normal route keeps enforcing bounded local fallback quota (5)
            for _ in range(4):
                assert (await client.get("/api/v1/demo/data")).status_code == 200
            local_blocked = await client.get("/api/v1/demo/data")
            assert local_blocked.status_code == 429

            # Restore Redis and advance clock past recovery_seconds -> HALF_OPEN -> CLOSED
            primary.evaluate_sliding_window = original_eval  # type: ignore[method-assign]
            clock.advance(11.0)
            assert breaker.state == CircuitState.HALF_OPEN

            recovered = await client.get("/api/v1/demo/data")
            assert recovered.status_code == 200
            assert "X-AegisGate-Storage-Mode" not in recovered.headers
            assert breaker.state == CircuitState.CLOSED
    finally:
        await redis_client.aclose()


async def test_fail_open_failure_policy_allows_requests_when_redis_down() -> None:
    server = fakeredis.FakeServer()
    redis_client = fakeredis.aioredis.FakeRedis(server=server, decode_responses=True)
    primary = RedisRateLimitStore(redis_client=redis_client, use_server_time=True)

    async def failing_fw(*args, **kwargs):
        raise redis.exceptions.TimeoutError("Redis timeout")

    primary.evaluate_fixed_window = failing_fw  # type: ignore[method-assign]
    resilient = ResilientRateLimitStore(
        primary=primary,
        circuit_breaker=CircuitBreaker(failure_threshold=1, recovery_seconds=30.0),
        default_policy=FailurePolicy.FAIL_OPEN,
        sensitive_policy=FailurePolicy.FAIL_CLOSED,
    )

    try:
        out_normal = await resilient.evaluate_fixed_window(
            key="k", quota=1, window_seconds=60, cost=1, now=100.0, is_sensitive=False
        )
        assert out_normal.allowed is True
        assert out_normal.degraded is True

        with pytest.raises(StorageUnavailableError):
            await resilient.evaluate_fixed_window(
                key="k", quota=1, window_seconds=60, cost=1, now=100.0, is_sensitive=True
            )
    finally:
        await redis_client.aclose()
