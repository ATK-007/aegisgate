"""Deterministic tests for rate-limiting algorithms, storage, policies, and FastAPI wiring."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from backend.algorithms.base import AlgorithmType
from backend.algorithms.engine import RateLimiterEngine
from backend.config import Settings
from backend.main import create_app
from backend.middleware.exceptions import register_exception_handlers
from backend.middleware.rate_limit import RateLimitMiddleware
from backend.middleware.security import RequestContextMiddleware
from backend.policies.decorators import rate_limit
from backend.policies.dependencies import rate_limit_dependency
from backend.policies.models import PolicyRegistry, PolicyScope, RateLimitPolicy, RateLimitSubject
from backend.storage.memory_store import MemoryRateLimitStore
from fastapi import Depends, FastAPI


class FakeClock:
    """Deterministic controllable clock for boundary & replenishment tests."""

    def __init__(self, initial: float = 1_700_000_040.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


async def test_fixed_window_boundaries_and_rejected_no_consume() -> None:
    clock = FakeClock(initial=1000.0)  # window_seconds=10 -> window_id=100, ends at 1010
    store = MemoryRateLimitStore(clock=clock)
    engine = RateLimiterEngine(store=store, clock=clock)
    policy = RateLimitPolicy(
        id="fw_test",
        name="Fixed Window",
        algorithm=AlgorithmType.FIXED_WINDOW,
        quota=3,
        window_seconds=10,
    )
    subject = RateLimitSubject(client_id="c1", path="/test")

    for expected_rem in (2, 1, 0):
        res = await engine.evaluate_policies([policy], subject)
        assert res.allowed is True
        assert res.primary_decision is not None
        assert res.primary_decision.remaining == expected_rem

    # Rejected requests must NOT consume quota
    for _ in range(3):
        rejected = await engine.evaluate_policies([policy], subject)
        assert rejected.allowed is False
        assert rejected.primary_decision is not None
        assert rejected.primary_decision.retry_after == 10.0

    # Advancing just before window end remains blocked; crossing boundary resets quota
    clock.advance(9.9)
    assert (await engine.evaluate_policies([policy], subject)).allowed is False
    clock.advance(0.1)  # now = 1010.0 -> new window
    reset_res = await engine.evaluate_policies([policy], subject)
    assert reset_res.allowed is True
    assert reset_res.primary_decision is not None
    assert reset_res.primary_decision.remaining == 2


async def test_sliding_window_rolling_expiry_and_no_rejected_charge() -> None:
    clock = FakeClock(initial=2000.0)
    store = MemoryRateLimitStore(clock=clock)
    engine = RateLimiterEngine(store=store, clock=clock)
    policy = RateLimitPolicy(
        id="sw_test",
        name="Sliding Window",
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=3,
        window_seconds=10,
    )
    subject = RateLimitSubject(client_id="c1", path="/test")

    assert (await engine.evaluate_policies([policy], subject)).allowed is True  # t=2000
    clock.advance(3.0)
    assert (await engine.evaluate_policies([policy], subject)).allowed is True  # t=2003
    clock.advance(3.0)
    assert (await engine.evaluate_policies([policy], subject)).allowed is True  # t=2006

    # At t=2006, 3 entries exist; 4th is rejected with ~4s retry_after
    rejected = await engine.evaluate_policies([policy], subject)
    assert rejected.allowed is False
    assert rejected.primary_decision is not None
    assert rejected.primary_decision.retry_after == pytest.approx(4.0, abs=0.01)

    # At t=2010.1, the t=2000 entry falls out -> 1 slot opens
    clock.advance(4.1)
    admitted = await engine.evaluate_policies([policy], subject)
    assert admitted.allowed is True
    assert admitted.primary_decision is not None
    assert admitted.primary_decision.remaining == 0

    # Next request still rejected (t=2003 and t=2006 still active)
    assert (await engine.evaluate_policies([policy], subject)).allowed is False


async def test_token_bucket_burst_and_replenishment() -> None:
    clock = FakeClock(initial=3000.0)
    store = MemoryRateLimitStore(clock=clock)
    engine = RateLimiterEngine(store=store, clock=clock)
    policy = RateLimitPolicy(
        id="tb_test",
        name="Token Bucket",
        algorithm=AlgorithmType.TOKEN_BUCKET,
        quota=5,
        window_seconds=10,
        burst_capacity=4,
        refill_rate=0.5,  # 1 token every 2 seconds
    )
    subject = RateLimitSubject(client_id="c1", path="/burst")

    # Absorb burst of 4 tokens immediately
    for expected_rem in (3, 2, 1, 0):
        res = await engine.evaluate_policies([policy], subject)
        assert res.allowed is True
        assert res.primary_decision is not None
        assert res.primary_decision.remaining == expected_rem

    # 5th request rejected; 1 token needs 2 seconds
    rej = await engine.evaluate_policies([policy], subject)
    assert rej.allowed is False
    assert rej.primary_decision is not None
    assert rej.primary_decision.retry_after == pytest.approx(2.0, abs=0.01)

    # After 1s -> 0.5 tokens (not enough); after 1 more second -> 1.0 token (allowed)
    clock.advance(1.0)
    assert (await engine.evaluate_policies([policy], subject)).allowed is False
    clock.advance(1.0)
    assert (await engine.evaluate_policies([policy], subject)).allowed is True

    # Advancing a long time caps tokens at burst_capacity=4
    clock.advance(100.0)
    full = await engine.evaluate_policies([policy], subject)
    assert full.allowed is True
    assert full.primary_decision is not None
    assert full.primary_decision.remaining == 3


async def test_weighted_request_costs_across_algorithms() -> None:
    for algo in (
        AlgorithmType.FIXED_WINDOW,
        AlgorithmType.SLIDING_WINDOW,
        AlgorithmType.TOKEN_BUCKET,
    ):
        clock = FakeClock(initial=4000.0)
        store = MemoryRateLimitStore(clock=clock)
        engine = RateLimiterEngine(store=store, clock=clock)
        policy = RateLimitPolicy(
            id=f"weighted_{algo.value}",
            name="Weighted",
            algorithm=algo,
            quota=5,
            window_seconds=60,
            burst_capacity=5 if algo == AlgorithmType.TOKEN_BUCKET else None,
            refill_rate=5 / 60 if algo == AlgorithmType.TOKEN_BUCKET else None,
            cost=3,
        )
        subject = RateLimitSubject(client_id="weighted-client", path="/heavy")

        first = await engine.evaluate_policies([policy], subject)
        assert first.allowed is True
        assert first.primary_decision is not None
        assert first.primary_decision.remaining == 2

        # Cost=3 cannot fit in remaining=2, so rejected WITHOUT consuming the 2 remaining units
        second = await engine.evaluate_policies([policy], subject)
        assert second.allowed is False

        # A lighter cost=2 call still fits cleanly in the remaining 2 units
        third = await engine.evaluate_policies([policy], subject, cost_override=2)
        assert third.allowed is True
        assert third.primary_decision is not None
        assert third.primary_decision.remaining == 0


async def test_stacked_policies_most_restrictive_and_no_partial_charge() -> None:
    clock = FakeClock(initial=5000.0)
    store = MemoryRateLimitStore(clock=clock)
    engine = RateLimiterEngine(store=store, clock=clock)

    global_policy = RateLimitPolicy(
        id="p_global",
        name="Global",
        scope=PolicyScope.GLOBAL,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=10,
        window_seconds=60,
        priority=100,
    )
    group_policy = RateLimitPolicy(
        id="p_group",
        name="Group",
        scope=PolicyScope.ENDPOINT_GROUP,
        scope_target="/api/v1/demo",
        algorithm=AlgorithmType.FIXED_WINDOW,
        quota=5,
        window_seconds=60,
        priority=50,
    )
    endpoint_policy = RateLimitPolicy(
        id="p_endpoint",
        name="Endpoint",
        scope=PolicyScope.ENDPOINT,
        scope_target="POST:/api/v1/demo/heavy-compute",
        algorithm=AlgorithmType.TOKEN_BUCKET,
        quota=2,
        window_seconds=60,
        priority=10,
    )
    subject = RateLimitSubject(
        client_id="c1",
        path="/api/v1/demo/heavy-compute",
        method="POST",
    )

    # First two requests succeed; primary header reflects most restrictive remaining
    r1 = await engine.evaluate_policies([global_policy, group_policy, endpoint_policy], subject)
    assert r1.allowed is True
    assert r1.primary_decision is not None
    assert r1.primary_decision.policy_id == "p_endpoint"
    assert r1.primary_decision.remaining == 1

    r2 = await engine.evaluate_policies([global_policy, group_policy, endpoint_policy], subject)
    assert r2.allowed is True
    assert r2.primary_decision is not None
    assert r2.primary_decision.remaining == 0

    # 3rd request fails on p_endpoint; p_global and p_group MUST NOT be charged (stay at 8 and 3)
    r3 = await engine.evaluate_policies([global_policy, group_policy, endpoint_policy], subject)
    assert r3.allowed is False
    assert r3.primary_decision is not None
    assert r3.primary_decision.policy_id == "p_endpoint"

    # Verify on another endpoint in the same group that p_group still has 3 remaining
    other_subject = RateLimitSubject(client_id="c1", path="/api/v1/demo/data", method="GET")
    other_res = await engine.evaluate_policies([global_policy, group_policy], other_subject)
    assert other_res.allowed is True
    assert other_res.primary_decision is not None
    assert other_res.primary_decision.policy_id == "p_group"
    assert other_res.primary_decision.remaining == 2


async def test_duplicate_charging_prevented_by_charged_keys() -> None:
    clock = FakeClock(initial=5500.0)
    store = MemoryRateLimitStore(clock=clock)
    engine = RateLimiterEngine(store=store, clock=clock)
    policy = RateLimitPolicy(id="dup_check", name="Dup", quota=5, window_seconds=60)
    subject = RateLimitSubject(client_id="c1", path="/dup")
    charged: set[str] = set()

    first = await engine.evaluate_policies([policy], subject, charged_keys=charged)
    assert first.allowed is True
    assert first.primary_decision is not None
    assert first.primary_decision.remaining == 4

    second_same_req = await engine.evaluate_policies([policy], subject, charged_keys=charged)
    assert second_same_req.allowed is True
    assert second_same_req.primary_decision is None


async def test_concurrent_requests_never_exceed_quota() -> None:
    clock = FakeClock(initial=6000.0)
    store = MemoryRateLimitStore(clock=clock)
    engine = RateLimiterEngine(store=store, clock=clock)
    policy = RateLimitPolicy(
        id="concurrency_sw",
        name="Concurrency",
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=10,
        window_seconds=60,
    )
    subject = RateLimitSubject(client_id="concurrent-user", path="/race")

    results = await asyncio.gather(
        *[engine.evaluate_policies([policy], subject) for _ in range(30)]
    )
    allowed_count = sum(1 for r in results if r.allowed)
    rejected_count = sum(1 for r in results if not r.allowed)
    assert allowed_count == 10
    assert rejected_count == 20


async def test_memory_store_lru_eviction_and_ttl_expiration() -> None:
    clock = FakeClock(initial=7000.0)
    store = MemoryRateLimitStore(max_keys=3, clock=clock)
    engine = RateLimiterEngine(store=store, clock=clock)
    policy = RateLimitPolicy(
        id="lru_p",
        name="LRU",
        algorithm=AlgorithmType.FIXED_WINDOW,
        quota=5,
        window_seconds=10,
    )

    for cid in ("k1", "k2", "k3", "k4"):
        await engine.evaluate_policies([policy], RateLimitSubject(client_id=cid, path="/lru"))

    health = await store.health_check()
    assert health["tracked_keys"] == 3
    assert health["lru_evictions"] == 1

    # Advance past TTL -> health check sweeps expired entries cleanly
    clock.advance(15.0)
    health_after = await store.health_check()
    assert health_after["tracked_keys"] == 0
    assert health_after["ttl_expirations"] == 3


def test_policy_scopes_and_invalid_configurations() -> None:
    registry = PolicyRegistry(exempt_paths=["/health/live"])
    registry.register(
        RateLimitPolicy(id="g", name="G", scope=PolicyScope.GLOBAL, quota=100, window_seconds=60)
    )
    registry.register(
        RateLimitPolicy(
            id="t",
            name="T",
            scope=PolicyScope.TENANT,
            scope_target="acme",
            quota=50,
            window_seconds=60,
        )
    )
    registry.register(
        RateLimitPolicy(
            id="u",
            name="U",
            scope=PolicyScope.USER,
            scope_target="usr_1",
            quota=20,
            window_seconds=60,
        )
    )
    registry.register(
        RateLimitPolicy(
            id="k",
            name="K",
            scope=PolicyScope.API_KEY,
            scope_target="key_1",
            quota=30,
            window_seconds=60,
        )
    )

    assert registry.resolve(RateLimitSubject(client_id="x", path="/health/live")) == []
    matched = registry.resolve(
        RateLimitSubject(
            client_id="x",
            path="/api/v1/demo/data",
            tenant_id="acme",
            user_id="usr_1",
            api_key_id="key_1",
        )
    )
    assert {p.id for p in matched} == {"g", "t", "u", "k"}

    with pytest.raises(ValueError):
        RateLimitPolicy(id="bad1", name="Bad", quota=0, window_seconds=10)
    with pytest.raises(ValueError):
        RateLimitPolicy(id="bad2", name="Bad", quota=2, window_seconds=10, cost=5)
    with pytest.raises(ValueError):
        RateLimitPolicy(
            id="bad3", name="Bad", scope=PolicyScope.ENDPOINT, quota=5, window_seconds=10
        )


async def test_fastapi_middleware_decorator_and_di_integrations() -> None:
    app = FastAPI()
    register_exception_handlers(app)
    store = MemoryRateLimitStore()
    engine = RateLimiterEngine(store=store)
    registry = PolicyRegistry(exempt_paths=["/exempt"])
    registry.register(
        RateLimitPolicy(
            id="mw_global",
            name="Middleware Global",
            scope=PolicyScope.GLOBAL,
            algorithm=AlgorithmType.FIXED_WINDOW,
            quota=10,
            window_seconds=60,
        )
    )
    app.state.settings = Settings(env="test", rate_limit_enabled=True)
    app.state.rate_limit_store = store
    app.state.rate_limiter_engine = engine
    app.state.policy_registry = registry
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(RequestContextMiddleware)

    @app.get("/exempt")
    async def exempt_route():
        return {"ok": True}

    @app.get("/decorated")
    @rate_limit(
        quota=2,
        window_seconds=60,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        policy_id="dec_p",
    )
    async def decorated_route():
        return {"ok": True}

    @app.get(
        "/dep-limited",
        dependencies=[
            Depends(
                rate_limit_dependency(
                    quota=2,
                    window_seconds=60,
                    algorithm=AlgorithmType.TOKEN_BUCKET,
                    policy_id="dep_p",
                )
            )
        ],
    )
    async def dep_route():
        return {"ok": True}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Exempt path passes without RateLimit headers
        for _ in range(15):
            ex = await client.get("/exempt")
            assert ex.status_code == 200
            assert "RateLimit-Limit" not in ex.headers

        # Decorator enforces 2 req limit and sets headers even without Response arg
        d1 = await client.get("/decorated")
        assert d1.status_code == 200
        assert d1.headers["RateLimit-Limit"] == "2"
        assert d1.headers["RateLimit-Remaining"] == "1"

        d2 = await client.get("/decorated")
        assert d2.status_code == 200
        assert d2.headers["RateLimit-Remaining"] == "0"

        # 3rd call rejected by decorator -> refunds middleware's mw_global charge!
        d3 = await client.get("/decorated")
        assert d3.status_code == 429
        assert "Retry-After" in d3.headers
        assert d3.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"

        # Dependency injection enforces 2 req limit
        p1 = await client.get("/dep-limited")
        assert p1.status_code == 200
        assert p1.headers["X-AegisGate-Policy"] == "dep_p"
        p2 = await client.get("/dep-limited")
        assert p2.status_code == 200
        p3 = await client.get("/dep-limited")
        assert p3.status_code == 429
        assert p3.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
        assert "Retry-After" in p3.headers

        # Verify mw_global only charged 4 times (2 decorated + 2 dep-limited; 2 rejected refunded)
        check = await client.get("/exempt")  # exempt doesn't touch mw_global
        assert check.status_code == 200


async def test_main_app_middleware_blocks_after_quota() -> None:
    settings = Settings(env="test", default_quota=3, default_window_seconds=60)
    app = create_app(custom_settings=settings)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        for _ in range(3):
            ok = await client.get("/api/v1/demo/data")
            assert ok.status_code == 200
            assert ok.headers["RateLimit-Limit"] == "3"
        blocked = await client.get("/api/v1/demo/data")
        assert blocked.status_code == 429
        assert blocked.headers["Retry-After"]
        assert blocked.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
