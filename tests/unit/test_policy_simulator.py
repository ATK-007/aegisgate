"""Unit tests for the policy simulator."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from backend.algorithms.base import AlgorithmType
from backend.policies.models import RateLimitPolicy
from backend.policies.policy_simulator import (
    PolicySimulator,
    SimulatedTrafficSample,
)
from backend.security.adaptive_limiter import AdaptiveLimiter


class _FakeStore:
    async def health_check(self):
        return {"backend": "memory", "status": "ok"}


class _FakeAlgorithm:
    def __init__(self, quota: int) -> None:
        self._quota = quota
        self._consumed: dict[str, int] = {}

    async def evaluate(
        self,
        key: str,
        quota: int,
        window_seconds: int,
        cost: int,
        now: float,
        consume: bool = True,
        burst_capacity: int | None = None,
        refill_rate: float | None = None,
        is_sensitive: bool = False,
    ) -> SimpleNamespace:
        current = self._consumed.get(key, 0)
        allowed = current + cost <= quota
        if consume and allowed:
            self._consumed[key] = current + cost
        return SimpleNamespace(
            allowed=allowed,
            limit=quota,
            remaining=max(0, quota - (current + cost)) if allowed else 0,
            reset_after=60.0,
            retry_after=10.0,
            receipt_id=None,
            degraded=False,
        )

    async def refund(self, **kwargs) -> None:
        return None


class _FakeEngine:
    def __init__(self, quota: int = 100) -> None:
        self._quota = quota
        self._algorithm = _FakeAlgorithm(quota=quota)

    def get_algorithm(self, algorithm_type: AlgorithmType) -> _FakeAlgorithm:
        return self._algorithm


@pytest.mark.asyncio
async def test_simulate_policy_allows_under_quota() -> None:
    """Requests within quota should be allowed."""
    engine = _FakeEngine(quota=10)
    sim = PolicySimulator(engine=engine, store=_FakeStore())

    policy = RateLimitPolicy(
        id="test",
        name="Test",
        scope="global",
        scope_target=None,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=10,
        window_seconds=60,
        cost=1,
        priority=100,
        enabled=True,
        shadow_mode=False,
    )

    traffic = [
        SimulatedTrafficSample(client_id="c1", path="/api/v1/test", timestamp=float(i))
        for i in range(5)
    ]

    result = await sim.simulate_policy(policy, traffic)
    assert result.total_requests == 5
    assert result.allowed_requests == 5
    assert result.blocked_requests == 0
    assert result.block_rate == 0.0


@pytest.mark.asyncio
async def test_simulate_policy_blocks_over_quota() -> None:
    """Requests over quota should be blocked."""
    engine = _FakeEngine(quota=3)
    sim = PolicySimulator(engine=engine, store=_FakeStore())

    policy = RateLimitPolicy(
        id="test",
        name="Test",
        scope="global",
        scope_target=None,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=3,
        window_seconds=60,
        cost=1,
        priority=100,
        enabled=True,
        shadow_mode=False,
    )

    traffic = [
        SimulatedTrafficSample(client_id="c1", path="/api/v1/test", timestamp=float(i))
        for i in range(10)
    ]

    result = await sim.simulate_policy(policy, traffic)
    assert result.total_requests == 10
    assert result.allowed_requests == 3
    assert result.blocked_requests == 7
    assert result.block_rate == 0.7


@pytest.mark.asyncio
async def test_compare_policies_deploy() -> None:
    """Compare should recommend 'deploy' when proposed blocks fewer requests."""
    engine = _FakeEngine(quota=10)
    sim = PolicySimulator(engine=engine, store=_FakeStore())

    current = RateLimitPolicy(
        id="current",
        name="Current",
        scope="global",
        scope_target=None,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=5,
        window_seconds=60,
        cost=1,
        priority=100,
        enabled=True,
        shadow_mode=False,
    )
    proposed = RateLimitPolicy(
        id="proposed",
        name="Proposed",
        scope="global",
        scope_target=None,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=20,
        window_seconds=60,
        cost=1,
        priority=100,
        enabled=True,
        shadow_mode=False,
    )

    traffic = [
        SimulatedTrafficSample(client_id="c1", path="/api/v1/test", timestamp=float(i))
        for i in range(10)
    ]

    comparison = await sim.compare_policies(current, proposed, traffic)
    assert comparison.recommendation == "deploy"
    assert comparison.delta_blocked < 0  # proposed blocks fewer


@pytest.mark.asyncio
async def test_compare_policies_abort() -> None:
    """Compare should recommend 'abort' when proposed blocks more requests."""
    engine = _FakeEngine(quota=10)
    sim = PolicySimulator(engine=engine, store=_FakeStore())

    current = RateLimitPolicy(
        id="current",
        name="Current",
        scope="global",
        scope_target=None,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=20,
        window_seconds=60,
        cost=1,
        priority=100,
        enabled=True,
        shadow_mode=False,
    )
    proposed = RateLimitPolicy(
        id="proposed",
        name="Proposed",
        scope="global",
        scope_target=None,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=5,
        window_seconds=60,
        cost=1,
        priority=100,
        enabled=True,
        shadow_mode=False,
    )

    traffic = [
        SimulatedTrafficSample(client_id="c1", path="/api/v1/test", timestamp=float(i))
        for i in range(10)
    ]

    comparison = await sim.compare_policies(current, proposed, traffic)
    assert comparison.recommendation == "abort"
    assert comparison.delta_blocked > 0  # proposed blocks more


@pytest.mark.asyncio
async def test_simulate_with_adaptive_multiplier() -> None:
    """Simulation with adaptive limiter should adjust quotas based on risk scores."""
    engine = _FakeEngine(quota=100)
    adaptive = AdaptiveLimiter()
    sim = PolicySimulator(
        engine=engine, store=_FakeStore(), adaptive_limiter=adaptive
    )

    policy = RateLimitPolicy(
        id="test",
        name="Test",
        scope="global",
        scope_target=None,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=10,
        window_seconds=60,
        cost=1,
        priority=100,
        enabled=True,
        shadow_mode=False,
    )

    # High risk client gets tighter quota
    traffic = [
        SimulatedTrafficSample(client_id="risky-client", path="/api/v1/test", timestamp=float(i))
        for i in range(15)
    ]

    result = await sim.simulate_policy(
        policy,
        traffic,
        risk_score_by_client={"risky-client": 90.0},
    )
    # With risk score 90, multiplier < 1.0, so quota < 10, more blocks expected
    assert result.blocked_requests > 0


@pytest.mark.asyncio
async def test_simulated_traffic_sample_defaults() -> None:
    """SimulatedTrafficSample should have sensible defaults."""
    sample = SimulatedTrafficSample(client_id="c1", path="/api/v1/test")
    assert sample.client_id == "c1"
    assert sample.path == "/api/v1/test"
    assert sample.method == "GET"
    assert sample.tenant_id == "default"
    assert sample.user_id is None
    assert sample.api_key_id is None
    assert sample.is_sensitive is False
