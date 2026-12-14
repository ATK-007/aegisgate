"""Unit tests for the shadow mode wrapper."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from backend.algorithms.base import RateLimitDecision
from backend.algorithms.engine import EngineEvaluationResult
from backend.policies.models import AlgorithmType, RateLimitPolicy, RateLimitSubject
from backend.policies.shadow_mode import ShadowDecision, ShadowEvaluationResult, ShadowModeWrapper


def _make_policy(shadow_mode: bool = False, quota: int = 100) -> RateLimitPolicy:
    return RateLimitPolicy(
        id="test-policy",
        name="Test Policy",
        scope="global",
        scope_target=None,
        algorithm=AlgorithmType.SLIDING_WINDOW,
        quota=quota,
        window_seconds=60,
        cost=1,
        priority=100,
        enabled=True,
        shadow_mode=shadow_mode,
    )


def _make_subject(client_id: str = "client-1") -> RateLimitSubject:
    return RateLimitSubject(client_id=client_id, path="/api/v1/test", method="GET")


class _FakeStore:
    """Minimal in-memory store for testing shadow mode without Redis."""

    def __init__(self) -> None:
        self._data: dict[str, dict] = {}

    async def health_check(self) -> dict:
        return {"backend": "memory", "status": "ok"}


class _FakeAlgorithm:
    """Fake algorithm that returns deterministic outcomes."""

    def __init__(self, allow: bool = True) -> None:
        self._allow = allow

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
        return SimpleNamespace(
            allowed=self._allow,
            limit=quota,
            remaining=quota - cost if self._allow else 0,
            reset_after=60.0,
            retry_after=10.0,
            receipt_id=None,
            degraded=False,
        )

    async def refund(self, **kwargs) -> None:
        return None


class _FakeEngine:
    """Fake engine for testing shadow mode wrapper."""

    def __init__(self, allow: bool = True) -> None:
        self._allow = allow
        self.get_algorithm_called = False

    def get_algorithm(self, algorithm_type: AlgorithmType):
        self.get_algorithm_called = True
        return _FakeAlgorithm(allow=self._allow)

    async def evaluate_policies(self, **kwargs) -> EngineEvaluationResult:
        decision = RateLimitDecision(
            allowed=self._allow,
            policy_id="test-policy",
            policy_name="Test Policy",
            algorithm=AlgorithmType.SLIDING_WINDOW,
            limit=100,
            remaining=99,
            reset_after=60.0,
            retry_after=10.0,
            cost=1,
            storage_key="test-key",
        )
        return EngineEvaluationResult(
            allowed=self._allow,
            primary_decision=decision,
            decisions=[decision],
        )


@pytest.mark.asyncio
async def test_shadow_policy_not_enforced() -> None:
    """Shadow mode policy should be evaluated but not enforced (request allowed)."""
    engine = _FakeEngine(allow=False)  # Engine would block
    wrapper = ShadowModeWrapper(engine=engine, store=_FakeStore())

    shadow_policy = _make_policy(shadow_mode=True, quota=100)
    subject = _make_subject()

    result = await wrapper.evaluate_policies(
        policies=[shadow_policy], subject=subject
    )

    # Shadow policy should not affect enforcement
    assert result.allowed is True  # Active policies allow (none in this case)
    assert len(result.shadow_decisions) == 1
    shadow = result.shadow_decisions[0]
    assert shadow.policy_id == "test-policy"
    assert shadow.would_be_allowed is False  # But shadow says it would block
    assert shadow.limit == 100


@pytest.mark.asyncio
async def test_shadow_and_active_policies() -> None:
    """When both shadow and active policies exist, active ones enforce, shadow ones simulate."""
    engine = _FakeEngine(allow=False)
    wrapper = ShadowModeWrapper(engine=engine, store=_FakeStore())

    shadow_policy = _make_policy(shadow_mode=True, quota=10)
    active_policy = _make_policy(shadow_mode=False, quota=100)
    subject = _make_subject()

    result = await wrapper.evaluate_policies(
        policies=[shadow_policy, active_policy], subject=subject
    )

    # Active policy enforcement drives allowed
    assert result.allowed is False
    assert len(result.shadow_decisions) == 1
    assert len(result.shadow_policies_applied) == 1
    assert result.shadow_policies_applied[0] == "test-policy"


@pytest.mark.asyncio
async def test_no_shadow_policies() -> None:
    """With no shadow policies, wrapper behaves like normal engine."""
    engine = _FakeEngine(allow=True)
    wrapper = ShadowModeWrapper(engine=engine, store=_FakeStore())

    active_policy = _make_policy(shadow_mode=False, quota=100)
    subject = _make_subject()

    result = await wrapper.evaluate_policies(
        policies=[active_policy], subject=subject
    )

    assert result.allowed is True
    assert len(result.shadow_decisions) == 0
    assert len(result.shadow_policies_applied) == 0


@pytest.mark.asyncio
async def test_shadow_decision_fields() -> None:
    """ShadowDecision should have all expected fields."""
    decision = ShadowDecision(
        policy_id="pol-1",
        policy_name="Test Policy",
        would_be_allowed=False,
        limit=50,
        remaining=0,
        retry_after=30.0,
        algorithm="sliding_window",
    )
    assert decision.policy_id == "pol-1"
    assert decision.policy_name == "Test Policy"
    assert decision.would_be_allowed is False
    assert decision.limit == 50
    assert decision.remaining == 0
    assert decision.retry_after == 30.0
    assert decision.algorithm == "sliding_window"


@pytest.mark.asyncio
async def test_shadow_evaluation_result_to_headers() -> None:
    """ShadowEvaluationResult.to_headers should work like EngineEvaluationResult."""
    decision = RateLimitDecision(
        allowed=False,
        policy_id="shadow-pol",
        policy_name="Shadow Policy",
        algorithm=AlgorithmType.SLIDING_WINDOW,
        limit=100,
        remaining=0,
        reset_after=60.0,
        retry_after=10.0,
        cost=1,
        storage_key="key-1",
    )
    result = ShadowEvaluationResult(
        allowed=False,
        primary_decision=decision,
        decisions=[decision],
    )
    headers = result.to_headers()
    assert headers["RateLimit-Limit"] == "100"
    assert headers["RateLimit-Remaining"] == "0"
    assert headers["X-AegisGate-Policy"] == "shadow-pol"
    assert "Retry-After" in headers
