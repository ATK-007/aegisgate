"""Unit tests for the adaptive rate limiter."""

from __future__ import annotations

from backend.policies.models import AlgorithmType, RateLimitPolicy, RateLimitSubject
from backend.security.adaptive_limiter import (
    AdaptiveConfig,
    AdaptiveLimiter,
    AdaptiveMultiplierResult,
)


def _make_policy(quota: int = 100) -> RateLimitPolicy:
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
        shadow_mode=False,
    )


def _make_subject(client_id: str = "client-1") -> RateLimitSubject:
    return RateLimitSubject(client_id=client_id, path="/api/v1/test", method="GET")


def test_compute_multiplier_low_risk_relaxes() -> None:
    """Low risk score should relax the quota (multiplier > 1.0)."""
    limiter = AdaptiveLimiter()
    result = limiter.compute_multiplier(risk_score=10.0, current_multiplier=1.0)
    assert result.multiplier > 1.0
    assert result.multiplier <= limiter._config.max_multiplier
    assert result.changed


def test_compute_multiplier_high_risk_tightens() -> None:
    """High risk score should tighten the quota (multiplier < 1.0)."""
    limiter = AdaptiveLimiter()
    result = limiter.compute_multiplier(risk_score=90.0, current_multiplier=1.0)
    assert result.multiplier < 1.0
    assert result.multiplier >= limiter._config.min_multiplier
    assert result.changed


def test_compute_multiplier_no_change_at_threshold_boundary() -> None:
    """Risk score at exactly 25 (low threshold) should have multiplier close to 1.0."""
    limiter = AdaptiveLimiter()
    result = limiter.compute_multiplier(risk_score=25.0, current_multiplier=1.0)
    assert 0.9 <= result.multiplier <= 1.1


def test_compute_multiplier_clamped_at_min() -> None:
    """Multiplier should never go below min_multiplier."""
    limiter = AdaptiveLimiter(config=AdaptiveConfig(min_multiplier=0.5))
    # Apply multiple times to drive multiplier down
    mult = 1.0
    for _ in range(20):
        result = limiter.compute_multiplier(risk_score=100.0, current_multiplier=mult)
        mult = result.multiplier
    assert mult >= 0.5


def test_compute_multiplier_clamped_at_max() -> None:
    """Multiplier should never go above max_multiplier."""
    limiter = AdaptiveLimiter(config=AdaptiveConfig(max_multiplier=1.5))
    mult = 1.0
    for _ in range(20):
        result = limiter.compute_multiplier(risk_score=0.0, current_multiplier=mult)
        mult = result.multiplier
    assert mult <= 1.5


def test_compute_multiplier_disabled() -> None:
    """When adaptive limiting is disabled, multiplier is always 1.0."""
    limiter = AdaptiveLimiter(config=AdaptiveConfig(enabled=False))
    result = limiter.compute_multiplier(risk_score=90.0, current_multiplier=1.0)
    assert result.multiplier == 1.0
    assert result.changed is False
    assert result.reason == "adaptive_limiting_disabled"


def test_compute_multiplier_cooldown() -> None:
    """Within cooldown period, multiplier changes should be limited."""
    limiter = AdaptiveLimiter(config=AdaptiveConfig(cooldown_seconds=300.0))
    now = 1000.0
    result1 = limiter.compute_multiplier(risk_score=90.0, current_multiplier=1.0, now=now)
    # Immediately after, within cooldown - change should be small
    result2 = limiter.compute_multiplier(
        risk_score=90.0, current_multiplier=result1.multiplier, now=now + 1.0
    )
    assert abs(result2.multiplier - result1.multiplier) < abs(
        result1.multiplier - 1.0
    )


def test_adjust_policy_quota_scales() -> None:
    """adjust_policy_quota should scale quota by multiplier."""
    limiter = AdaptiveLimiter()
    policy = _make_policy(quota=100)
    adjusted = limiter.adjust_policy_quota(policy, multiplier=0.5)
    assert adjusted.quota == 50
    assert adjusted.id == policy.id
    assert adjusted.name == policy.name
    # Original should be unmutated
    assert policy.quota == 100


def test_adjust_policy_quota_min_one() -> None:
    """Adjusted quota should never be less than 1."""
    limiter = AdaptiveLimiter()
    policy = _make_policy(quota=10)
    adjusted = limiter.adjust_policy_quota(policy, multiplier=0.01)
    assert adjusted.quota >= 1


def test_client_state_persistence() -> None:
    """Client state should be gettable and settable."""
    limiter = AdaptiveLimiter()
    assert limiter.get_client_state("client-1") == (1.0, None)

    limiter.set_client_state("client-1", 0.5, 1000.0)
    mult, last = limiter.get_client_state("client-1")
    assert mult == 0.5
    assert last == 1000.0


def test_adaptive_multiplier_result_fields() -> None:
    """AdaptiveMultiplierResult should have all expected fields."""
    result = AdaptiveMultiplierResult(
        multiplier=0.75,
        target_multiplier=0.5,
        risk_score=90.0,
        changed=True,
        reason="test reason",
    )
    assert result.multiplier == 0.75
    assert result.target_multiplier == 0.5
    assert result.risk_score == 90.0
    assert result.changed is True
    assert result.reason == "test reason"
