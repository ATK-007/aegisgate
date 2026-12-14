"""Unit tests for the explainable risk scorer."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from backend.security.risk_scorer import SEVERITY_WEIGHTS, RiskScorer
from backend.security.threat_detector import ThreatSignal


def _make_signal(reason_code: str, severity: str, score: float) -> ThreatSignal:
    return ThreatSignal(
        reason_code=reason_code,
        severity=severity,
        signal_score=score,
        explanation=f"Test {reason_code}",
    )


class _FakeProfile:
    """Minimal stand-in for ClientProfile for unit testing."""

    def __init__(self, score: float = 0.0, last_seen: datetime | None = None) -> None:
        self.current_risk_score = score
        self.last_seen_at = last_seen
        self.organization_id = "org-1"
        self.id = "profile-1"


class _FakeRepo:
    """In-memory stand-in for ClientProfileRepository."""

    def __init__(self) -> None:
        self.recorded: list[dict] = []

    async def record_risk_change(
        self,
        organization_id: str,
        profile: _FakeProfile,
        new_score: float,
        reason_code: str,
        signal_breakdown: dict | None = None,
    ) -> None:
        self.recorded.append(
            {
                "organization_id": organization_id,
                "previous_score": profile.current_risk_score,
                "new_score": new_score,
                "reason_code": reason_code,
                "signal_breakdown": signal_breakdown or {},
            }
        )
        profile.current_risk_score = new_score


def _make_scorer(block_threshold: float = 75.0) -> RiskScorer:
    scorer = RiskScorer.__new__(RiskScorer)  # bypass __init__ (no repo needed)
    scorer._decay_half_life_seconds = 86_400.0
    scorer._block_threshold = block_threshold
    return scorer


def test_compute_raw_score_single_signal() -> None:
    """A single signal should contribute its weighted score."""
    scorer = _make_scorer()
    signal = _make_signal("TEST", "high", 1.0)
    raw = scorer.compute_raw_score([signal])
    expected = SEVERITY_WEIGHTS["high"] * 1.0
    assert raw == expected


def test_compute_raw_score_multiple_signals() -> None:
    """Multiple signals should aggregate, clamped at 100."""
    scorer = _make_scorer()
    signals = [
        _make_signal("A", "critical", 1.0),
        _make_signal("B", "critical", 1.0),
        _make_signal("C", "high", 1.0),
    ]
    raw = scorer.compute_raw_score(signals)
    assert raw == 100.0  # clamped


def test_compute_raw_score_empty() -> None:
    """No signals should yield zero."""
    scorer = _make_scorer()
    assert scorer.compute_raw_score([]) == 0.0


def test_apply_decay_recent() -> None:
    """Recent activity should have minimal decay."""
    scorer = _make_scorer()
    now = datetime.now(timezone.utc)
    recent = now - timedelta(seconds=60)
    result = scorer.apply_decay(50.0, recent, now)
    assert result > 49.0  # minimal decay over 1 minute


def test_apply_decay_old() -> None:
    """Old activity should decay significantly."""
    scorer = _make_scorer()
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=30)
    result = scorer.apply_decay(50.0, old, now)
    assert result < 1.0  # almost fully decayed after 30 days


def test_apply_decay_zero_score() -> None:
    """Zero score should stay zero."""
    scorer = _make_scorer()
    assert scorer.apply_decay(0.0, None) == 0.0


def test_apply_decay_no_last_seen() -> None:
    """No last_seen_at should return score unchanged."""
    scorer = _make_scorer()
    assert scorer.apply_decay(50.0, None) == 50.0


def test_combine_scores_caps_increment() -> None:
    """combine_scores should cap per-evaluation increment at max_increment."""
    scorer = _make_scorer()
    result = scorer.combine_scores(decayed_score=50.0, new_signals_score=100.0, max_increment=25.0)
    assert result == 75.0  # 50 + 25 (capped)


def test_combine_scores_clamp_at_100() -> None:
    """Combined score should be clamped at 100."""
    scorer = _make_scorer()
    result = scorer.combine_scores(decayed_score=90.0, new_signals_score=50.0, max_increment=100.0)
    assert result == 100.0


def test_primary_reason_code_most_severe() -> None:
    """Primary reason code should come from the most severe signal."""
    scorer = _make_scorer()
    signals = [
        _make_signal("LOW_SIGNAL", "low", 1.0),
        _make_signal("HIGH_SIGNAL", "high", 0.5),
        _make_signal("MED_SIGNAL", "medium", 1.0),
    ]
    assert scorer._primary_reason_code(signals) == "HIGH_SIGNAL"


def test_primary_reason_code_empty() -> None:
    """Empty signals should return NO_SIGNALS."""
    scorer = _make_scorer()
    assert scorer._primary_reason_code([]) == "NO_SIGNALS"


def test_build_breakdown_structure() -> None:
    """Signal breakdown should include count, details, and weighted total."""
    scorer = _make_scorer()
    signals = [_make_signal("TEST", "high", 0.5)]
    breakdown = scorer._build_breakdown(signals)
    assert breakdown["signal_count"] == 1
    assert len(breakdown["signals"]) == 1
    assert breakdown["signals"][0]["reason_code"] == "TEST"
    assert breakdown["total_weighted_score"] == SEVERITY_WEIGHTS["high"] * 0.5


@pytest.mark.asyncio
async def test_evaluate_persists_history() -> None:
    """evaluate() should persist risk change history via the repo."""
    repo = _FakeRepo()
    scorer = _make_scorer()
    scorer._client_profile_repo = repo  # type: ignore[assignment]

    profile = _FakeProfile(score=10.0)
    signals = [_make_signal("TEST_SIGNAL", "medium", 1.0)]

    result = await scorer.evaluate(
        organization_id="org-1",
        client_profile=profile,
        signals=signals,
    )

    assert result.previous_score == 10.0
    assert result.new_score > 10.0  # decayed + new signal
    assert result.reason_code == "TEST_SIGNAL"
    assert len(repo.recorded) == 1
    assert repo.recorded[0]["reason_code"] == "TEST_SIGNAL"


@pytest.mark.asyncio
async def test_evaluate_exceeded_threshold() -> None:
    """evaluate() should flag when score exceeds block threshold."""
    repo = _FakeRepo()
    scorer = _make_scorer(block_threshold=10.0)  # low threshold for test
    scorer._client_profile_repo = repo  # type: ignore[assignment]

    profile = _FakeProfile(score=0.0)
    signals = [_make_signal("TEST", "critical", 1.0)]  # 85 points

    result = await scorer.evaluate(
        organization_id="org-1",
        client_profile=profile,
        signals=signals,
    )

    assert result.exceeded_threshold is True
    assert result.new_score >= 10.0
