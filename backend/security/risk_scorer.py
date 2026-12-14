"""Explainable 0–100 client risk scoring with signal aggregation and decay.

The risk scorer aggregates multiple ``ThreatSignal`` instances into a single
0–100 risk score, applies exponential decay over time, and records the
transition in ``RiskScoreHistory`` for auditability.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

from backend.database.models import ClientProfile
from backend.repositories.db_repositories import ClientProfileRepository
from backend.security.threat_detector import ThreatSignal

# Severity weightings (contribution to raw score per signal)
SEVERITY_WEIGHTS: dict[str, float] = {
    "low": 10.0,
    "medium": 25.0,
    "high": 50.0,
    "critical": 85.0,
}

# Maximum raw score before clamping
MAX_RAW_SCORE = 100.0

# Risk decay: score decays toward 0 over this many seconds of inactivity
DECAY_HALF_LIFE_SECONDS = 86_400  # 24 hours


@dataclass(frozen=True)
class RiskScoreResult:
    """Outcome of a risk score evaluation."""

    previous_score: float
    new_score: float
    delta: float
    reason_code: str
    signal_breakdown: dict[str, Any]
    exceeded_threshold: bool
    threshold: float


class RiskScorer:
    """Computes and persists explainable client risk scores."""

    def __init__(
        self,
        session_factory,
        client_profile_repo: ClientProfileRepository,
        *,
        decay_half_life_seconds: float = DECAY_HALF_LIFE_SECONDS,
        block_threshold: float = 75.0,
    ) -> None:
        self._session_factory = session_factory
        self._client_profile_repo = client_profile_repo
        self._decay_half_life_seconds = decay_half_life_seconds
        self._block_threshold = block_threshold

    # ------------------------------------------------------------------
    # Core scoring
    # ------------------------------------------------------------------
    def compute_raw_score(self, signals: list[ThreatSignal]) -> float:
        """Aggregate threat signals into a raw 0–100 score contribution."""
        if not signals:
            return 0.0
        total = 0.0
        for signal in signals:
            weight = SEVERITY_WEIGHTS.get(signal.severity, 10.0)
            total += weight * signal.signal_score
        return min(MAX_RAW_SCORE, total)

    def apply_decay(
        self,
        current_score: float,
        last_seen_at: Optional[datetime],
        now: Optional[datetime] = None,
    ) -> float:
        """Apply exponential time-based decay to a risk score.

        Score decays toward zero with a configurable half-life. If the
        client was seen recently, decay is minimal.
        """
        if current_score <= 0.0:
            return 0.0
        if last_seen_at is None:
            return current_score
        now = now or datetime.now(timezone.utc)
        elapsed = (now - last_seen_at).total_seconds()
        if elapsed <= 0:
            return current_score
        # Exponential decay: score * 0.5 ^ (elapsed / half_life)
        decay_factor: float = 0.5 ** (elapsed / self._decay_half_life_seconds)
        return float(current_score * decay_factor)

    def combine_scores(
        self,
        decayed_score: float,
        new_signals_score: float,
        max_increment: float = 25.0,
    ) -> float:
        """Combine decayed historical score with new signal contribution.

        Caps the per-evaluation increment to prevent score oscillation
        from a single burst of events.
        """
        increment = min(new_signals_score, max_increment)
        combined = decayed_score + increment
        return min(MAX_RAW_SCORE, combined)

    # ------------------------------------------------------------------
    # Public evaluation entry point
    # ------------------------------------------------------------------
    async def evaluate(
        self,
        *,
        organization_id: UUID,
        client_profile: ClientProfile,
        signals: list[ThreatSignal],
        now: Optional[datetime] = None,
    ) -> RiskScoreResult:
        """Evaluate risk for a client profile given new threat signals.

        Applies decay, aggregates new signals, persists the transition to
        ``RiskScoreHistory``, and updates the client profile in-place.
        """
        now = now or datetime.now(timezone.utc)
        previous_score = client_profile.current_risk_score or 0.0

        # Step 1: decay historical score
        decayed_score = self.apply_decay(
            previous_score, client_profile.last_seen_at, now
        )

        # Step 2: compute new signal contribution
        new_signal_score = self.compute_raw_score(signals)

        # Step 3: combine
        new_score = self.combine_scores(decayed_score, new_signal_score)
        client_profile.current_risk_score = new_score
        client_profile.last_seen_at = now

        # Step 4: determine primary reason code
        reason_code = self._primary_reason_code(signals)
        signal_breakdown = self._build_breakdown(signals)

        # Step 5: persist history
        await self._client_profile_repo.record_risk_change(
            organization_id=organization_id,
            profile=client_profile,
            new_score=new_score,
            reason_code=reason_code,
            signal_breakdown=signal_breakdown,
        )

        exceeded_threshold = new_score >= self._block_threshold
        return RiskScoreResult(
            previous_score=previous_score,
            new_score=new_score,
            delta=new_score - previous_score,
            reason_code=reason_code,
            signal_breakdown=signal_breakdown,
            exceeded_threshold=exceeded_threshold,
            threshold=self._block_threshold,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _primary_reason_code(signals: list[ThreatSignal]) -> str:
        """Select the most severe signal's reason code as the primary."""
        if not signals:
            return "NO_SIGNALS"
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        best = max(signals, key=lambda s: severity_order.get(s.severity, 0))
        return best.reason_code

    @staticmethod
    def _build_breakdown(signals: list[ThreatSignal]) -> dict[str, Any]:
        """Build a human-readable signal breakdown for audit output."""
        return {
            "signal_count": len(signals),
            "signals": [
                {
                    "reason_code": s.reason_code,
                    "severity": s.severity,
                    "signal_score": round(s.signal_score, 3),
                    "explanation": s.explanation,
                    "details": s.details,
                }
                for s in signals
            ],
            "total_weighted_score": round(
                sum(SEVERITY_WEIGHTS.get(s.severity, 10.0) * s.signal_score for s in signals),
                2,
            ),
        }
