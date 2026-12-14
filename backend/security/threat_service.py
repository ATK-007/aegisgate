"""Threat detection orchestration service.

Ties together the threat detector, risk scorer, block manager, and async
event dispatcher into a single request-scoped evaluation flow.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from fastapi import Request, Response

from backend.alerts.alert_manager import AlertManager
from backend.database.event_writer import AsyncEventDispatcher, QueuedSecurityEvent
from backend.database.models import ClientProfile
from backend.database.session import DatabaseManager
from backend.repositories.db_repositories import ClientProfileRepository
from backend.security.block_manager import BlockManager
from backend.security.risk_scorer import RiskScorer, RiskScoreResult
from backend.security.threat_detector import ThreatDetector, ThreatSignal


@dataclass(frozen=True)
class ThreatEvaluationResult:
    """Outcome of evaluating a single request through the threat engine."""

    client_profile: ClientProfile
    signals: list[ThreatSignal]
    risk_score_result: RiskScoreResult
    is_blocked: bool
    active_block: Optional[object]
    mitigation_action: str  # allow, monitor, block
    should_respond_429: bool


class ThreatService:
    """Orchestrates threat detection, risk scoring, and blocking per request."""

    def __init__(
        self,
        *,
        detector: ThreatDetector,
        scorer: RiskScorer,
        block_manager: BlockManager,
        event_dispatcher: Optional[AsyncEventDispatcher] = None,
        client_profile_repo: ClientProfileRepository,
        db_manager: DatabaseManager,
    ) -> None:
        self._detector = detector
        self._scorer = scorer
        self._block_manager = block_manager
        self._event_dispatcher = event_dispatcher
        self._client_profile_repo = client_profile_repo
        self._db_manager = db_manager

    # ------------------------------------------------------------------
    # Public evaluation entry point
    # ------------------------------------------------------------------
    async def evaluate_request(
        self,
        *,
        request: Request,
        response: Response,
        organization_id: UUID,
        client_profile: ClientProfile,
        failed_login_attempts: int = 0,
        quota_consumed_ratio: float = 0.0,
        is_rate_limited: bool = False,
        current_window_requests: int = 0,
        baseline_requests: int = 0,
        latency_ms: float = 0.0,
        now: Optional[datetime] = None,
    ) -> ThreatEvaluationResult:
        """Run the full threat pipeline for one request.

        Returns an evaluation result including the risk score, whether the
        client is blocked, and the mitigation action to apply.
        """
        now = now or datetime.now(timezone.utc)

        # Step 1: Detect threats from request/response context.
        signals = self._detector.evaluate(
            request=request,
            response=response,
            failed_login_attempts=failed_login_attempts,
            quota_consumed_ratio=quota_consumed_ratio,
            is_rate_limited=is_rate_limited,
            current_window_requests=current_window_requests,
            baseline_requests=baseline_requests,
            client_identifier=str(client_profile.identifier_hash),
            latency_ms=latency_ms,
        )

        # Step 2: Score risk.
        risk_result = await self._scorer.evaluate(
            organization_id=organization_id,
            client_profile=client_profile,
            signals=signals,
            now=now,
        )

        # Step 3: Check block status.
        active_block = await self._block_manager.is_blocked(
            organization_id=organization_id, profile=client_profile, now=now
        )
        is_blocked = active_block is not None

        # Step 4: Auto-block if threshold exceeded and not already blocked.
        mitigation_action = "allow"
        should_respond_429 = False
        if risk_result.exceeded_threshold and not is_blocked:
            block = await self._block_manager.block_client(
                organization_id=organization_id,
                profile=client_profile,
                reason=f"Risk score {risk_result.new_score:.0f} exceeded threshold "
                f"{self._scorer._block_threshold:.0f} ({risk_result.reason_code})",
                duration_seconds=3600,  # 1 hour default block
                blocked_by="threat_engine",
            )
            active_block = block
            is_blocked = True
            mitigation_action = "block"
            should_respond_429 = True
        elif is_blocked:
            mitigation_action = "block"
            should_respond_429 = True
        elif signals:
            mitigation_action = "monitor"
        else:
            mitigation_action = "allow"

        # Step 5: Emit security event asynchronously (non-blocking hot path).
        if self._event_dispatcher is not None and (signals or is_blocked):
            primary_signal = signals[0] if signals else None
            event = QueuedSecurityEvent(
                organization_id=organization_id,
                request_id=getattr(request.state, "request_id", ""),
                endpoint=request.url.path,
                method=request.method,
                event_type=risk_result.reason_code,
                severity=primary_signal.severity if primary_signal else "info",
                risk_score=risk_result.new_score,
                mitigation_action=mitigation_action,
                explanation=primary_signal.explanation if primary_signal else "No threat signals",
                client_profile_id=client_profile.id,
                details={
                    "signal_count": len(signals),
                    "previous_score": risk_result.previous_score,
                    "delta": risk_result.delta,
                    "blocked": is_blocked,
                },
                occurred_at=now,
            )
            self._event_dispatcher.enqueue_event(event)

            # Step 5b: Evaluate alert rules against the security event.
            alert_manager: Optional[AlertManager] = getattr(
                request.app.state, "alert_manager", None
            )
            if alert_manager is not None:
                # Build a lightweight SecurityEvent-like object for alert evaluation.
                from backend.database.models import SecurityEvent as _SecurityEvent

                alert_event = _SecurityEvent(
                    id=uuid.uuid4(),
                    organization_id=organization_id,
                    client_profile_id=client_profile.id,
                    request_id=getattr(request.state, "request_id", ""),
                    endpoint=request.url.path,
                    method=request.method,
                    event_type=risk_result.reason_code,
                    severity=primary_signal.severity if primary_signal else "info",
                    risk_score=risk_result.new_score,
                    mitigation_action=mitigation_action,
                    explanation=primary_signal.explanation if primary_signal else "",
                    details={
                        "signal_count": len(signals),
                        "previous_score": risk_result.previous_score,
                        "delta": risk_result.delta,
                        "blocked": is_blocked,
                    },
                    occurred_at=now,
                )
                alert_manager.evaluate_event(alert_event, now=now.timestamp())

        return ThreatEvaluationResult(
            client_profile=client_profile,
            signals=signals,
            risk_score_result=risk_result,
            is_blocked=is_blocked,
            active_block=active_block,
            mitigation_action=mitigation_action,
            should_respond_429=should_respond_429,
        )
