"""Threat detection ASGI middleware.

Evaluates every request through the threat engine after the route handler
executes, and short-circuits blocked clients with a 429 response.

The middleware resolves the organization and client profile per-request
from the database, falling back to a default system tenant when none is
authenticated. Threat service components are created per-request to keep
database sessions request-scoped.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from typing import Any, Optional

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from backend.database.session import get_db_session
from backend.middleware.exceptions import build_error_response
from backend.monitoring.logging import request_id_ctx
from backend.repositories.db_repositories import (
    ClientProfileRepository,
    OrganizationRepository,
)
from backend.security.block_manager import BlockManager
from backend.security.risk_scorer import RiskScorer
from backend.security.threat_service import ThreatService


class ThreatDetectionMiddleware(BaseHTTPMiddleware):
    """ASGI middleware that runs threat detection on every request.

    Placed after rate-limiting in the middleware stack so that rate-limit
    decisions (quota consumed, is_rate_limited) are available to the threat
    detector via ``request.state``.
    """

    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)

    async def _resolve_default_tenant(
        self,
        request: Request,
    ) -> Optional[tuple[Any, Any]]:
        """Resolve the default system organization and client profile."""
        db_manager = getattr(request.app.state, "db_manager", None)
        if db_manager is None:
            return None
        try:
            async for session in get_db_session(request):
                org_repo = OrganizationRepository(session)
                client_repo = ClientProfileRepository(session)
                org = await org_repo.get_by_slug("default-org")
                if org is None:
                    org = await org_repo.create(
                        name="AegisGate Default Organization",
                        slug="default-org",
                    )
                profile = await client_repo.get_or_create(
                    organization_id=org.id,
                    identifier_hash="system-default",
                    identifier_type="system",
                )
                return org.id, profile
        except Exception:
            return None

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        start = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)

        db_manager = getattr(request.app.state, "db_manager", None)
        event_dispatcher = getattr(request.app.state, "event_dispatcher", None)
        detector = getattr(request.app.state, "threat_detector", None)

        result: Optional[Any] = None

        if db_manager is None or detector is None or event_dispatcher is None:
            response.headers["X-AegisGate-Threat-Evaluation"] = "skipped"
            response.headers["X-Request-ID"] = getattr(
                request.state, "request_id", request_id_ctx.get()
            )
            return response

        # Resolve organization and client profile for this request.
        org_id = getattr(request.state, "organization_id", None)
        client_profile = getattr(request.state, "client_profile", None)

        if org_id is None or client_profile is None:
            resolved = await self._resolve_default_tenant(request)
            if resolved is None:
                response.headers["X-AegisGate-Threat-Evaluation"] = "skipped"
                response.headers["X-Request-ID"] = getattr(
                    request.state, "request_id", request_id_ctx.get()
                )
                return response
            org_id, client_profile = resolved

        # Build per-request threat service inside a database session.
        async for session in get_db_session(request):
            client_repo = ClientProfileRepository(session)
            scorer = RiskScorer(
                session_factory=db_manager.session_factory,
                client_profile_repo=client_repo,
            )
            block_manager = BlockManager(client_profile_repo=client_repo)
            threat_service = ThreatService(
                detector=detector,
                scorer=scorer,
                block_manager=block_manager,
                event_dispatcher=event_dispatcher,
                client_profile_repo=client_repo,
                db_manager=db_manager,
            )

            # Gather threat context from request state (populated by rate-limit middleware).
            failed_login_attempts = getattr(request.state, "failed_login_attempts", 0)
            quota_consumed_ratio = getattr(request.state, "quota_consumed_ratio", 0.0)
            is_rate_limited = getattr(request.state, "is_rate_limited", False)
            current_window_requests = getattr(
                request.state, "current_window_requests", 0
            )
            baseline_requests = getattr(request.state, "baseline_requests", 0)

            result = await threat_service.evaluate_request(
                request=request,
                response=response,
                organization_id=org_id,
                client_profile=client_profile,
                failed_login_attempts=failed_login_attempts,
                quota_consumed_ratio=quota_consumed_ratio,
                is_rate_limited=is_rate_limited,
                current_window_requests=current_window_requests,
                baseline_requests=baseline_requests,
                latency_ms=elapsed_ms,
            )
            break

        if result is None:
            response.headers["X-AegisGate-Threat-Evaluation"] = "skipped"
            response.headers["X-Request-ID"] = getattr(
                request.state, "request_id", request_id_ctx.get()
            )
            return response

        # Attach threat context to response headers.
        response.headers["X-AegisGate-Risk-Score"] = str(
            round(result.risk_score_result.new_score, 1)
        )
        response.headers["X-AegisGate-Mitigation"] = result.mitigation_action
        response.headers["X-AegisGate-Threat-Evaluation"] = "completed"
        response.headers["X-Request-ID"] = getattr(
            request.state, "request_id", request_id_ctx.get()
        )

        if result.should_respond_429:
            request_id = getattr(request.state, "request_id", request_id_ctx.get())
            return JSONResponse(
                status_code=429,
                content=build_error_response(
                    request_id=request_id,
                    code="CLIENT_TEMPORARILY_BLOCKED",
                    message=(
                        f"Client temporarily blocked due to elevated risk score "
                        f"({result.risk_score_result.new_score:.0f}/100)."
                    ),
                    details={
                        "risk_score": round(result.risk_score_result.new_score, 1),
                        "threshold": result.risk_score_result.threshold,
                        "reason_code": result.risk_score_result.reason_code,
                        "retry_after": 3600,
                    },
                ),
                headers={
                    "Retry-After": "3600",
                    "X-Request-ID": request_id,
                    "X-AegisGate-Risk-Score": str(
                        round(result.risk_score_result.new_score, 1)
                    ),
                    "X-AegisGate-Mitigation": "block",
                },
            )

        return response
