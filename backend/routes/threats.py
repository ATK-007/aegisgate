"""SOC threat detection, risk scoring, and client management routes.

Endpoints:
  GET    /api/v1/threats/overview      - SOC threat overview
  GET    /api/v1/threats/events        - Paginated security events
  GET    /api/v1/threats/incidents     - High-severity incidents
  GET    /api/v1/clients               - Paginated client risk list
  POST   /api/v1/clients/{id}/block    - Manually block a client
  POST   /api/v1/clients/{id}/unblock  - Manually unblock a client
"""

from __future__ import annotations

from typing import Any, Optional
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Path, Query, Request, status

from backend.database.models import User
from backend.database.session import get_db_session
from backend.middleware.exceptions import AppError
from backend.policies.auth_dependencies import get_current_user, require_analyst
from backend.repositories.db_repositories import (
    ClientProfileRepository,
    SecurityEventRepository,
)
from backend.schemas.threats import (
    BlockClientRequest,
    BlockClientResponse,
    SecurityEventsList,
    SecurityEventSummary,
    UnblockClientResponse,
)
from backend.security.block_manager import BlockManager

router = APIRouter(tags=["Threat Detection & SOC"])


@router.get(
    "/threats/overview",
    summary="SOC threat overview dashboard",
    dependencies=[Depends(require_analyst)],
)
async def threats_overview(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return aggregate threat metrics for the SOC dashboard."""
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    # TODO: Query real aggregated metrics from security_events and client_profiles.
    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "total_clients": 0,
            "blocked_clients": 0,
            "high_risk_clients": 0,
            "events_last_24h": 0,
            "critical_events_last_24h": 0,
            "top_threat_types": [],
            "recent_events": [],
        },
    }


@router.get(
    "/threats/events",
    summary="List security events with pagination and filtering",
    dependencies=[Depends(require_analyst)],
)
async def list_security_events(
    request: Request,
    current_user: User = Depends(get_current_user),
    severity: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    endpoint: Optional[str] = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List paginated security events for the current organization."""
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    async for session in get_db_session(request):
        repo = SecurityEventRepository(session)
        page = await repo.list_for_tenant(
            organization_id=org.id,
            severity=severity,
            event_type=event_type,
            endpoint=endpoint,
            limit=limit,
            offset=offset,
        )

        items = [
            SecurityEventSummary(
                id=evt.id,
                request_id=evt.request_id,
                endpoint=evt.endpoint,
                method=evt.method,
                event_type=evt.event_type,
                severity=evt.severity,
                risk_score=evt.risk_score,
                mitigation_action=evt.mitigation_action,
                explanation=evt.explanation,
                occurred_at=evt.occurred_at,
            )
            for evt in page.items
        ]

        return {
            "status": "ok",
            "request_id": getattr(request.state, "request_id", ""),
            "data": SecurityEventsList(
                items=items,
                total=page.total,
                limit=page.limit,
                offset=page.offset,
            ).model_dump(mode="json"),
        }

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": SecurityEventsList(
            items=[], total=0, limit=limit, offset=offset
        ).model_dump(mode="json"),
    }


@router.get(
    "/threats/incidents",
    summary="List high-severity security incidents",
    dependencies=[Depends(require_analyst)],
)
async def list_incidents(
    request: Request,
    current_user: User = Depends(get_current_user),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List critical and high severity security events (incidents)."""
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    async for session in get_db_session(request):
        repo = SecurityEventRepository(session)
        # Fetch high+ severity events as incidents.
        page = await repo.list_for_tenant(
            organization_id=org.id,
            severity="critical",
            limit=limit,
            offset=offset,
        )
        # Also fetch high severity to combine.
        page_high = await repo.list_for_tenant(
            organization_id=org.id,
            severity="high",
            limit=limit,
            offset=offset,
        )

        combined = page.items + page_high.items
        items = [
            SecurityEventSummary(
                id=evt.id,
                request_id=evt.request_id,
                endpoint=evt.endpoint,
                method=evt.method,
                event_type=evt.event_type,
                severity=evt.severity,
                risk_score=evt.risk_score,
                mitigation_action=evt.mitigation_action,
                explanation=evt.explanation,
                occurred_at=evt.occurred_at,
            )
            for evt in combined[:limit]
        ]

        return {
            "status": "ok",
            "request_id": getattr(request.state, "request_id", ""),
            "data": {
                "items": [item.model_dump(mode="json") for item in items],
                "total": len(items),
                "limit": limit,
                "offset": offset,
            },
        }

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {"items": [], "total": 0, "limit": limit, "offset": offset},
    }


@router.get(
    "/clients",
    summary="List client risk profiles for SOC management",
    dependencies=[Depends(require_analyst)],
)
async def list_clients(
    request: Request,
    current_user: User = Depends(get_current_user),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    min_risk: Optional[float] = Query(default=None, ge=0, le=100),
) -> dict[str, Any]:
    """List client profiles with risk scores for SOC review."""
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    # TODO: Query client profiles with optional min_risk filter.
    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "items": [],
            "total": 0,
            "limit": limit,
            "offset": offset,
        },
    }


@router.post(
    "/clients/{client_id}/block",
    summary="Manually block a client profile",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_analyst)],
)
async def block_client(
    request: Request,
    client_id: UUID = Path(..., description="Client profile ID to block"),
    payload: BlockClientRequest = Body(...),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Place a temporary block on a client profile."""
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    async for session in get_db_session(request):
        client_repo = ClientProfileRepository(session)
        profile = await client_repo.get_or_create(
            organization_id=org.id,
            identifier_hash=str(client_id),
            identifier_type="manual_block",
        )

        block_manager = BlockManager(client_profile_repo=client_repo)
        block = await block_manager.block_client(
            organization_id=org.id,
            profile=profile,
            reason=payload.reason,
            duration_seconds=payload.duration_seconds,
            blocked_by=str(current_user.id),
        )

        return {
            "status": "ok",
            "request_id": getattr(request.state, "request_id", ""),
            "data": BlockClientResponse(
                blocked=True,
                client_id=profile.id,
                reason=block.reason,
                expires_at=block.expires_at,
            ).model_dump(mode="json"),
        }

    return {
        "status": "error",
        "request_id": getattr(request.state, "request_id", ""),
        "error": {
            "code": "DATABASE_SESSION_UNAVAILABLE",
            "message": "Database session unavailable.",
        },
    }


@router.post(
    "/clients/{client_id}/unblock",
    summary="Manually unblock (lift block on) a client profile",
    dependencies=[Depends(require_analyst)],
)
async def unblock_client(
    request: Request,
    client_id: UUID = Path(..., description="Client profile ID to unblock"),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Lift an active block on a client profile."""
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    async for session in get_db_session(request):
        client_repo = ClientProfileRepository(session)
        profile = await client_repo.get_or_create(
            organization_id=org.id,
            identifier_hash=str(client_id),
            identifier_type="manual_block",
        )

        block_manager = BlockManager(client_profile_repo=client_repo)
        block = await block_manager.lift_block(
            organization_id=org.id,
            profile=profile,
        )

        if block is None:
            raise AppError(
                code="NO_ACTIVE_BLOCK",
                message="Client has no active block to lift.",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        return {
            "status": "ok",
            "request_id": getattr(request.state, "request_id", ""),
            "data": UnblockClientResponse(
                unblocked=True,
                client_id=profile.id,
            ).model_dump(mode="json"),
        }

    return {
        "status": "error",
        "request_id": getattr(request.state, "request_id", ""),
        "error": {
            "code": "DATABASE_SESSION_UNAVAILABLE",
            "message": "Database session unavailable.",
        },
    }
