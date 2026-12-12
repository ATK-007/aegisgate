"""Foundational versioned API endpoints for auth and protected demo resources."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, Query, Request, status

from backend.algorithms.base import AlgorithmType
from backend.middleware.exceptions import _get_request_id
from backend.policies.decorators import rate_limit
from backend.policies.dependencies import rate_limit_dependency
from backend.repositories.demo_repository import DemoCatalogRepository, DemoUserRepository
from backend.schemas.common import build_success_response
from backend.schemas.demo import (
    DemoLoginRequest,
    DemoRegisterRequest,
    HeavyComputeRequest,
)
from backend.services.demo_service import DemoAuthService, DemoResourceService

router = APIRouter(tags=["Foundational Demo API"])


def get_auth_service(request: Request) -> DemoAuthService:
    """Resolve DemoAuthService backed by application-scoped user repository."""
    repo: DemoUserRepository = request.app.state.demo_user_repo
    return DemoAuthService(repo)


def get_resource_service(request: Request) -> DemoResourceService:
    """Resolve DemoResourceService backed by application-scoped catalog repository."""
    repo: DemoCatalogRepository = request.app.state.demo_catalog_repo
    return DemoResourceService(repo)


@router.post(
    "/auth/register",
    status_code=status.HTTP_201_CREATED,
    summary="Register a foundational user account",
)
async def register_user(
    payload: DemoRegisterRequest,
    request: Request,
    service: DemoAuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    """Register a user with Argon2id password hashing."""
    user = service.register_user(payload)
    return build_success_response(_get_request_id(request), user.model_dump(mode="json"))


@router.post("/auth/login", summary="Verify user credentials")
async def login_user(
    payload: DemoLoginRequest,
    request: Request,
    service: DemoAuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    """Authenticate user credentials against stored Argon2id hash."""
    result = service.authenticate_user(payload)
    return build_success_response(_get_request_id(request), result.model_dump(mode="json"))


@router.get("/demo/data", summary="Retrieve paginated security telemetry records")
async def get_demo_data(
    request: Request,
    category: Optional[str] = Query(default=None, max_length=64),
    limit: int = Query(default=10, ge=1, le=50),
    offset: int = Query(default=0, ge=0, le=1000),
    service: DemoResourceService = Depends(get_resource_service),
) -> dict[str, Any]:
    """Return paginated security records."""
    data = service.get_data(category=category, limit=limit, offset=offset)
    return build_success_response(_get_request_id(request), data.model_dump(mode="json"))


@router.get(
    "/demo/search",
    summary="Search security telemetry records",
    dependencies=[
        Depends(
            rate_limit_dependency(
                quota=30,
                window_seconds=60,
                algorithm=AlgorithmType.SLIDING_WINDOW,
                cost=2,
                policy_id="demo_search_weighted",
            )
        )
    ],
)
async def search_demo_data(
    request: Request,
    q: str = Query(min_length=1, max_length=100),
    limit: int = Query(default=10, ge=1, le=50),
    service: DemoResourceService = Depends(get_resource_service),
) -> dict[str, Any]:
    """Search security records by keyword."""
    result = service.search_data(query=q, limit=limit)
    return build_success_response(_get_request_id(request), result.model_dump(mode="json"))


@router.post("/demo/heavy-compute", summary="Execute bounded resource-intensive operation")
@rate_limit(
    quota=20,
    window_seconds=60,
    algorithm=AlgorithmType.TOKEN_BUCKET,
    cost=2,
    policy_id="demo_heavy_compute_bucket",
)
async def heavy_compute(
    payload: HeavyComputeRequest,
    request: Request,
    service: DemoResourceService = Depends(get_resource_service),
) -> dict[str, Any]:
    """Run bounded SHA-256 iterative workload to simulate costly API operations."""
    result = service.run_heavy_compute(payload)
    return build_success_response(_get_request_id(request), result.model_dump(mode="json"))
