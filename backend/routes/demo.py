"""Foundational versioned API endpoints for protected demo resources."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, Query, Request

from backend.algorithms.base import AlgorithmType
from backend.middleware.exceptions import _get_request_id
from backend.policies.decorators import rate_limit
from backend.policies.dependencies import rate_limit_dependency
from backend.repositories.demo_repository import DemoCatalogRepository
from backend.schemas.common import build_success_response
from backend.schemas.demo import (
    HeavyComputeRequest,
)
from backend.services.demo_service import DemoResourceService

router = APIRouter(tags=["Protected Demo API"])


def get_resource_service(request: Request) -> DemoResourceService:
    """Resolve DemoResourceService backed by application-scoped catalog repository."""
    repo: DemoCatalogRepository = request.app.state.demo_catalog_repo
    return DemoResourceService(repo)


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
