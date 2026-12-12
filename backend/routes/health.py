"""Liveness and readiness probe routes."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Request

from backend.config import get_settings
from backend.middleware.exceptions import _get_request_id
from backend.schemas.common import HealthStatus, build_success_response

router = APIRouter(tags=["Health"])


@router.get("/health/live", summary="Liveness probe")
async def liveness(request: Request) -> dict[str, Any]:
    """Return process liveness status."""
    settings = get_settings()
    started_at: float = getattr(request.app.state, "started_at", time.monotonic())
    uptime = round(max(0.0, time.monotonic() - started_at), 3)
    payload = HealthStatus(
        service=settings.app_name,
        status="alive",
        environment=settings.env,
        version=settings.app_version,
        uptime_seconds=uptime,
        checks={"process": "ok"},
    )
    return build_success_response(_get_request_id(request), payload.model_dump())


@router.get("/health/ready", summary="Readiness probe")
async def readiness(request: Request) -> dict[str, Any]:
    """Return service readiness across foundational components."""
    settings = get_settings()
    started_at: float = getattr(request.app.state, "started_at", time.monotonic())
    uptime = round(max(0.0, time.monotonic() - started_at), 3)
    is_ready: bool = getattr(request.app.state, "is_ready", True)
    store = getattr(request.app.state, "rate_limit_store", None)
    store_status = "unconfigured"
    redis_status = "not_configured"
    if store is not None:
        health_info = await store.health_check()
        store_status = f"{health_info.get('backend', 'unknown')}:{health_info.get('status', 'ok')}"
        if "primary" in health_info:
            redis_status = health_info["primary"].get("status", "unknown")
        elif health_info.get("backend") == "redis":
            redis_status = health_info.get("status", "unknown")
    db_manager = getattr(request.app.state, "db_manager", None)
    db_status = "not_configured"
    if db_manager is not None:
        db_health = await db_manager.health_check()
        db_status = db_health.get("status", "unknown")

    checks = {
        "api": "ready" if is_ready else "starting",
        "rate_limit_store": store_status,
        "redis": redis_status,
        "database": db_status,
    }
    payload = HealthStatus(
        service=settings.app_name,
        status="ready" if is_ready else "not_ready",
        environment=settings.env,
        version=settings.app_version,
        uptime_seconds=uptime,
        checks=checks,
    )
    return build_success_response(_get_request_id(request), payload.model_dump())
