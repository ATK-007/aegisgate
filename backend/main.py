"""FastAPI application entry point and lifecycle management for AegisGate."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.config import Settings, get_settings
from backend.middleware.exceptions import register_exception_handlers
from backend.middleware.security import (
    BodySizeLimitMiddleware,
    RequestContextMiddleware,
    RequestTimeoutMiddleware,
    SecurityHeadersMiddleware,
)
from backend.monitoring.logging import configure_logging
from backend.repositories.demo_repository import DemoCatalogRepository, DemoUserRepository
from backend.routes.demo import router as demo_router
from backend.routes.health import router as health_router

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage startup initialization and graceful shutdown."""
    settings: Settings = app.state.settings
    settings.validate_security_posture()
    app.state.started_at = time.monotonic()
    app.state.is_ready = True
    logger.info(
        "AegisGate backend started",
        extra={"env": settings.env, "version": settings.app_version},
    )
    try:
        yield
    finally:
        app.state.is_ready = False
        logger.info("AegisGate backend shutting down")


def create_app(custom_settings: Optional[Settings] = None) -> FastAPI:
    """Create and configure a modular FastAPI application instance."""
    settings = custom_settings or get_settings()
    configure_logging(settings.log_level)

    app = FastAPI(
        title=f"{settings.app_name} API",
        description="Intelligent API Security & Adaptive Rate Limiting Platform.",
        version=settings.app_version,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    app.state.settings = settings
    app.state.started_at = time.monotonic()
    app.state.is_ready = False
    app.state.demo_user_repo = DemoUserRepository()
    app.state.demo_catalog_repo = DemoCatalogRepository()

    register_exception_handlers(app)

    # Middleware execution order (outermost = added last):
    # RequestContext -> SecurityHeaders -> CORS -> RequestTimeout -> BodySizeLimit -> Routes
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_request_body_bytes)
    app.add_middleware(RequestTimeoutMiddleware, timeout_seconds=settings.request_timeout_seconds)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware)

    app.include_router(health_router)
    app.include_router(demo_router, prefix=settings.api_v1_prefix)

    return app


app = create_app()
