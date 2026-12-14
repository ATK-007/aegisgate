"""FastAPI application entry point and lifecycle management for AegisGate."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.alerts.alert_manager import AlertManager
from backend.alerts.notifier import AlertNotifier
from backend.algorithms.base import AlgorithmType
from backend.algorithms.engine import RateLimiterEngine
from backend.config import Settings, get_settings
from backend.database.event_writer import AsyncEventDispatcher
from backend.database.session import DatabaseManager
from backend.middleware.exceptions import register_exception_handlers
from backend.middleware.rate_limit import RateLimitMiddleware
from backend.middleware.security import (
    BodySizeLimitMiddleware,
    RequestContextMiddleware,
    RequestTimeoutMiddleware,
    SecurityHeadersMiddleware,
)
from backend.middleware.threat_detection import ThreatDetectionMiddleware
from backend.monitoring.logging import configure_logging
from backend.monitoring.metrics import APP_INFO as METRICS_APP_INFO
from backend.monitoring.otel import configure_otel, shutdown_otel
from backend.policies.models import PolicyRegistry, PolicyScope, RateLimitPolicy
from backend.policies.policy_simulator import PolicySimulator
from backend.policies.shadow_mode import ShadowModeWrapper
from backend.repositories.demo_repository import DemoCatalogRepository, DemoUserRepository
from backend.routes.adaptive import router as adaptive_router
from backend.routes.api_keys import router as api_keys_router
from backend.routes.audit import router as audit_router
from backend.routes.auth import router as auth_router
from backend.routes.demo import router as demo_router
from backend.routes.events import publish_event
from backend.routes.events import router as events_router
from backend.routes.health import router as health_router
from backend.routes.metrics import router as metrics_router
from backend.routes.policy_approvals import router as policy_approvals_router
from backend.routes.reports import router as reports_router
from backend.routes.threats import router as threats_router
from backend.security.adaptive_limiter import AdaptiveLimiter
from backend.security.threat_detector import ThreatDetector
from backend.storage.base import FailurePolicy, RateLimitStore
from backend.storage.memory_store import MemoryRateLimitStore
from backend.storage.redis_store import RedisRateLimitStore
from backend.storage.resilient_store import CircuitBreaker, ResilientRateLimitStore

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage startup initialization and graceful shutdown."""
    settings: Settings = app.state.settings
    settings.validate_security_posture()

    # Initialize Prometheus application info
    METRICS_APP_INFO.info(
        {"app_name": settings.app_name, "version": settings.app_version, "env": settings.env}
    )

    # Configure OpenTelemetry tracing
    configure_otel()

    # Initialize alert manager + notifier
    webhook_allowlist = (
        set(x.strip() for x in settings.alert_webhook_allowlist.split(",") if x.strip())
        if settings.alert_webhook_allowlist
        else set()
    )
    notifier = AlertNotifier(
        webhook_allowlist=webhook_allowlist,
        smtp_host=settings.smtp_host or None,
        smtp_port=settings.smtp_port,
        smtp_from=settings.smtp_from or None,
    )
    app.state.alert_notifier = notifier

    # Initialize alert manager with the notifier
    alert_manager = AlertManager(notifier=notifier)
    app.state.alert_manager = alert_manager

    # Wire event publisher callback on the dispatcher (WebSocket/SSE broadcast)
    dispatcher: Optional[AsyncEventDispatcher] = getattr(app.state, "event_dispatcher", None)
    if dispatcher is not None:
        dispatcher._event_publisher = publish_event
        dispatcher.start()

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
        if dispatcher is not None:
            await dispatcher.stop()
        # Shutdown notifier
        try:
            await notifier.close()
        except Exception as exc:  # noqa: S110
            logger.warning("Notifier shutdown failed: %s", exc)
        # Shutdown OpenTelemetry
        shutdown_otel()
        db_manager: Optional[DatabaseManager] = getattr(app.state, "db_manager", None)
        if db_manager is not None and getattr(app.state, "owns_db_manager", False):
            await db_manager.dispose()
        redis_primary = getattr(app.state, "redis_store", None)
        if redis_primary is not None:
            await redis_primary.close()
        logger.info("AegisGate backend shutting down")


def build_default_policy_registry(settings: Settings) -> PolicyRegistry:
    """Initialize default global, group, and endpoint rate-limiting policies."""
    registry = PolicyRegistry(exempt_paths=settings.exempt_paths)
    registry.register(
        RateLimitPolicy(
            id="global_default",
            name="Global Default Protection",
            scope=PolicyScope.GLOBAL,
            algorithm=AlgorithmType(settings.default_algorithm),
            quota=settings.default_quota,
            window_seconds=settings.default_window_seconds,
            priority=100,
        )
    )
    registry.register(
        RateLimitPolicy(
            id="auth_endpoints_strict",
            name="Authentication Endpoint Group Limit",
            scope=PolicyScope.ENDPOINT_GROUP,
            scope_target=f"{settings.api_v1_prefix}/auth",
            algorithm=AlgorithmType.SLIDING_WINDOW,
            quota=20,
            window_seconds=60,
            priority=50,
        )
    )
    return registry


def build_rate_limit_store(
    settings: Settings,
) -> tuple[RateLimitStore, Optional[RedisRateLimitStore]]:
    """Build distributed Redis+Resilient store when redis_url is set, else Memory store."""
    fallback = MemoryRateLimitStore(max_keys=settings.memory_fallback_max_keys)
    if not settings.redis_url:
        return fallback, None

    redis_store = RedisRateLimitStore(
        redis_url=settings.redis_url,
        timeout_seconds=settings.redis_timeout_seconds,
        max_connections=settings.redis_pool_max_connections,
    )
    breaker = CircuitBreaker(
        failure_threshold=settings.redis_circuit_breaker_threshold,
        recovery_seconds=settings.redis_circuit_breaker_recovery_seconds,
    )
    resilient = ResilientRateLimitStore(
        primary=redis_store,
        fallback=fallback,
        circuit_breaker=breaker,
        default_policy=FailurePolicy(settings.failure_policy),
        sensitive_policy=FailurePolicy(settings.sensitive_failure_policy),
    )
    return resilient, redis_store


def create_app(
    custom_settings: Optional[Settings] = None,
    custom_rate_limit_store: Optional[RateLimitStore] = None,
    custom_db_manager: Optional[DatabaseManager] = None,
) -> FastAPI:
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
    if custom_rate_limit_store is not None:
        rate_limit_store: RateLimitStore = custom_rate_limit_store
        redis_store: Optional[RedisRateLimitStore] = None
    else:
        rate_limit_store, redis_store = build_rate_limit_store(settings)
    app.state.redis_store = redis_store
    app.state.rate_limit_store = rate_limit_store
    app.state.rate_limiter_engine = RateLimiterEngine(store=rate_limit_store)
    app.state.policy_registry = build_default_policy_registry(settings)

    # Step 9: Adaptive rate limiting, shadow mode, and policy simulation
    app.state.adaptive_limiter = AdaptiveLimiter()
    app.state.shadow_wrapper = ShadowModeWrapper(
        engine=app.state.rate_limiter_engine,
        store=rate_limit_store,
    )
    app.state.policy_simulator = PolicySimulator(
        engine=app.state.rate_limiter_engine,
        store=rate_limit_store,
        adaptive_limiter=app.state.adaptive_limiter,
    )

    # Threat detection components (Step 8)
    app.state.threat_detector = ThreatDetector()

    db_manager: Optional[DatabaseManager] = custom_db_manager
    owns_db = False
    if db_manager is None and settings.database_url:
        db_manager = DatabaseManager(
            database_url=settings.database_url,
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            echo=settings.db_echo,
        )
        owns_db = True
    app.state.db_manager = db_manager
    app.state.owns_db_manager = owns_db
    app.state.event_dispatcher = (
        AsyncEventDispatcher(
            db_manager=db_manager,
            maxsize=settings.event_queue_maxsize,
            flush_interval_seconds=settings.event_flush_interval_seconds,
        )
        if db_manager is not None
        else None
    )

    register_exception_handlers(app)

    # Middleware execution order (outermost = added last):
    # RequestContext -> SecurityHeaders -> CORS -> RateLimit ->
    # ThreatDetection -> RequestTimeout -> BodySizeLimit
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_request_body_bytes)
    app.add_middleware(RequestTimeoutMiddleware, timeout_seconds=settings.request_timeout_seconds)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(ThreatDetectionMiddleware)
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
    app.include_router(auth_router, prefix=settings.api_v1_prefix)
    app.include_router(api_keys_router, prefix=settings.api_v1_prefix)
    app.include_router(threats_router, prefix=settings.api_v1_prefix)
    app.include_router(adaptive_router, prefix=settings.api_v1_prefix)
    app.include_router(metrics_router)
    app.include_router(events_router, prefix=settings.api_v1_prefix)
    app.include_router(audit_router, prefix=settings.api_v1_prefix)
    app.include_router(reports_router, prefix=settings.api_v1_prefix)
    app.include_router(policy_approvals_router, prefix=settings.api_v1_prefix)

    return app


app = create_app()
