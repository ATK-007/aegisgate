"""OpenTelemetry instrumentation for AegisGate.

Configures the OpenTelemetry SDK with FastAPI instrumentation and exports
traces via OTLP. Tracing can be disabled via ``AEGIS_OTEL_ENABLED=false``
(the default) to avoid overhead in environments without a collector.
"""

from __future__ import annotations

import logging
from typing import Optional

logger = logging.getLogger(__name__)

_OTEL_CONFIGURED = False


def is_otel_enabled() -> bool:
    """Return True if OpenTelemetry tracing is enabled via env/settings."""
    from backend.config import get_settings

    settings = get_settings()
    return settings.otel_enabled if hasattr(settings, "otel_enabled") else False


def configure_otel() -> Optional[object]:
    """Initialize the OpenTelemetry SDK and FastAPI instrumentation.

    Returns the TracerProvider if configured successfully, or None if
    OpenTelemetry is disabled or dependencies are missing.
    """
    global _OTEL_CONFIGURED

    if _OTEL_CONFIGURED:
        return None

    if not is_otel_enabled():
        logger.info("OpenTelemetry tracing disabled (AEGIS_OTEL_ENABLED=false).")
        _OTEL_CONFIGURED = True
        return None

    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
            OTLPSpanExporter,
        )
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError as exc:
        logger.warning("OpenTelemetry dependencies not installed: %s", exc)
        _OTEL_CONFIGURED = True
        return None

    from backend.config import get_settings

    settings = get_settings()

    resource = Resource.create(
        {
            "service.name": settings.app_name,
            "service.version": settings.app_version,
            "deployment.environment": settings.env,
        }
    )

    provider = TracerProvider(resource=resource)

    exporter = OTLPSpanExporter(
        endpoint=settings.otel_exporter_otlp_endpoint,
    )
    processor = BatchSpanProcessor(exporter)
    provider.add_span_processor(processor)

    trace.set_tracer_provider(provider)

    # Instrument FastAPI
    try:
        FastAPIInstrumentor.instrument()
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("Failed to instrument FastAPI with OpenTelemetry: %s", exc)

    _OTEL_CONFIGURED = True
    logger.info(
        "OpenTelemetry tracing enabled",
        extra={"endpoint": settings.otel_exporter_otlp_endpoint},
    )
    return provider


def shutdown_otel() -> None:
    """Shut down the OpenTelemetry SDK and flush remaining spans."""
    global _OTEL_CONFIGURED
    if not _OTEL_CONFIGURED:
        return
    try:
        from opentelemetry import trace

        provider = trace.get_tracer_provider()
        if hasattr(provider, "shutdown"):
            provider.shutdown()
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("Error shutting down OpenTelemetry: %s", exc)
    _OTEL_CONFIGURED = False
