"""Prometheus metrics endpoint and OpenTelemetry wiring."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response

from backend.monitoring.metrics import generate_metrics, metrics_content_type

router = APIRouter(tags=["Monitoring"])


@router.get("/metrics", summary="Prometheus metrics endpoint")
async def metrics(request: Request) -> Response:
    """Return Prometheus text-format metrics for scraping.

    Exposes low-cardinality counters, histograms, and gauges covering HTTP
    requests, rate limiting, threat detection, adaptive protection, circuit
    breaker state, database activity, and alerting.
    """
    payload = generate_metrics()
    return Response(
        content=payload,
        media_type=metrics_content_type(),
    )
