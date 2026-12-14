"""Prometheus metrics collectors with low-cardinality labels.

All metrics use the prometheus_client library and are exposed via the
``/metrics`` endpoint (see ``backend/routes/metrics.py``). Label cardinality
is kept low to avoid Prometheus memory bloat: tenant_id is NOT used as a label
(each tenant runs its own gateway or uses federation), and only coarse
dimensions (method, endpoint_group, algorithm, severity) are used.
"""

from __future__ import annotations

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    Histogram,
    Info,
    generate_latest,
)

# ---------------------------------------------------------------------------
# Application info
# ---------------------------------------------------------------------------
APP_INFO = Info(
    "aegisgate_app_info",
    "AegisGate application metadata",
)

# ---------------------------------------------------------------------------
# HTTP request metrics
# ---------------------------------------------------------------------------
HTTP_REQUESTS_TOTAL = Counter(
    "aegisgate_http_requests_total",
    "Total HTTP requests by method, endpoint group, and status code.",
    ["method", "endpoint_group", "status_code"],
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "aegisgate_http_request_duration_seconds",
    "HTTP request duration in seconds by method and endpoint group.",
    ["method", "endpoint_group"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

HTTP_REQUEST_BODY_BYTES_TOTAL = Counter(
    "aegisgate_http_request_body_bytes_total",
    "Total request body bytes received.",
    ["method", "endpoint_group"],
)

# ---------------------------------------------------------------------------
# Rate limiting metrics
# ---------------------------------------------------------------------------
RATE_LIMIT_REQUESTS_TOTAL = Counter(
    "aegisgate_rate_limit_requests_total",
    "Total rate-limit evaluations by algorithm, scope, and outcome.",
    ["algorithm", "scope", "outcome"],
)

RATE_LIMIT_REMAINING = Gauge(
    "aegisgate_rate_limit_remaining",
    "Current remaining quota by policy and scope.",
    ["policy_id", "scope"],
)

RATE_LIMIT_BLOCKED_CLIENTS = Gauge(
    "aegisgate_rate_limit_blocked_clients",
    "Number of clients currently blocked by rate limiting or threat detection.",
    ["reason"],
)

# ---------------------------------------------------------------------------
# Threat detection / security event metrics
# ---------------------------------------------------------------------------
SECURITY_EVENTS_TOTAL = Counter(
    "aegisgate_security_events_total",
    "Total security events by event type and severity.",
    ["event_type", "severity", "mitigation_action"],
)

CLIENT_RISK_SCORE = Gauge(
    "aegisgate_client_risk_score",
    "Current risk score (0-100) by client identifier hash prefix.",
    ["client_id_prefix"],
)

CLIENT_RISK_SCORE_HIGH_TOTAL = Counter(
    "aegisgate_client_risk_score_high_total",
    "Total times a client risk score crossed the blocking threshold.",
)

# ---------------------------------------------------------------------------
# Adaptive rate limiting metrics
# ---------------------------------------------------------------------------
ADAPTIVE_MULTIPLIER = Gauge(
    "aegisgate_adaptive_multiplier",
    "Current adaptive quota multiplier by client identifier hash prefix.",
    ["client_id_prefix"],
)

ADAPTIVE_MULTIPLIER_CHANGES_TOTAL = Counter(
    "aegisgate_adaptive_multiplier_changes_total",
    "Total number of adaptive multiplier adjustments.",
    ["direction"],
)

# ---------------------------------------------------------------------------
# Shadow mode metrics
# ---------------------------------------------------------------------------
SHADOW_MODE_DECISIONS_TOTAL = Counter(
    "aegisgate_shadow_mode_decisions_total",
    "Total shadow-mode policy evaluations by outcome.",
    ["outcome"],
)

SHADOW_MODE_POLICIES = Gauge(
    "aegisgate_shadow_mode_policies",
    "Number of policies currently in shadow mode.",
)

# ---------------------------------------------------------------------------
# Circuit breaker / resilience metrics
# ---------------------------------------------------------------------------
CIRCUIT_BREAKER_STATE = Gauge(
    "aegisgate_circuit_breaker_state",
    "Circuit breaker state (0=closed, 1=open, 2=half_open) by backend.",
    ["backend"],
)

CIRCUIT_BREAKER_TRIPS_TOTAL = Counter(
    "aegisgate_circuit_breaker_trips_total",
    "Total circuit breaker trips by backend.",
    ["backend"],
)

STORAGE_FALLBACK_REQUESTS_TOTAL = Counter(
    "aegisgate_storage_fallback_requests_total",
    "Total requests served by local fallback storage by backend.",
    ["backend"],
)

# ---------------------------------------------------------------------------
# Database / persistence metrics
# ---------------------------------------------------------------------------
DB_CONNECTIONS_ACTIVE = Gauge(
    "aegisgate_db_connections_active",
    "Number of active database connections.",
)

DB_QUERIES_TOTAL = Counter(
    "aegisgate_db_queries_total",
    "Total database queries by operation type.",
    ["operation"],
)

DB_QUERY_DURATION_SECONDS = Histogram(
    "aegisgate_db_query_duration_seconds",
    "Database query duration in seconds.",
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0),
)

EVENT_DISPATCHER_QUEUE_SIZE = Gauge(
    "aegisgate_event_dispatcher_queue_size",
    "Number of items pending in the async event dispatcher queue.",
)

EVENT_DISPATCHER_DROPPED_TOTAL = Counter(
    "aegisgate_event_dispatcher_dropped_total",
    "Total events dropped due to a full dispatcher queue.",
)

# ---------------------------------------------------------------------------
# Alert metrics
# ---------------------------------------------------------------------------
ALERTS_TOTAL = Counter(
    "aegisgate_alerts_total",
    "Total alerts fired by alert name and severity.",
    ["alert_name", "severity"],
)

ALERT_NOTIFICATIONS_TOTAL = Counter(
    "aegisgate_alert_notifications_total",
    "Total alert notifications sent by destination type and outcome.",
    ["destination_type", "outcome"],
)


def info(app_name: str, version: str, env: str) -> None:
    """Record static application metadata."""
    APP_INFO.info({"app_name": app_name, "version": version, "env": env})


def generate_metrics() -> str:
    """Return the latest Prometheus text-format metrics payload."""
    return generate_latest().decode("utf-8")


def metrics_content_type() -> str:
    """Return the Prometheus text-format content type."""
    return CONTENT_TYPE_LATEST
