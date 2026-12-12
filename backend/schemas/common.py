"""Standardized API response and error envelope schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Generic, Optional, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class ResponseMeta(BaseModel):
    """Metadata attached to every API response."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    extra: Optional[dict[str, Any]] = None


class ApiResponse(BaseModel, Generic[T]):
    """Standardized success response envelope."""

    status: str = "ok"
    request_id: str
    data: T
    meta: ResponseMeta = Field(default_factory=ResponseMeta)


class ErrorDetail(BaseModel):
    """Structured error body."""

    code: str
    message: str
    details: Optional[dict[str, Any]] = None


class ApiErrorResponse(BaseModel):
    """Standardized error response envelope."""

    status: str = "error"
    request_id: str
    error: ErrorDetail
    meta: ResponseMeta = Field(default_factory=ResponseMeta)


class HealthStatus(BaseModel):
    """Health check payload."""

    service: str
    status: str
    environment: str
    version: str
    uptime_seconds: float
    checks: dict[str, str] = Field(default_factory=dict)


def build_success_response(
    request_id: str,
    data: Any,
    extra_meta: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Construct a JSON-serializable standardized success envelope."""
    return {
        "status": "ok",
        "request_id": request_id,
        "data": data,
        "meta": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **({"extra": extra_meta} if extra_meta else {}),
        },
    }


def build_error_response(
    request_id: str,
    code: str,
    message: str,
    details: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Construct a JSON-serializable standardized error envelope."""
    return {
        "status": "error",
        "request_id": request_id,
        "error": {
            "code": code,
            "message": message,
            "details": details,
        },
        "meta": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    }
