"""Centralized application exceptions and FastAPI exception handlers."""

from __future__ import annotations

import logging
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from backend.monitoring.logging import request_id_ctx
from backend.schemas.common import build_error_response
from backend.storage.base import StorageUnavailableError

logger = logging.getLogger(__name__)


class AppError(Exception):
    """Base domain exception mapped to standardized JSON error responses."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        details: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details
        self.headers = headers


def _get_request_id(request: Request) -> str:
    return getattr(request.state, "request_id", None) or request_id_ctx.get()


def register_exception_handlers(app: FastAPI) -> None:
    """Attach centralized exception handlers to the FastAPI application."""

    @app.exception_handler(StorageUnavailableError)
    async def handle_storage_unavailable(
        request: Request, exc: StorageUnavailableError
    ) -> JSONResponse:
        request_id = _get_request_id(request)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=build_error_response(
                request_id=request_id,
                code="STORAGE_UNAVAILABLE",
                message=str(exc),
                details={"retry_after": exc.retry_after},
            ),
            headers={"Retry-After": str(exc.retry_after), "X-Request-ID": request_id},
        )

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        request_id = _get_request_id(request)
        logger.warning(
            "Application error occurred",
            extra={"code": exc.code, "status_code": exc.status_code, "path": request.url.path},
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=build_error_response(
                request_id=request_id,
                code=exc.code,
                message=exc.message,
                details=exc.details,
            ),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        request_id = _get_request_id(request)
        sanitized_errors = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": err.get("msg", "Invalid input"),
                "type": err.get("type", "value_error"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=build_error_response(
                request_id=request_id,
                code="VALIDATION_ERROR",
                message="Request validation failed.",
                details={"errors": sanitized_errors},
            ),
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        request_id = _get_request_id(request)
        detail_msg = exc.detail if isinstance(exc.detail, str) else "HTTP request error."
        return JSONResponse(
            status_code=exc.status_code,
            content=build_error_response(
                request_id=request_id,
                code=f"HTTP_{exc.status_code}",
                message=detail_msg,
            ),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        request_id = _get_request_id(request)
        logger.exception(
            "Unhandled internal exception",
            extra={"path": request.url.path, "method": request.method},
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=build_error_response(
                request_id=request_id,
                code="INTERNAL_SERVER_ERROR",
                message="An unexpected internal error occurred.",
            ),
        )
