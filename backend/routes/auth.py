"""JWT-based authentication routes: register, login, refresh, me, logout."""

from __future__ import annotations

from typing import Any, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request, Response, status

from backend.database.models import User
from backend.middleware.exceptions import AppError
from backend.policies.auth_dependencies import (
    get_auth_service,
    get_current_user,
    require_admin,
)
from backend.schemas.auth import (
    LoginRequest,
    MeResponse,
    RegisterRequest,
)
from backend.security.auth_service import AuthService
from backend.security.fingerprint import extract_client_ip
from backend.security.jwt import (
    decode_token,
    extract_bearer_token,
)
from backend.security.rbac import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_READONLY,
)

router = APIRouter(tags=["Authentication"])


def _get_client_ip(request: Request) -> str:
    return extract_client_ip(request)


def _get_user_agent(request: Request) -> str:
    return request.headers.get("user-agent", "unknown")


@router.post(
    "/auth/register",
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
async def register_user(
    payload: RegisterRequest,
    request: Request,
    service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    """Register a new user with Argon2id password hashing and issue JWT tokens."""
    user, access_token, refresh_token = await service.register_user(
        payload=payload,
        client_ip=_get_client_ip(request),
        user_agent=_get_user_agent(request),
    )
    response = service.build_token_response(user, access_token, refresh_token)
    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": response.model_dump(mode="json"),
    }


@router.post("/auth/login", summary="Authenticate and issue JWT access/refresh tokens")
async def login_user(
    payload: LoginRequest,
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    """Verify credentials and return JWT access + refresh tokens."""
    user, access_token, refresh_token = await service.authenticate_user(
        payload=payload,
        client_ip=_get_client_ip(request),
        user_agent=_get_user_agent(request),
    )
    token_response = service.build_token_response(user, access_token, refresh_token)

    # Set HttpOnly cookies for token storage (optional, clients can also use Authorization header).
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=False,  # Set True in production with HTTPS
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=False,
        samesite="lax",
        path="/api/v1/auth/refresh",
    )

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": token_response.model_dump(mode="json"),
    }


@router.post("/auth/refresh", summary="Refresh access token using a refresh token")
async def refresh_token(
    request: Request,
    response: Response,
    refresh_token_value: Optional[str] = Header(default=None, alias="X-Refresh-Token"),
    service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    """Rotate the refresh token and issue a new access token."""
    token = refresh_token_value or extract_bearer_token(
        request.headers.get("Authorization")
    )
    if not token:
        # Try cookie
        token = request.cookies.get("refresh_token")

    if not token:
        raise AppError(
            code="MISSING_TOKEN",
            message="Refresh token is required.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    access_token, new_refresh_token = await service.refresh_access_token(token)

    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=False,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key="refresh_token",
        value=new_refresh_token,
        httponly=True,
        secure=False,
        samesite="lax",
        path="/api/v1/auth/refresh",
    )

    # Resolve user for response body.
    payload = decode_token(access_token)
    user = await service.get_current_user(UUID(payload["sub"]))
    token_response = service.build_token_response(user, access_token, new_refresh_token)

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": token_response.model_dump(mode="json"),
    }


@router.get("/auth/me", summary="Get the current authenticated user")
async def get_me(
    current_user: User = Depends(get_current_user),
    service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    """Return the authenticated user's public profile."""
    return {
        "status": "ok",
        "request_id": "",
        "data": MeResponse(user=service.user_to_public(current_user)).model_dump(mode="json"),
    }


@router.post("/auth/logout", summary="Logout and clear token cookies")
async def logout_user(
    response: Response,
) -> dict[str, Any]:
    """Clear authentication cookies."""
    response.delete_cookie(key="access_token", path="/")
    response.delete_cookie(key="refresh_token", path="/api/v1/auth/refresh")
    return {
        "status": "ok",
        "request_id": "",
        "data": {"message": "Logged out successfully."},
    }


@router.get(
    "/auth/roles",
    summary="List available RBAC roles",
    dependencies=[Depends(require_admin)],
)
async def list_roles() -> dict[str, Any]:
    """Return the canonical RBAC roles and their descriptions (admin only)."""
    return {
        "status": "ok",
        "request_id": "",
        "data": {
            "roles": [
                {
                    "name": ROLE_ADMIN,
                    "description": "Full organization administration and policy control.",
                    "permissions": ["*"],
                },
                {
                    "name": ROLE_ANALYST,
                    "description": "Security operations analyst with incident & block management.",
                    "permissions": ["read:*", "clients:block", "alerts:ack", "policies:simulate"],
                },
                {
                    "name": ROLE_READONLY,
                    "description": "Read-only SOC visibility.",
                    "permissions": ["read:*"],
                },
            ]
        },
    }


@router.get(
    "/auth/permissions",
    summary="Get the current user's permissions",
)
async def get_permissions(
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the resolved permissions for the current user."""
    from backend.security.rbac import get_user_permissions

    return {
        "status": "ok",
        "request_id": "",
        "data": {
            "user_id": str(current_user.id),
            "role": current_user.role.name if current_user.role else None,
            "permissions": get_user_permissions(current_user),
        },
    }
