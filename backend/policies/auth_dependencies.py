"""FastAPI authentication dependencies: JWT bearer, API key, RBAC, and tenant context."""

from __future__ import annotations

from typing import Optional
from uuid import UUID

from fastapi import Depends, Header, Request, status

from backend.database.models import User
from backend.database.session import get_db_session
from backend.middleware.exceptions import AppError
from backend.repositories.db_repositories import (
    APIKeyRepository,
    ClientProfileRepository,
    OrganizationRepository,
    UserRepository,
)
from backend.security.auth_service import ApiKeyService, AuthService
from backend.security.fingerprint import extract_client_ip
from backend.security.jwt import decode_token, extract_bearer_token
from backend.security.rbac import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_READONLY,
    has_permission,
    user_has_role_or_higher,
)


async def get_auth_service(request: Request) -> AuthService:
    """Resolve an AuthService backed by a request-scoped database session."""
    async for session in get_db_session(request):
        user_repo = UserRepository(session)
        org_repo = OrganizationRepository(session)
        client_profile_repo = ClientProfileRepository(session)
        api_key_repo = APIKeyRepository(session)
        return AuthService(
            session=session,
            user_repo=user_repo,
            org_repo=org_repo,
            client_profile_repo=client_profile_repo,
            api_key_repo=api_key_repo,
        )
    raise RuntimeError("Database session is not available.")


async def get_api_key_service(request: Request) -> ApiKeyService:
    """Resolve an ApiKeyService backed by a request-scoped database session."""
    async for session in get_db_session(request):
        api_key_repo = APIKeyRepository(session)
        org_repo = OrganizationRepository(session)
        return ApiKeyService(
            session=session,
            api_key_repo=api_key_repo,
            org_repo=org_repo,
        )
    raise RuntimeError("Database session is not available.")


async def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    service: AuthService = Depends(get_auth_service),
) -> User:
    """Resolve the current authenticated user from a JWT Bearer token."""

    token = extract_bearer_token(authorization)
    if not token:
        raise AppError(
            code="MISSING_TOKEN",
            message="Authorization header with Bearer token is required.",
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_token(token)
    if payload.get("type") != "access":
        raise AppError(
            code="INVALID_TOKEN",
            message="Token is not an access token.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    subject = payload.get("sub")
    if not subject:
        raise AppError(
            code="INVALID_TOKEN",
            message="Access token is missing a subject.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    try:
        user_id = UUID(subject)
    except (ValueError, TypeError):
        raise AppError(
            code="INVALID_TOKEN",
            message="Access token subject is not a valid UUID.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from None

    return await service.get_current_user(user_id)


async def get_current_api_key(
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    service: ApiKeyService = Depends(get_api_key_service),
) -> object:
    """Resolve the current authenticated API key from the X-API-Key header."""
    if not x_api_key:
        raise AppError(
            code="MISSING_API_KEY",
            message="X-API-Key header is required.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    # API keys are formatted as ak_<urlsafe_token>. Use first 12 chars as prefix.
    key_prefix = x_api_key[:12]
    key = await service.verify_api_key(key_prefix, x_api_key)
    if key is None:
        raise AppError(
            code="INVALID_API_KEY",
            message="Invalid or revoked API key.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    return key


def require_role(role_name: str):
    """Dependency factory: require the current user to have at least the given role."""

    def checker(
        current_user: User = Depends(get_current_user),
    ) -> User:
        if not user_has_role_or_higher(current_user, role_name):
            raise AppError(
                code="INSUFFICIENT_ROLE",
                message=f"Role '{role_name}' or higher is required.",
                status_code=status.HTTP_403_FORBIDDEN,
            )
        return current_user

    return checker


def require_permission(permission: str):
    """Dependency factory: require the current user to have the given permission."""

    def checker(
        current_user: User = Depends(get_current_user),
    ) -> User:
        if not has_permission(current_user, permission):
            raise AppError(
                code="INSUFFICIENT_PERMISSION",
                message=f"Permission '{permission}' is required.",
                status_code=status.HTTP_403_FORBIDDEN,
            )
        return current_user

    return checker


async def get_tenant_context(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Resolve the tenant/organization context for the current user."""

    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )
    return {
        "organization_id": str(org.id),
        "organization_slug": org.slug,
        "user_id": str(current_user.id),
        "role": current_user.role.name if current_user.role else None,
        "client_ip": extract_client_ip(request),
    }


# Convenience dependency aliases for common role checks.
require_admin = require_role(ROLE_ADMIN)
require_analyst = require_role(ROLE_ANALYST)
require_readonly = require_role(ROLE_READONLY)
