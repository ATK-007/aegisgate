"""Tenant-isolated API key management routes."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status

from backend.middleware.exceptions import AppError
from backend.policies.auth_dependencies import (
    get_api_key_service,
    get_current_user,
)
from backend.schemas.auth import (
    ApiKeyCreateRequest,
    ApiKeyList,
    ApiKeyPlaintextResponse,
    ApiKeyResponse,
)
from backend.security.auth_service import ApiKeyService

router = APIRouter(tags=["API Keys"])


@router.post(
    "/api-keys",
    status_code=status.HTTP_201_CREATED,
    summary="Create a new API key",
)
async def create_api_key(
    payload: ApiKeyCreateRequest,
    request: Request,
    service: ApiKeyService = Depends(get_api_key_service),
    current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Create a new API key for the current user's organization.

    The plaintext key is returned only once. Store it securely.
    """
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    key, plain_key = await service.create_api_key(
        organization_id=org.id,
        user_id=current_user.id,
        name=payload.name,
        custom_quota=payload.custom_quota,
        custom_window_seconds=payload.custom_window_seconds,
        expires_at=payload.expires_at,
    )

    response = ApiKeyPlaintextResponse(
        id=key.id,
        name=key.name,
        key_prefix=key.key_prefix,
        key_hash=key.key_hash,
        custom_quota=key.custom_quota,
        custom_window_seconds=key.custom_window_seconds,
        expires_at=key.expires_at,
        revoked_at=key.revoked_at,
        last_used_at=key.last_used_at,
        created_at=key.created_at,
        is_active=key.revoked_at is None,
        key=plain_key,
    )

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": response.model_dump(mode="json"),
    }


@router.get(
    "/api-keys",
    summary="List API keys for the current organization",
)
async def list_api_keys(
    request: Request,
    service: ApiKeyService = Depends(get_api_key_service),
    current_user=Depends(get_current_user),
    limit: int = 20,
    offset: int = 0,
) -> dict[str, Any]:
    """List API keys (without plaintext values) for the current organization."""
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    page = await service.list_api_keys(
        organization_id=org.id,
        limit=limit,
        offset=offset,
    )

    items = [
        ApiKeyResponse(
            id=item.id,
            name=item.name,
            key_prefix=item.key_prefix,
            key_hash=item.key_hash,
            custom_quota=item.custom_quota,
            custom_window_seconds=item.custom_window_seconds,
            expires_at=item.expires_at,
            revoked_at=item.revoked_at,
            last_used_at=item.last_used_at,
            created_at=item.created_at,
            is_active=item.revoked_at is None,
        )
        for item in page.items
    ]

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": ApiKeyList(
            items=items,
            total=page.total,
            limit=page.limit,
            offset=page.offset,
        ).model_dump(mode="json"),
    }


@router.delete(
    "/api-keys/{key_id}",
    summary="Revoke an API key",
)
async def revoke_api_key(
    key_id: UUID,
    request: Request,
    service: ApiKeyService = Depends(get_api_key_service),
    current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Revoke (soft-delete) an API key within the current organization."""
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    revoked = await service.revoke_api_key(
        organization_id=org.id,
        key_id=key_id,
    )
    if revoked is None:
        raise AppError(
            code="API_KEY_NOT_FOUND",
            message="API key not found or does not belong to this organization.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {"revoked": True, "key_id": str(key_id)},
    }
