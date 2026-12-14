"""Pydantic schemas for authentication and API key endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, Field, field_validator


class RegisterRequest(BaseModel):
    """User registration input payload."""

    email: str = Field(min_length=5, max_length=254)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    organization_slug: str = Field(default="default-org", min_length=2, max_length=64)

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        normalized = value.strip().lower()
        if "@" not in normalized or "." not in normalized.split("@")[-1]:
            raise ValueError("Invalid email address format.")
        return normalized

    @field_validator("organization_slug")
    @classmethod
    def _normalize_slug(cls, value: str) -> str:
        return value.strip().lower()


class LoginRequest(BaseModel):
    """User login input payload."""

    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def _normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class TokenResponse(BaseModel):
    """JWT token issuance response."""

    access_token: str
    refresh_token: str
    token_type: str = "Bearer"  # noqa: S105
    expires_in: int
    user: UserPublic


class RefreshRequest(BaseModel):
    """Refresh token request payload."""

    refresh_token: str


class UserPublic(BaseModel):
    """Safe user representation without password hashes."""

    id: UUID
    email: str
    full_name: str
    organization_slug: str
    role: str
    is_active: bool
    created_at: datetime


class MeResponse(BaseModel):
    """Current authenticated user response."""

    user: UserPublic


class ApiKeyCreateRequest(BaseModel):
    """API key creation input payload."""

    name: str = Field(min_length=2, max_length=128)
    custom_quota: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    custom_window_seconds: Optional[int] = Field(default=None, ge=1, le=86_400)
    expires_at: Optional[datetime] = None


class ApiKeyResponse(BaseModel):
    """API key response (includes the plaintext key only on creation)."""

    id: UUID
    name: str
    key_prefix: str
    key_hash: str
    custom_quota: Optional[int]
    custom_window_seconds: Optional[int]
    expires_at: Optional[datetime]
    revoked_at: Optional[datetime]
    last_used_at: Optional[datetime]
    created_at: datetime
    is_active: bool


class ApiKeyPlaintextResponse(ApiKeyResponse):
    """API key response including the plaintext key value (creation only)."""

    key: str


class ApiKeyList(BaseModel):
    """Paginated API key list response."""

    items: list[ApiKeyResponse]
    total: int
    limit: int
    offset: int


# Forward reference resolution for TokenResponse.user
TokenResponse.model_rebuild()
