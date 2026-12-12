"""Pydantic schemas for foundational authentication and demonstration endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class DemoRegisterRequest(BaseModel):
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


class DemoLoginRequest(BaseModel):
    """User login input payload."""

    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def _normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class DemoUserPublic(BaseModel):
    """Safe user representation without password hashes."""

    id: str
    email: str
    full_name: str
    organization_slug: str
    role: str
    created_at: datetime


class DemoLoginResult(BaseModel):
    """Login response payload (full JWT issuance wired in Step 7)."""

    authenticated: bool
    user: DemoUserPublic
    token_type: str = "session-preview"  # noqa: S105
    note: str


class DemoItem(BaseModel):
    """Protected telemetry/security resource item."""

    id: str
    title: str
    category: str
    severity: str
    summary: str
    tags: list[str]
    created_at: datetime


class DemoDataList(BaseModel):
    """Paginated resource retrieval payload."""

    items: list[DemoItem]
    total: int
    limit: int
    offset: int


class DemoSearchResult(BaseModel):
    """Search response payload."""

    query: str
    total_matches: int
    items: list[DemoItem]


class HeavyComputeRequest(BaseModel):
    """Bounded resource-intensive operation input."""

    iterations: int = Field(default=10_000, ge=100, le=200_000)
    payload_note: Optional[str] = Field(default=None, max_length=256)


class HeavyComputeResult(BaseModel):
    """Bounded heavy-compute response."""

    iterations_executed: int
    digest_preview: str
    elapsed_ms: float
