"""Service layer for foundational authentication and demonstration operations."""

from __future__ import annotations

import hashlib
import time
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import status

from backend.middleware.exceptions import AppError
from backend.repositories.demo_repository import (
    DemoCatalogRepository,
    DemoUserRepository,
    StoredDemoItem,
    StoredDemoUser,
)
from backend.schemas.demo import (
    DemoDataList,
    DemoItem,
    DemoLoginRequest,
    DemoLoginResult,
    DemoRegisterRequest,
    DemoSearchResult,
    DemoUserPublic,
    HeavyComputeRequest,
    HeavyComputeResult,
)

_PASSWORD_HASHER = PasswordHasher()


class DemoAuthService:
    """Handles foundational user registration and password verification with Argon2id."""

    def __init__(self, user_repo: DemoUserRepository) -> None:
        self._user_repo = user_repo

    def register_user(self, payload: DemoRegisterRequest) -> DemoUserPublic:
        if self._user_repo.get_by_email(payload.email) is not None:
            raise AppError(
                code="USER_ALREADY_EXISTS",
                message="An account with this email already exists.",
                status_code=status.HTTP_409_CONFLICT,
            )

        password_hash = _PASSWORD_HASHER.hash(payload.password)
        stored = self._user_repo.create_user(
            email=payload.email,
            full_name=payload.full_name,
            password_hash=password_hash,
            organization_slug=payload.organization_slug,
        )
        return self._to_public_user(stored)

    def authenticate_user(self, payload: DemoLoginRequest) -> DemoLoginResult:
        stored = self._user_repo.get_by_email(payload.email)
        if stored is None:
            raise AppError(
                code="INVALID_CREDENTIALS",
                message="Invalid email or password.",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        try:
            _PASSWORD_HASHER.verify(stored.password_hash, payload.password)
        except VerifyMismatchError as exc:
            raise AppError(
                code="INVALID_CREDENTIALS",
                message="Invalid email or password.",
                status_code=status.HTTP_401_UNAUTHORIZED,
            ) from exc

        return DemoLoginResult(
            authenticated=True,
            user=self._to_public_user(stored),
            token_type="session-preview",  # noqa: S106
            note="Credentials verified via Argon2id. Full JWT issuance will be enabled in Step 7.",
        )

    @staticmethod
    def _to_public_user(user: StoredDemoUser) -> DemoUserPublic:
        return DemoUserPublic(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            organization_slug=user.organization_slug,
            role=user.role,
            created_at=user.created_at,
        )


class DemoResourceService:
    """Handles data retrieval, search, and bounded CPU-intensive demo endpoints."""

    def __init__(self, catalog_repo: DemoCatalogRepository) -> None:
        self._catalog_repo = catalog_repo

    def get_data(
        self,
        category: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
    ) -> DemoDataList:
        items, total = self._catalog_repo.list_items(
            category=category, limit=limit, offset=offset
        )
        return DemoDataList(
            items=[self._to_schema(item) for item in items],
            total=total,
            limit=limit,
            offset=offset,
        )

    def search_data(self, query: str, limit: int = 10) -> DemoSearchResult:
        matches = self._catalog_repo.search_items(query=query, limit=limit)
        return DemoSearchResult(
            query=query,
            total_matches=len(matches),
            items=[self._to_schema(item) for item in matches],
        )

    def run_heavy_compute(self, payload: HeavyComputeRequest) -> HeavyComputeResult:
        start = time.perf_counter()
        digest = (payload.payload_note or "aegisgate-benchmark").encode("utf-8")
        for _ in range(payload.iterations):
            digest = hashlib.sha256(digest).digest()
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        return HeavyComputeResult(
            iterations_executed=payload.iterations,
            digest_preview=digest.hex()[:16],
            elapsed_ms=elapsed_ms,
        )

    @staticmethod
    def _to_schema(item: StoredDemoItem) -> DemoItem:
        return DemoItem(
            id=item.id,
            title=item.title,
            category=item.category,
            severity=item.severity,
            summary=item.summary,
            tags=list(item.tags),
            created_at=item.created_at,
        )
