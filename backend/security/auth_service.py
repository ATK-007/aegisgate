"""Authentication business logic: register, login, refresh, and current-user resolution."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import get_settings
from backend.database.models import APIKey, User
from backend.middleware.exceptions import AppError
from backend.repositories.db_repositories import (
    APIKeyRepository,
    ClientProfileRepository,
    OrganizationRepository,
    PageResult,
    UserRepository,
)
from backend.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserPublic
from backend.security.fingerprint import compute_fingerprint
from backend.security.jwt import create_access_token, create_refresh_token, decode_token
from backend.security.password import hash_password, require_password_strength, verify_password
from backend.security.rbac import ROLE_ANALYST


class AuthService:
    """Handles user registration, authentication, token refresh, and session resolution."""

    def __init__(
        self,
        session: AsyncSession,
        user_repo: UserRepository,
        org_repo: OrganizationRepository,
        client_profile_repo: Optional[ClientProfileRepository] = None,
        api_key_repo: Optional[APIKeyRepository] = None,
    ) -> None:
        self._session = session
        self._user_repo = user_repo
        self._org_repo = org_repo
        self._client_profile_repo = client_profile_repo
        self._api_key_repo = api_key_repo
        self._settings = get_settings()

    async def register_user(
        self,
        payload: RegisterRequest,
        client_ip: str = "unknown",
        user_agent: str = "unknown",
    ) -> tuple[User, str, str]:
        """Register a new user, issue access + refresh tokens, and create a client profile.

        Returns the created ``User``, access token, and refresh token.
        """
        require_password_strength(payload.password)

        existing = await self._user_repo.get_by_email(payload.email)
        if existing is not None:
            raise AppError(
                code="USER_ALREADY_EXISTS",
                message="An account with this email already exists.",
                status_code=409,
            )

        org = await self._org_repo.get_by_slug(payload.organization_slug)
        if org is None:
            org = await self._org_repo.create(
                name=payload.organization_slug.replace("-", " ").title(),
                slug=payload.organization_slug,
            )

        role = await self._user_repo.get_role_by_name(ROLE_ANALYST)
        if role is None:
            raise AppError(
                code="ROLE_NOT_FOUND",
                message="Default analyst role is not configured.",
                status_code=500,
            )

        password_hash = hash_password(payload.password)
        user = await self._user_repo.create(
            organization_id=org.id,
            role_id=role.id,
            email=payload.email,
            full_name=payload.full_name,
            password_hash=password_hash,
        )

        # Create a client profile for fingerprint-based tracking.
        if self._client_profile_repo is not None:
            fingerprint = compute_fingerprint(
                client_ip=client_ip,
                user_agent=user_agent,
                level=self._settings.fingerprint_level,
            )
            await self._client_profile_repo.get_or_create(
                organization_id=org.id,
                identifier_hash=fingerprint,
                identifier_type="fingerprint",
                fingerprint_level=self._settings.fingerprint_level,
            )

        access_token = create_access_token(str(user.id), extra_claims={"email": user.email})
        refresh_token = create_refresh_token(str(user.id))
        return user, access_token, refresh_token

    async def authenticate_user(
        self,
        payload: LoginRequest,
        client_ip: str = "unknown",
        user_agent: str = "unknown",
    ) -> tuple[User, str, str]:
        """Verify credentials, track failed attempts, and issue access + refresh tokens.

        Returns the authenticated ``User``, access token, and refresh token.
        """
        user = await self._user_repo.get_by_email(payload.email)
        if user is None:
            raise AppError(
                code="INVALID_CREDENTIALS",
                message="Invalid email or password.",
                status_code=401,
            )

        if not user.is_active:
            raise AppError(
                code="ACCOUNT_DISABLED",
                message="This account has been disabled.",
                status_code=403,
            )

        # Lockout after 5 failed attempts.
        if user.failed_login_attempts >= 5:
            raise AppError(
                code="ACCOUNT_LOCKED",
                message="Too many failed login attempts. Account is temporarily locked.",
                status_code=403,
            )

        if not verify_password(payload.password, user.password_hash):
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            self._session.add(user)
            await self._session.flush()
            raise AppError(
                code="INVALID_CREDENTIALS",
                message="Invalid email or password.",
                status_code=401,
            )

        # Successful login: reset failed attempts and record last login.
        user.failed_login_attempts = 0
        user.last_login_at = datetime.now(timezone.utc)
        self._session.add(user)
        await self._session.flush()

        access_token = create_access_token(str(user.id), extra_claims={"email": user.email})
        refresh_token = create_refresh_token(str(user.id))
        return user, access_token, refresh_token

    async def refresh_access_token(self, refresh_token_value: str) -> tuple[str, str]:
        """Validate a refresh token and issue a new access + refresh token pair.

        Returns the new access token and new refresh token (rotation).
        """
        payload = decode_token(refresh_token_value)
        if payload.get("type") != "refresh":
            raise AppError(
                code="INVALID_TOKEN",
                message="Token is not a refresh token.",
                status_code=401,
            )

        subject = payload.get("sub")
        if not subject:
            raise AppError(
                code="INVALID_TOKEN",
                message="Refresh token is missing a subject.",
                status_code=401,
            )

        user = await self._user_repo.get_by_id(UUID(subject))
        if user is None or not user.is_active:
            raise AppError(
                code="INVALID_TOKEN",
                message="User not found or disabled.",
                status_code=401,
            )

        access_token = create_access_token(str(user.id), extra_claims={"email": user.email})
        new_refresh_token = create_refresh_token(str(user.id))
        return access_token, new_refresh_token

    async def get_current_user(self, user_id: UUID) -> User:
        """Resolve the current authenticated user by ID."""
        user = await self._user_repo.get_by_id(user_id)
        if user is None:
            raise AppError(
                code="USER_NOT_FOUND",
                message="User not found.",
                status_code=404,
            )
        if not user.is_active:
            raise AppError(
                code="ACCOUNT_DISABLED",
                message="This account has been disabled.",
                status_code=403,
            )
        return user

    def user_to_public(self, user: User) -> UserPublic:
        """Convert a User ORM model to a public schema."""
        role_name = user.role.name if user.role else "readonly"
        org_slug = user.organization.slug if user.organization else ""
        return UserPublic(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            organization_slug=org_slug,
            role=role_name,
            is_active=user.is_active,
            created_at=user.created_at,
        )

    def build_token_response(
        self, user: User, access_token: str, refresh_token: str
    ) -> TokenResponse:
        """Build a standardized token response."""
        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="Bearer",  # noqa: S106
            expires_in=self._settings.access_token_expire_minutes * 60,
            user=self.user_to_public(user),
        )


class ApiKeyService:
    """Handles API key creation, verification, revocation, and listing."""

    def __init__(
        self,
        session: AsyncSession,
        api_key_repo: APIKeyRepository,
        org_repo: OrganizationRepository,
    ) -> None:
        self._session = session
        self._api_key_repo = api_key_repo
        self._org_repo = org_repo

    async def create_api_key(
        self,
        organization_id: UUID,
        user_id: Optional[UUID],
        name: str,
        custom_quota: Optional[int] = None,
        custom_window_seconds: Optional[int] = None,
        expires_at: Optional[datetime] = None,
    ) -> tuple[APIKey, str]:
        """Create a new API key for an organization.

        Returns the ORM model and the plaintext key (only shown once).
        """
        import secrets

        plain_key = f"ak_{secrets.token_urlsafe(32)}"
        key_hash = hash_password(plain_key)
        key_prefix = plain_key[:12]

        key = await self._api_key_repo.create(
            organization_id=organization_id,
            user_id=user_id,
            name=name,
            key_prefix=key_prefix,
            key_hash=key_hash,
            custom_quota=custom_quota,
            custom_window_seconds=custom_window_seconds,
            expires_at=expires_at,
        )
        return key, plain_key

    async def verify_api_key(self, key_prefix: str, plain_key: str) -> Optional[APIKey]:
        """Verify an API key by prefix + plaintext value.

        Returns the API key ORM model if valid, None otherwise.
        Also updates last_used_at on success.
        """
        from sqlalchemy import select

        from backend.database.models import APIKey
        from backend.security.password import verify_password

        stmt = select(APIKey).where(APIKey.key_prefix == key_prefix)
        result = await self._session.execute(stmt)
        key = result.scalar_one_or_none()
        if key is None:
            return None
        if key.revoked_at is not None:
            return None
        if key.expires_at is not None and key.expires_at < datetime.now(timezone.utc):
            return None

        if not verify_password(plain_key, key.key_hash):
            return None

        key.last_used_at = datetime.now(timezone.utc)
        self._session.add(key)
        await self._session.flush()
        return key

    async def revoke_api_key(
        self,
        organization_id: UUID,
        key_id: UUID,
    ) -> Optional[APIKey]:
        """Revoke an API key within a tenant (tenant-isolated)."""
        return await self._api_key_repo.revoke_for_tenant(organization_id, key_id)

    async def list_api_keys(
        self,
        organization_id: UUID,
        limit: int = 20,
        offset: int = 0,
    ) -> PageResult[APIKey]:
        """List API keys for a tenant (without plaintext values)."""
        return await self._api_key_repo.list_for_tenant(
            organization_id=organization_id, limit=limit, offset=offset
        )
