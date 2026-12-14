"""JWT access and refresh token creation, decoding, and verification."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional, cast

import jwt
from fastapi import status
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError

from backend.config import get_settings
from backend.middleware.exceptions import AppError


def create_access_token(
    subject: str,
    *,
    expires_minutes: Optional[int] = None,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    """Create a signed JWT access token.

    Args:
        subject: The user identifier (typically the user's email or UUID string).
        expires_minutes: Override the default access token expiry in minutes.
        extra_claims: Additional claims to embed in the token payload.

    Returns:
        The encoded JWT string.
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=expires_minutes or settings.access_token_expire_minutes)
    payload: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "exp": expire,
        "type": "access",
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_refresh_token(
    subject: str,
    *,
    expires_days: Optional[int] = None,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    """Create a signed JWT refresh token.

    Args:
        subject: The user identifier (typically the user's email or UUID string).
        expires_days: Override the default refresh token expiry in days.
        extra_claims: Additional claims to embed in the token payload.

    Returns:
        The encoded JWT string.
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(days=expires_days or settings.refresh_token_expire_days)
    payload: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "exp": expire,
        "type": "refresh",
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_token(token: str) -> dict[str, Any]:
    """Decode and verify a JWT token, returning its claims payload.

    Raises:
        AppError: If the token is expired or invalid/malformed (HTTP 401).
    """
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
        )
        return cast(dict[str, Any], payload)
    except ExpiredSignatureError as exc:
        raise AppError(
            code="TOKEN_EXPIRED",
            message="Token has expired.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from exc
    except InvalidTokenError as exc:
        raise AppError(
            code="INVALID_TOKEN",
            message="Invalid or malformed token.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from exc


def extract_bearer_token(authorization: Optional[str]) -> Optional[str]:
    """Extract the token value from an ``Authorization: Bearer <token>`` header.

    Returns None if the header is missing or does not use the Bearer scheme.
    """
    if not authorization:
        return None
    parts = authorization.strip().split()
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None
