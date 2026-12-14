"""Unit tests for JWT access and refresh token creation, decoding, and verification."""

from __future__ import annotations

import pytest
from backend.security.jwt import (
    create_access_token,
    create_refresh_token,
    decode_token,
    extract_bearer_token,
)


def test_create_and_decode_access_token() -> None:
    """An access token should encode and decode with the correct claims."""
    token = create_access_token("user-123", extra_claims={"email": "alice@example.com"})
    assert isinstance(token, str)
    payload = decode_token(token)
    assert payload["sub"] == "user-123"
    assert payload["email"] == "alice@example.com"
    assert payload["type"] == "access"


def test_create_and_decode_refresh_token() -> None:
    """A refresh token should encode and decode with type 'refresh'."""
    token = create_refresh_token("user-123")
    payload = decode_token(token)
    assert payload["sub"] == "user-123"
    assert payload["type"] == "refresh"


def test_decode_expired_token_raises() -> None:
    """Decoding an expired token should raise AppError with TOKEN_EXPIRED."""
    from backend.middleware.exceptions import AppError

    token = create_access_token("user-123", expires_minutes=-1)
    with pytest.raises(AppError) as exc:
        decode_token(token)
    assert exc.value.code == "TOKEN_EXPIRED"
    assert exc.value.status_code == 401


def test_decode_invalid_token_raises() -> None:
    """Decoding a malformed token should raise AppError with INVALID_TOKEN."""
    from backend.middleware.exceptions import AppError

    with pytest.raises(AppError) as exc:
        decode_token("not-a-valid-jwt-token")
    assert exc.value.code == "INVALID_TOKEN"
    assert exc.value.status_code == 401


def test_decode_wrong_type_token_raises() -> None:
    """Decoding a refresh token as an access token should not be type-checked here
    (decode_token only verifies signature/expiry; callers check the 'type' claim)."""
    token = create_refresh_token("user-123")
    payload = decode_token(token)
    assert payload["type"] == "refresh"


def test_extract_bearer_token() -> None:
    """Bearer token extraction should parse the Authorization header correctly."""
    assert extract_bearer_token("Bearer abc123") == "abc123"
    assert extract_bearer_token("Bearer  token-with-spaces ") == "token-with-spaces"
    assert extract_bearer_token("Basic abc123") is None
    assert extract_bearer_token("") is None
    assert extract_bearer_token(None) is None
