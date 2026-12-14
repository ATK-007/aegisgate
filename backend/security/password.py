"""Argon2id password hashing and verification utilities."""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import status

from backend.middleware.exceptions import AppError

_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id.

    Returns the encoded hash string suitable for storage.
    """
    return _hasher.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash.

    Returns True if the password matches, False otherwise (including for
    malformed hashes).
    """
    try:
        _hasher.verify(hashed_password, plain_password)
        return True
    except (VerifyMismatchError, InvalidHashError):
        return False


def require_password_strength(password: str) -> None:
    """Validate that a password meets minimum strength requirements.

    Raises AppError with HTTP 400 if the password is too short or weak.
    """
    if len(password) < 10:
        raise AppError(
            code="WEAK_PASSWORD",
            message="Password must be at least 10 characters long.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
