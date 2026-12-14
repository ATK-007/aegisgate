"""Unit tests for Argon2id password hashing and verification."""

from __future__ import annotations

import pytest
from backend.security.password import hash_password, require_password_strength, verify_password


def test_hash_and_verify_password() -> None:
    """A hashed password should verify correctly against the original plaintext."""
    plain = "StrongPassword!123"
    hashed = hash_password(plain)
    assert hashed != plain
    assert verify_password(plain, hashed) is True


def test_verify_wrong_password_returns_false() -> None:
    """Verifying a wrong password against a hash should return False."""
    hashed = hash_password("correct-password")
    assert verify_password("wrong-password", hashed) is False


def test_verify_malformed_hash_returns_false() -> None:
    """Verifying against a malformed hash should return False, not raise."""
    assert verify_password("any-password", "not-a-valid-hash") is False


def test_require_password_strength_accepts_long_password() -> None:
    """Passwords meeting the minimum length should pass validation."""
    require_password_strength("StrongPassword!123")  # 18 chars


def test_require_password_strength_rejects_short_password() -> None:
    """Passwords shorter than 10 characters should raise AppError."""
    from backend.middleware.exceptions import AppError

    with pytest.raises(AppError) as exc:
        require_password_strength("short")
    assert exc.value.code == "WEAK_PASSWORD"
    assert exc.value.status_code == 400
