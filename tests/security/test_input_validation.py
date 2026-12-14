"""Security tests for input validation and sanitization.

Tests Pydantic schema validation directly without needing database setup.
"""

from __future__ import annotations

import pytest
from backend.schemas.auth import LoginRequest, RegisterRequest
from pydantic import ValidationError


class TestInputValidation:
    """Tests for input validation and sanitization."""

    def test_sql_injection_in_email_rejected(self) -> None:
        """SQL injection attempts in email should be rejected by schema validation."""
        with pytest.raises(ValidationError):
            RegisterRequest(
                email="admin'; DROP TABLE users; --",
                full_name="Attacker",
                password="StrongPassword!123",
            )

    def test_xss_in_full_name_sanitized(self) -> None:
        """XSS in full_name should be stored as-is (sanitization happens at output)."""
        req = RegisterRequest(
            email="test@example.com",
            full_name="<script>alert('xss')</script>",
            password="StrongPassword!123",
        )
        # The input is stored; output sanitization happens at the API layer
        assert req.full_name == "<script>alert('xss')</script>"

    def test_oversized_password_rejected(self) -> None:
        """Passwords exceeding max length should be rejected."""
        with pytest.raises(ValidationError):
            RegisterRequest(
                email="test@example.com",
                full_name="Test",
                password="A" * 200,  # Max is 128
            )

    def test_empty_email_rejected(self) -> None:
        """Empty email should be rejected."""
        with pytest.raises(ValidationError):
            RegisterRequest(
                email="",
                full_name="Test",
                password="StrongPassword!123",
            )

    def test_short_password_rejected(self) -> None:
        """Passwords shorter than 10 chars should be rejected."""
        with pytest.raises(ValidationError):
            RegisterRequest(
                email="test@example.com",
                full_name="Test",
                password="short",
            )

    def test_login_empty_email_rejected(self) -> None:
        """Empty email in login should be rejected."""
        with pytest.raises(ValidationError):
            LoginRequest(
                email="",
                password="StrongPassword!123",
            )

    def test_login_empty_password_rejected(self) -> None:
        """Empty password in login should be rejected."""
        with pytest.raises(ValidationError):
            LoginRequest(
                email="test@example.com",
                password="",
            )
