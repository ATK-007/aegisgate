"""Unit tests for configuration validation and structured JSON log redaction."""

from __future__ import annotations

import json
import logging

import pytest
from backend.config import Settings
from backend.monitoring.logging import JsonFormatter, redact_value, request_id_ctx


def test_settings_splits_csv_lists() -> None:
    settings = Settings(
        cors_origins="https://app.example.com, https://soc.example.com",
        trusted_proxies="127.0.0.1, 10.0.0.1",
    )
    assert settings.cors_origins == ["https://app.example.com", "https://soc.example.com"]
    assert settings.trusted_proxies == ["127.0.0.1", "10.0.0.1"]


def test_production_requires_strong_secrets_and_no_wildcard_cors() -> None:
    weak_settings = Settings(env="production", jwt_secret_key="short")
    with pytest.raises(ValueError, match="AEGIS_JWT_SECRET_KEY"):
        weak_settings.validate_security_posture()

    wildcard_cors = Settings(
        env="production",
        jwt_secret_key="a" * 32,
        fingerprint_hmac_secret="b" * 32,
        cors_origins=["*"],
    )
    with pytest.raises(ValueError, match="Wildcard CORS"):
        wildcard_cors.validate_security_posture()


def test_log_redaction_strips_secrets_and_tokens() -> None:
    payload = {
        "password": "SuperSecretPassword123!",
        "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "nested": {"api_key": "ag_test_1234567890abcdef"},
        "safe_note": "Token passed as Bearer my_secret_token_value and ag_live_abcdefghijkl",
    }
    redacted = redact_value(payload)
    assert redacted["password"] == "[REDACTED]"
    assert redacted["authorization"] == "[REDACTED]"
    assert redacted["nested"]["api_key"] == "[REDACTED]"
    assert "my_secret_token_value" not in redacted["safe_note"]
    assert "abcdefghijkl" not in redacted["safe_note"]


def test_json_formatter_outputs_valid_json_with_request_id() -> None:
    formatter = JsonFormatter()
    token = request_id_ctx.set("req_test12345678")
    try:
        record = logging.LogRecord(
            name="aegisgate.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="User login attempt",
            args=(),
            exc_info=None,
        )
        record.password = "should_not_appear"
        formatted = formatter.format(record)
        parsed = json.loads(formatted)
        assert parsed["request_id"] == "req_test12345678"
        assert parsed["level"] == "INFO"
        assert parsed["password"] == "[REDACTED]"
    finally:
        request_id_ctx.reset(token)
