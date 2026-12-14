"""Environment-based configuration for AegisGate."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = "AegisGate"
    app_version: str = "0.1.0"
    env: str = Field(default="development", pattern="^(development|test|staging|production)$")
    debug: bool = False
    log_level: str = Field(default="INFO", pattern="^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")
    api_v1_prefix: str = "/api/v1"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)

    # Security & Request Guards
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://localhost:3000"]
    )
    trusted_proxies: list[str] = Field(default_factory=lambda: ["127.0.0.1", "::1"])
    max_request_body_bytes: int = Field(default=1_048_576, ge=1024, le=104_857_600)
    request_timeout_seconds: float = Field(default=15.0, gt=0.1, le=300.0)

    # Secrets (must be overridden in staging/production via environment variables)
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=30, ge=1, le=1440)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=90)
    fingerprint_hmac_secret: str = ""
    fingerprint_level: str = Field(default="NORMAL", pattern="^(RELAXED|NORMAL|STRICT)$")

    # Infrastructure endpoints (wired in Steps 5 & 6)
    database_url: str = ""
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=20, ge=0, le=200)
    db_echo: bool = False
    event_queue_maxsize: int = Field(default=5000, ge=100, le=100_000)
    event_flush_interval_seconds: float = Field(default=1.0, gt=0.05, le=60.0)
    retention_security_events_days: int = Field(default=90, ge=1, le=3650)
    retention_traffic_metrics_days: int = Field(default=30, ge=1, le=3650)
    retention_risk_history_days: int = Field(default=90, ge=1, le=3650)
    retention_expired_blocks_grace_days: int = Field(default=30, ge=1, le=3650)
    redis_url: str = ""
    redis_timeout_seconds: float = Field(default=1.5, gt=0.05, le=30.0)
    redis_pool_max_connections: int = Field(default=50, ge=1, le=1000)
    redis_circuit_breaker_threshold: int = Field(default=5, ge=1, le=100)
    redis_circuit_breaker_recovery_seconds: float = Field(default=30.0, gt=0.1, le=600.0)
    failure_policy: str = Field(
        default="local_fallback",
        pattern="^(fail_open|fail_closed|local_fallback)$",
    )
    sensitive_failure_policy: str = Field(
        default="fail_closed",
        pattern="^(fail_open|fail_closed|local_fallback)$",
    )
    sensitive_path_prefixes: list[str] = Field(
        default_factory=lambda: [
            "/api/v1/auth",
            "/api/v1/api-keys",
            "/api/v1/policies",
            "/api/v1/clients",
        ]
    )

    # Rate Limiting (Step 4)
    rate_limit_enabled: bool = True
    default_algorithm: str = Field(
        default="sliding_window",
        pattern="^(fixed_window|sliding_window|token_bucket)$",
    )
    default_quota: int = Field(default=100, ge=1, le=1_000_000)
    default_window_seconds: int = Field(default=60, ge=1, le=86_400)
    memory_fallback_max_keys: int = Field(default=10_000, ge=10, le=1_000_000)
    exempt_paths: list[str] = Field(
        default_factory=lambda: [
            "/health/live",
            "/health/ready",
            "/docs",
            "/redoc",
            "/openapi.json",
        ]
    )

    # Monitoring & Observability (Step 12)
    prometheus_enabled: bool = True
    otel_enabled: bool = False
    otel_exporter_otlp_endpoint: str = "http://localhost:4317"
    alert_webhook_allowlist: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_from: str = "alerts@aegisgate.local"

    @field_validator(
        "cors_origins", "trusted_proxies", "exempt_paths", "sensitive_path_prefixes", mode="before"
    )
    @classmethod
    def _split_csv_list(cls, value: object) -> list[str]:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        return []

    def validate_security_posture(self) -> None:
        """Validate staging/production secrets and CORS configuration."""
        if self.env in {"staging", "production"}:
            if not self.jwt_secret_key or len(self.jwt_secret_key) < 32:
                raise ValueError(
                    "AEGIS_JWT_SECRET_KEY must be at least 32 characters in staging/production."
                )
            if not self.fingerprint_hmac_secret or len(self.fingerprint_hmac_secret) < 32:
                raise ValueError(
                    "AEGIS_FINGERPRINT_HMAC_SECRET must be at least 32 chars in staging/prod."
                )
            if "*" in self.cors_origins:
                raise ValueError("Wildcard CORS ('*') is disallowed in staging/production.")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
