"""Scoped rate-limiting policy definitions and deterministic policy registry."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, model_validator

from backend.algorithms.base import AlgorithmType


class PolicyScope(str, Enum):
    """Hierarchical rate-limiting scopes."""

    GLOBAL = "global"
    TENANT = "tenant"
    ENDPOINT_GROUP = "endpoint_group"
    ENDPOINT = "endpoint"
    USER = "user"
    API_KEY = "api_key"


@dataclass(frozen=True)
class RateLimitSubject:
    """Normalized request identity & routing context for policy matching."""

    client_id: str
    path: str
    method: str = "GET"
    tenant_id: str = "default"
    user_id: Optional[str] = None
    api_key_id: Optional[str] = None
    is_sensitive: bool = False


class RateLimitPolicy(BaseModel):
    """Validated rate-limiting policy configuration."""

    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=128)
    scope: PolicyScope = PolicyScope.GLOBAL
    scope_target: Optional[str] = Field(default=None, max_length=256)
    algorithm: AlgorithmType = AlgorithmType.SLIDING_WINDOW
    quota: int = Field(ge=1, le=10_000_000)
    window_seconds: int = Field(ge=1, le=86_400)
    burst_capacity: Optional[int] = Field(default=None, ge=1, le=10_000_000)
    refill_rate: Optional[float] = Field(default=None, gt=0.0, le=1_000_000.0)
    cost: int = Field(default=1, ge=1, le=10_000)
    priority: int = Field(default=100, ge=0, le=10_000)
    enabled: bool = True
    shadow_mode: bool = Field(default=False)

    @model_validator(mode="after")
    def _validate_policy_consistency(self) -> RateLimitPolicy:
        if self.algorithm == AlgorithmType.TOKEN_BUCKET:
            effective_capacity = (
                self.burst_capacity if self.burst_capacity is not None else self.quota
            )
            if effective_capacity < self.cost:
                raise ValueError("burst_capacity/quota must be >= request cost for token_bucket.")
        else:
            if self.quota < self.cost:
                raise ValueError("quota must be >= request cost.")

        if self.scope != PolicyScope.GLOBAL and not self.scope_target:
            raise ValueError(f"scope_target is required when scope is '{self.scope.value}'.")
        return self

    def matches(self, subject: RateLimitSubject) -> bool:
        """Return True if this policy applies to the given request subject."""
        if not self.enabled:
            return False

        target = self.scope_target or ""
        if self.scope == PolicyScope.GLOBAL:
            return True
        if self.scope == PolicyScope.TENANT:
            return target == "*" or subject.tenant_id == target
        if self.scope == PolicyScope.ENDPOINT_GROUP:
            return subject.path.startswith(target)
        if self.scope == PolicyScope.ENDPOINT:
            if ":" in target:
                method_part, path_part = target.split(":", 1)
                return subject.method.upper() == method_part.upper() and subject.path == path_part
            return subject.path == target
        if self.scope == PolicyScope.USER:
            if subject.user_id is None:
                return False
            return target == "*" or subject.user_id == target
        if self.scope == PolicyScope.API_KEY:
            if subject.api_key_id is None:
                return False
            return target == "*" or subject.api_key_id == target
        return False

    def build_storage_key(self, subject: RateLimitSubject) -> str:
        """Build a tenant-isolated, hash-tagged storage key for this policy & subject."""
        if self.scope == PolicyScope.USER and subject.user_id:
            actor = f"user:{subject.user_id}"
        elif self.scope == PolicyScope.API_KEY and subject.api_key_id:
            actor = f"key:{subject.api_key_id}"
        elif self.scope == PolicyScope.TENANT:
            actor = f"tenant:{subject.tenant_id}"
        else:
            actor = f"client:{subject.client_id}"
        return f"aegis:{{{subject.tenant_id}}}:{self.id}:{actor}"


class PolicyRegistry:
    """In-memory policy registry with exempt paths and deterministic rule resolution."""

    def __init__(self, exempt_paths: Optional[list[str]] = None) -> None:
        self._policies: dict[str, RateLimitPolicy] = {}
        self._exempt_paths: set[str] = set(exempt_paths or [])

    def add_exempt_path(self, path: str) -> None:
        self._exempt_paths.add(path)

    def is_exempt(self, path: str) -> bool:
        return path in self._exempt_paths

    def register(self, policy: RateLimitPolicy) -> None:
        self._policies[policy.id] = policy

    def unregister(self, policy_id: str) -> None:
        self._policies.pop(policy_id, None)

    def list_policies(self) -> list[RateLimitPolicy]:
        return sorted(self._policies.values(), key=lambda p: (p.priority, p.id))

    def resolve(self, subject: RateLimitSubject) -> list[RateLimitPolicy]:
        """Return all matching enabled policies sorted deterministically by priority."""
        if self.is_exempt(subject.path):
            return []
        matching = [policy for policy in self._policies.values() if policy.matches(subject)]
        return sorted(matching, key=lambda p: (p.priority, p.scope.value, p.id))
