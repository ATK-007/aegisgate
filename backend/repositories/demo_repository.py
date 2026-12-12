"""Foundational in-memory repositories for Step 3 demo endpoints.

Replaced/backed by PostgreSQL async SQLAlchemy repositories in Step 6.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional


@dataclass
class StoredDemoUser:
    """Internal representation of a registered user record."""

    id: str
    email: str
    full_name: str
    password_hash: str
    organization_slug: str
    role: str
    created_at: datetime


@dataclass
class StoredDemoItem:
    """Internal representation of a protected security telemetry item."""

    id: str
    title: str
    category: str
    severity: str
    summary: str
    tags: list[str]
    created_at: datetime


class DemoUserRepository:
    """Thread-safe/async-safe in-memory user store for foundational endpoints."""

    def __init__(self) -> None:
        self._users_by_email: dict[str, StoredDemoUser] = {}

    def get_by_email(self, email: str) -> Optional[StoredDemoUser]:
        return self._users_by_email.get(email.strip().lower())

    def create_user(
        self,
        email: str,
        full_name: str,
        password_hash: str,
        organization_slug: str,
        role: str = "analyst",
    ) -> StoredDemoUser:
        normalized_email = email.strip().lower()
        user = StoredDemoUser(
            id=f"usr_{uuid.uuid4().hex[:12]}",
            email=normalized_email,
            full_name=full_name.strip(),
            password_hash=password_hash,
            organization_slug=organization_slug.strip().lower(),
            role=role,
            created_at=datetime.now(timezone.utc),
        )
        self._users_by_email[normalized_email] = user
        return user

    def clear(self) -> None:
        self._users_by_email.clear()


class DemoCatalogRepository:
    """Read/search repository for protected API security telemetry records."""

    def __init__(self) -> None:
        now = datetime.now(timezone.utc)
        self._items: list[StoredDemoItem] = [
            StoredDemoItem(
                id="evt-1001",
                title="Credential Stuffing Burst Detection",
                category="authentication",
                severity="high",
                summary="High-rate failed login pattern across distributed client fingerprints.",
                tags=["auth", "brute-force", "owasp-api2"],
                created_at=now,
            ),
            StoredDemoItem(
                id="evt-1002",
                title="Token Bucket Burst Absorption",
                category="rate-limiting",
                severity="low",
                summary="Legitimate mobile client burst absorbed within configured token capacity.",
                tags=["token-bucket", "burst", "traffic"],
                created_at=now,
            ),
            StoredDemoItem(
                id="evt-1003",
                title="Untrusted X-Forwarded-For Spoof Ignored",
                category="edge-security",
                severity="medium",
                summary=(
                    "Forged forwarding header discarded because peer IP is untrusted."
                ),
                tags=["headers", "anti-spoofing", "proxy"],
                created_at=now,
            ),
            StoredDemoItem(
                id="evt-1004",
                title="Expensive Search Endpoint Throttled",
                category="resource-protection",
                severity="medium",
                summary="Weighted quota enforced on full-text search route to protect backend CPU.",
                tags=["weighted-limit", "owasp-api4", "search"],
                created_at=now,
            ),
            StoredDemoItem(
                id="evt-1005",
                title="Redis Circuit Breaker Local Fallback",
                category="resilience",
                severity="high",
                summary="Transient Redis timeout triggered bounded in-memory rate-limit fallback.",
                tags=["redis", "circuit-breaker", "fallback"],
                created_at=now,
            ),
        ]

    def list_items(
        self,
        category: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
    ) -> tuple[list[StoredDemoItem], int]:
        filtered = (
            [item for item in self._items if item.category.lower() == category.lower()]
            if category
            else list(self._items)
        )
        total = len(filtered)
        return filtered[offset : offset + limit], total

    def search_items(self, query: str, limit: int = 10) -> list[StoredDemoItem]:
        q = query.strip().lower()
        matches = [
            item
            for item in self._items
            if q in item.title.lower()
            or q in item.summary.lower()
            or q in item.category.lower()
            or any(q in tag.lower() for tag in item.tags)
        ]
        return matches[:limit]
