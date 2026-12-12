"""Development-only synthetic seed data generator for AegisGate."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import (
    ClientProfile,
    Organization,
    PolicyVersion,
    RateLimitPolicyRecord,
    Role,
    SecurityEvent,
    TrafficMetric,
    User,
)

_HASHER = PasswordHasher()


async def seed_development_data(session: AsyncSession, env: str = "development") -> dict[str, int]:
    """Idempotently populate development-only roles, demo tenant, policies, and sample telemetry.

    Refuses to run in production environments to guarantee zero hardcoded demo credentials.
    """
    if env == "production":
        raise RuntimeError("Development seed data cannot be loaded in production.")

    created_counts = {"roles": 0, "organizations": 0, "users": 0, "policies": 0, "events": 0}

    role_specs = [
        ("admin", "Full organization administration and policy control", ["*"]),
        (
            "analyst",
            "Security operations analyst with incident & block management",
            ["read:*", "clients:block", "alerts:ack", "policies:simulate"],
        ),
        ("readonly", "Read-only SOC visibility", ["read:*"]),
    ]
    roles_by_name: dict[str, Role] = {}
    for name, desc, perms in role_specs:
        existing = (
            await session.execute(select(Role).where(Role.name == name))
        ).scalar_one_or_none()
        if existing is None:
            role = Role(name=name, description=desc, permissions=perms)
            session.add(role)
            await session.flush()
            roles_by_name[name] = role
            created_counts["roles"] += 1
        else:
            roles_by_name[name] = existing

    org = (
        await session.execute(select(Organization).where(Organization.slug == "default-org"))
    ).scalar_one_or_none()
    if org is None:
        org = Organization(
            name="AegisGate Default Organization",
            slug="default-org",
            status="active",
            settings={"fingerprint_level": "NORMAL", "adaptive_enabled": True},
        )
        session.add(org)
        await session.flush()
        created_counts["organizations"] += 1

    dev_email = "soc-admin@aegisgate.local"
    existing_user = (
        await session.execute(select(User).where(User.email == dev_email))
    ).scalar_one_or_none()
    if existing_user is None:
        # Generate an ephemeral random dev password hash at seed time (no static password literal)
        ephemeral_dev_secret = secrets.token_urlsafe(24)
        admin_user = User(
            organization_id=org.id,
            role_id=roles_by_name["admin"].id,
            email=dev_email,
            full_name="AegisGate Dev Admin",
            password_hash=_HASHER.hash(ephemeral_dev_secret),
            is_active=True,
        )
        session.add(admin_user)
        await session.flush()
        created_counts["users"] += 1

    existing_policy = (
        await session.execute(
            select(RateLimitPolicyRecord).where(
                RateLimitPolicyRecord.organization_id == org.id,
                RateLimitPolicyRecord.slug == "global-default",
            )
        )
    ).scalar_one_or_none()
    if existing_policy is None:
        policy = RateLimitPolicyRecord(
            organization_id=org.id,
            slug="global-default",
            name="Global Default Protection",
            scope_type="global",
            scope_target="*",
            algorithm="sliding_window",
            quota=100,
            window_seconds=60,
            request_weight=1,
            priority=100,
            current_version=1,
        )
        session.add(policy)
        await session.flush()
        session.add(
            PolicyVersion(
                policy_id=policy.id,
                version_number=1,
                snapshot={
                    "algorithm": "sliding_window",
                    "quota": 100,
                    "window_seconds": 60,
                    "request_weight": 1,
                },
                change_reason="Initial development seed policy",
            )
        )
        created_counts["policies"] += 1

    existing_client = (
        await session.execute(
            select(ClientProfile).where(ClientProfile.organization_id == org.id)
        )
    ).scalar_one_or_none()
    if existing_client is None:
        now = datetime.now(timezone.utc)
        sample_hash = hashlib.sha256(b"dev-seed-client-1").hexdigest()[:32]
        profile = ClientProfile(
            organization_id=org.id,
            identifier_hash=sample_hash,
            identifier_type="fingerprint",
            fingerprint_level="NORMAL",
            current_risk_score=18.5,
            adaptive_multiplier=1.0,
        )
        session.add(profile)
        await session.flush()

        session.add(
            SecurityEvent(
                organization_id=org.id,
                client_profile_id=profile.id,
                request_id="req_seed_demo_001",
                endpoint="/api/v1/demo/search",
                method="GET",
                event_type="synthetic_seed_quota_warning",
                severity="low",
                risk_score=18.5,
                mitigation_action="monitor",
                explanation="Development-only synthetic seed event for SOC dashboard testing.",
                details={"synthetic": True},
                occurred_at=now - timedelta(minutes=5),
            )
        )
        session.add(
            TrafficMetric(
                organization_id=org.id,
                bucket_start=now.replace(second=0, microsecond=0),
                endpoint="/api/v1/demo/data",
                total_requests=120,
                allowed_requests=115,
                blocked_requests=5,
                avg_latency_ms=4.2,
                p95_latency_ms=8.9,
            )
        )
        created_counts["events"] += 1

    return created_counts
