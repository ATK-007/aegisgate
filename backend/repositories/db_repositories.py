"""Tenant-isolated asynchronous SQLAlchemy repositories with pagination and filtering."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Generic, Optional, TypeVar

from sqlalchemy import and_, asc, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import (
    APIKey,
    AuditLog,
    BlockedClient,
    ClientProfile,
    Organization,
    PolicyVersion,
    RateLimitPolicyRecord,
    RiskScoreHistory,
    Role,
    SecurityEvent,
    TrafficMetric,
    User,
)

T = TypeVar("T")


@dataclass(frozen=True)
class PageResult(Generic[T]):
    """Standard paginated query result."""

    items: list[T]
    total: int
    limit: int
    offset: int


def _apply_sort(
    stmt: Any,
    sort_map: dict[str, Any],
    sort_by: str,
    sort_dir: str,
    default_key: str,
) -> Any:
    column = sort_map.get(sort_by)
    if column is None:
        raise ValueError(f"Unsupported sort field '{sort_by}'. Allowed: {sorted(sort_map)}")
    order_fn = asc if sort_dir.lower() == "asc" else desc
    return stmt.order_by(order_fn(column))


class OrganizationRepository:
    """Repository for organization/tenant management."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self, name: str, slug: str, settings: Optional[dict[str, Any]] = None
    ) -> Organization:
        org = Organization(name=name, slug=slug.lower().strip(), settings=settings or {})
        self._session.add(org)
        await self._session.flush()
        return org

    async def get_by_slug(self, slug: str) -> Optional[Organization]:
        stmt = select(Organization).where(Organization.slug == slug.lower().strip())
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_by_id(self, org_id: uuid.UUID) -> Optional[Organization]:
        stmt = select(Organization).where(Organization.id == org_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()


class UserRepository:
    """Tenant-aware user & role repository."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_role_by_name(self, name: str) -> Optional[Role]:
        stmt = select(Role).where(Role.name == name)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_by_email(self, email: str) -> Optional[User]:
        stmt = select(User).where(User.email == email.strip().lower())
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_by_id(self, user_id: uuid.UUID) -> Optional[User]:
        stmt = select(User).where(User.id == user_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_in_tenant(self, organization_id: uuid.UUID, user_id: uuid.UUID) -> Optional[User]:
        stmt = select(User).where(
            and_(User.id == user_id, User.organization_id == organization_id)
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def create(
        self,
        organization_id: uuid.UUID,
        role_id: uuid.UUID,
        email: str,
        full_name: str,
        password_hash: str,
    ) -> User:
        user = User(
            organization_id=organization_id,
            role_id=role_id,
            email=email.strip().lower(),
            full_name=full_name.strip(),
            password_hash=password_hash,
        )
        self._session.add(user)
        await self._session.flush()
        return user


class PolicyRepository:
    """Tenant-isolated repository for rate-limit policies and immutable versions."""

    _SORT_FIELDS = {
        "priority": RateLimitPolicyRecord.priority,
        "created_at": RateLimitPolicyRecord.created_at,
        "name": RateLimitPolicyRecord.name,
        "quota": RateLimitPolicyRecord.quota,
    }

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        organization_id: uuid.UUID,
        slug: str,
        name: str,
        scope_type: str,
        scope_target: Optional[str],
        algorithm: str,
        quota: int,
        window_seconds: int,
        request_weight: int = 1,
        priority: int = 100,
        shadow_mode: bool = False,
        changed_by: Optional[uuid.UUID] = None,
        change_reason: str = "Initial policy creation",
    ) -> RateLimitPolicyRecord:
        policy = RateLimitPolicyRecord(
            organization_id=organization_id,
            slug=slug,
            name=name,
            scope_type=scope_type,
            scope_target=scope_target,
            algorithm=algorithm,
            quota=quota,
            window_seconds=window_seconds,
            request_weight=request_weight,
            priority=priority,
            shadow_mode=shadow_mode,
            current_version=1,
        )
        self._session.add(policy)
        await self._session.flush()

        version = PolicyVersion(
            policy_id=policy.id,
            version_number=1,
            snapshot={
                "name": name,
                "scope_type": scope_type,
                "scope_target": scope_target,
                "algorithm": algorithm,
                "quota": quota,
                "window_seconds": window_seconds,
                "request_weight": request_weight,
                "priority": priority,
                "shadow_mode": shadow_mode,
            },
            changed_by=changed_by,
            change_reason=change_reason,
        )
        self._session.add(version)
        await self._session.flush()
        return policy

    async def get_for_tenant(
        self, organization_id: uuid.UUID, policy_id: uuid.UUID
    ) -> Optional[RateLimitPolicyRecord]:
        stmt = select(RateLimitPolicyRecord).where(
            and_(
                RateLimitPolicyRecord.id == policy_id,
                RateLimitPolicyRecord.organization_id == organization_id,
            )
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_for_tenant(
        self,
        organization_id: uuid.UUID,
        active_only: Optional[bool] = None,
        limit: int = 20,
        offset: int = 0,
        sort_by: str = "priority",
        sort_dir: str = "asc",
    ) -> PageResult[RateLimitPolicyRecord]:
        conditions = [RateLimitPolicyRecord.organization_id == organization_id]
        if active_only is not None:
            conditions.append(RateLimitPolicyRecord.is_active == active_only)

        count_stmt = select(func.count(RateLimitPolicyRecord.id)).where(and_(*conditions))
        total = int((await self._session.execute(count_stmt)).scalar_one())

        stmt = select(RateLimitPolicyRecord).where(and_(*conditions))
        stmt = _apply_sort(stmt, self._SORT_FIELDS, sort_by, sort_dir, "priority")
        stmt = stmt.limit(limit).offset(offset)
        items = list((await self._session.execute(stmt)).scalars().all())
        return PageResult(items=items, total=total, limit=limit, offset=offset)


class APIKeyRepository:
    """Tenant-isolated API key repository."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        organization_id: uuid.UUID,
        name: str,
        key_prefix: str,
        key_hash: str,
        user_id: Optional[uuid.UUID] = None,
        custom_quota: Optional[int] = None,
        custom_window_seconds: Optional[int] = None,
        expires_at: Optional[datetime] = None,
    ) -> APIKey:
        key = APIKey(
            organization_id=organization_id,
            user_id=user_id,
            name=name,
            key_prefix=key_prefix,
            key_hash=key_hash,
            custom_quota=custom_quota,
            custom_window_seconds=custom_window_seconds,
            expires_at=expires_at,
        )
        self._session.add(key)
        await self._session.flush()
        return key

    async def get_by_hash(self, key_hash: str) -> Optional[APIKey]:
        stmt = select(APIKey).where(APIKey.key_hash == key_hash)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_for_tenant(
        self, organization_id: uuid.UUID, limit: int = 20, offset: int = 0
    ) -> PageResult[APIKey]:
        cond = APIKey.organization_id == organization_id
        total = int(
            (await self._session.execute(select(func.count(APIKey.id)).where(cond))).scalar_one()
        )
        stmt = (
            select(APIKey)
            .where(cond)
            .order_by(desc(APIKey.created_at))
            .limit(limit)
            .offset(offset)
        )
        items = list((await self._session.execute(stmt)).scalars().all())
        return PageResult(items=items, total=total, limit=limit, offset=offset)

    async def revoke_for_tenant(
        self, organization_id: uuid.UUID, key_id: uuid.UUID
    ) -> Optional[APIKey]:
        stmt = select(APIKey).where(
            and_(APIKey.id == key_id, APIKey.organization_id == organization_id)
        )
        key = (await self._session.execute(stmt)).scalar_one_or_none()
        if key is None:
            return None
        key.revoked_at = datetime.now(timezone.utc)
        await self._session.flush()
        return key


class SecurityEventRepository:
    """Tenant-isolated repository for paginated & filtered security events."""

    _SORT_FIELDS = {
        "occurred_at": SecurityEvent.occurred_at,
        "risk_score": SecurityEvent.risk_score,
        "severity": SecurityEvent.severity,
    }

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_for_tenant(
        self,
        organization_id: uuid.UUID,
        severity: Optional[str] = None,
        event_type: Optional[str] = None,
        endpoint: Optional[str] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        limit: int = 20,
        offset: int = 0,
        sort_by: str = "occurred_at",
        sort_dir: str = "desc",
    ) -> PageResult[SecurityEvent]:
        conditions: list[Any] = [SecurityEvent.organization_id == organization_id]
        if severity:
            conditions.append(SecurityEvent.severity == severity)
        if event_type:
            conditions.append(SecurityEvent.event_type == event_type)
        if endpoint:
            conditions.append(SecurityEvent.endpoint == endpoint)
        if since:
            conditions.append(SecurityEvent.occurred_at >= since)
        if until:
            conditions.append(SecurityEvent.occurred_at <= until)

        total = int(
            (
                await self._session.execute(
                    select(func.count(SecurityEvent.id)).where(and_(*conditions))
                )
            ).scalar_one()
        )
        stmt = select(SecurityEvent).where(and_(*conditions))
        stmt = _apply_sort(stmt, self._SORT_FIELDS, sort_by, sort_dir, "occurred_at")
        stmt = stmt.limit(limit).offset(offset)
        items = list((await self._session.execute(stmt)).scalars().all())
        return PageResult(items=items, total=total, limit=limit, offset=offset)


class ClientProfileRepository:
    """Tenant-isolated repository for pseudonymous client profiles, blocks, and risk history."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_or_create(
        self,
        organization_id: uuid.UUID,
        identifier_hash: str,
        identifier_type: str = "fingerprint",
        fingerprint_level: str = "NORMAL",
    ) -> ClientProfile:
        stmt = select(ClientProfile).where(
            and_(
                ClientProfile.organization_id == organization_id,
                ClientProfile.identifier_hash == identifier_hash,
            )
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is not None:
            existing.last_seen_at = datetime.now(timezone.utc)
            return existing

        profile = ClientProfile(
            organization_id=organization_id,
            identifier_hash=identifier_hash,
            identifier_type=identifier_type,
            fingerprint_level=fingerprint_level,
        )
        self._session.add(profile)
        await self._session.flush()
        return profile

    async def record_risk_change(
        self,
        organization_id: uuid.UUID,
        profile: ClientProfile,
        new_score: float,
        reason_code: str,
        signal_breakdown: Optional[dict[str, Any]] = None,
    ) -> RiskScoreHistory:
        if profile.organization_id != organization_id:
            raise PermissionError("Cross-tenant client profile access denied.")
        entry = RiskScoreHistory(
            organization_id=organization_id,
            client_profile_id=profile.id,
            previous_score=profile.current_risk_score,
            new_score=new_score,
            reason_code=reason_code,
            signal_breakdown=signal_breakdown or {},
        )
        profile.current_risk_score = new_score
        self._session.add(entry)
        await self._session.flush()
        return entry

    async def block_client(
        self,
        organization_id: uuid.UUID,
        profile: ClientProfile,
        reason: str,
        expires_at: datetime,
        blocked_by: str = "system",
    ) -> BlockedClient:
        if profile.organization_id != organization_id:
            raise PermissionError("Cross-tenant block access denied.")
        block = BlockedClient(
            organization_id=organization_id,
            client_profile_id=profile.id,
            reason=reason,
            blocked_by=blocked_by,
            expires_at=expires_at,
        )
        self._session.add(block)
        await self._session.flush()
        return block

    async def list_active_blocks(
        self, organization_id: uuid.UUID, now: Optional[datetime] = None
    ) -> list[BlockedClient]:
        ref_now = now or datetime.now(timezone.utc)
        stmt = (
            select(BlockedClient)
            .where(
                and_(
                    BlockedClient.organization_id == organization_id,
                    BlockedClient.lifted_at.is_(None),
                    BlockedClient.expires_at > ref_now,
                )
            )
            .order_by(desc(BlockedClient.created_at))
        )
        return list((await self._session.execute(stmt)).scalars().all())


class TrafficMetricRepository:
    """Tenant-isolated repository for traffic metric buckets."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_for_tenant(
        self,
        organization_id: uuid.UUID,
        since: Optional[datetime] = None,
        limit: int = 100,
    ) -> list[TrafficMetric]:
        conditions: list[Any] = [TrafficMetric.organization_id == organization_id]
        if since is not None:
            conditions.append(TrafficMetric.bucket_start >= since)
        stmt = (
            select(TrafficMetric)
            .where(and_(*conditions))
            .order_by(desc(TrafficMetric.bucket_start))
            .limit(limit)
        )
        return list((await self._session.execute(stmt)).scalars().all())


class AuditLogRepository:
    """Tenant-isolated repository for tamper-evident audit logs."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_for_tenant(
        self, organization_id: uuid.UUID, limit: int = 50, offset: int = 0
    ) -> PageResult[AuditLog]:
        cond = AuditLog.organization_id == organization_id
        total = int(
            (await self._session.execute(select(func.count(AuditLog.id)).where(cond))).scalar_one()
        )
        stmt = (
            select(AuditLog)
            .where(cond)
            .order_by(desc(AuditLog.created_at))
            .limit(limit)
            .offset(offset)
        )
        items = list((await self._session.execute(stmt)).scalars().all())
        return PageResult(items=items, total=total, limit=limit, offset=offset)
