"""Tamper-evident hash-chained audit log verification.

Verifies the integrity of the audit log hash chain by recomputing each
record's hash from its contents and verifying the prev_hash linkage.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from backend.database.session import DatabaseManager

# Secret used to salt the hash chain (prevents forgery without the secret)
_HASH_CHAIN_SECRET = "aegisgate-audit-chain-v1"  # noqa: S105


def _compute_record_hash(
    prev_hash: str,
    actor_id: Optional[UUID],
    action: str,
    resource_type: str,
    resource_id: str,
    metadata: dict[str, Any],
    created_at: datetime,
    secret: str = _HASH_CHAIN_SECRET,
) -> str:
    """Compute the expected hash for an audit log record.

    The hash is computed over the concatenation of the previous hash and
    the record's content fields, salted with a secret to prevent forgery.
    """
    actor_str = str(actor_id) if actor_id else "system"
    meta_str = str(sorted(metadata.items())) if metadata else "{}"
    created_str = created_at.isoformat() if created_at else ""

    payload = "|".join(
        [
            prev_hash,
            actor_str,
            action,
            resource_type,
            resource_id,
            meta_str,
            created_str,
            secret,
        ]
    )
    return hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


class AuditVerificationResult:
    """Result of verifying the audit log hash chain."""

    def __init__(
        self,
        valid: bool,
        total_records: int,
        verified_records: int,
        first_invalid_index: Optional[int] = None,
        first_invalid_record_id: Optional[UUID] = None,
        tamper_details: Optional[str] = None,
    ) -> None:
        self.valid = valid
        self.total_records = total_records
        self.verified_records = verified_records
        self.first_invalid_index = first_invalid_index
        self.first_invalid_record_id = first_invalid_record_id
        self.tamper_details = tamper_details

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "total_records": self.total_records,
            "verified_records": self.verified_records,
            "first_invalid_index": self.first_invalid_index,
            "first_invalid_record_id": (
                str(self.first_invalid_record_id)
                if self.first_invalid_record_id
                else None
            ),
            "tamper_details": self.tamper_details,
        }


class AuditVerifier:
    """Verifies tamper-evidence of hash-chained audit logs."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        secret: str = _HASH_CHAIN_SECRET,
    ) -> None:
        self._db = db_manager
        self._secret = secret

    async def verify_chain(
        self,
        organization_id: UUID,
        limit: int = 1000,
        offset: int = 0,
    ) -> AuditVerificationResult:
        """Verify the hash chain integrity for an organization's audit logs.

        Fetches audit logs ordered by created_at and verifies that:
        1. Each record's record_hash matches the recomputed hash
        2. Each record's prev_hash matches the previous record's record_hash
        3. The first record's prev_hash is "GENESIS"

        Returns an AuditVerificationResult with the verification outcome.
        """
        from backend.repositories.db_repositories import AuditLogRepository

        async with self._db.session_scope() as session:
            repo = AuditLogRepository(session)
            page = await repo.list_for_tenant(
                organization_id=organization_id,
                limit=limit,
                offset=offset,
            )

        records = page.items
        total = len(records)

        if total == 0:
            return AuditVerificationResult(
                valid=True,
                total_records=0,
                verified_records=0,
            )

        previous_hash = "GENESIS"
        verified_count = 0

        for idx, record in enumerate(records):
            # Verify prev_hash linkage
            if record.prev_hash != previous_hash:
                return AuditVerificationResult(
                    valid=False,
                    total_records=total,
                    verified_records=verified_count,
                    first_invalid_index=idx,
                    first_invalid_record_id=record.id,
                    tamper_details=(
                        f"prev_hash mismatch at index {idx}: "
                        f"expected {previous_hash}, got {record.prev_hash}"
                    ),
                )

            # Verify record_hash integrity
            expected_hash = _compute_record_hash(
                prev_hash=record.prev_hash,
                actor_id=record.actor_id,
                action=record.action,
                resource_type=record.resource_type,
                resource_id=record.resource_id,
                metadata=record.metadata_json or {},
                created_at=record.created_at,
                secret=self._secret,
            )

            if record.record_hash != expected_hash:
                return AuditVerificationResult(
                    valid=False,
                    total_records=total,
                    verified_records=verified_count,
                    first_invalid_index=idx,
                    first_invalid_record_id=record.id,
                    tamper_details=(
                        f"record_hash mismatch at index {idx}: "
                        f"expected {expected_hash}, got {record.record_hash}"
                    ),
                )

            previous_hash = record.record_hash
            verified_count += 1

        return AuditVerificationResult(
            valid=True,
            total_records=total,
            verified_records=verified_count,
        )
