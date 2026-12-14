"""Audit log verification routes.

Endpoints:
  GET    /api/v1/audit-logs/verify   - Verify hash-chain integrity
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, status

from backend.database.session import get_db_session
from backend.middleware.exceptions import AppError
from backend.policies.auth_dependencies import require_admin
from backend.repositories.db_repositories import AuditLogRepository

router = APIRouter(tags=["Audit Logs"])


@router.get(
    "/audit-logs/verify",
    summary="Verify tamper-evident hash-chain integrity",
)
async def verify_audit_chain(
    request: Request,
    current_user=Depends(require_admin),
    limit: int = Query(default=1000, ge=1, le=10000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Verify the integrity of the hash-chained audit log.

    Recomputes each record's hash and verifies the prev_hash linkage
    to detect tampering. Requires admin role.
    """
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    secret = "aegisgate-audit-chain-v1"  # noqa: S105

    async for session in get_db_session(request):
        repo = AuditLogRepository(session)
        page = await repo.list_for_tenant(
            organization_id=org.id,
            limit=limit,
            offset=offset,
        )

        records = page.items
        total = page.total

        if not records:
            return {
                "status": "ok",
                "request_id": getattr(request.state, "request_id", ""),
                "data": {
                    "valid": True,
                    "total_records": 0,
                    "verified_records": 0,
                },
            }

        previous_hash = "GENESIS"
        verified_count = 0
        tamper_details = None
        first_invalid_index = None
        first_invalid_record_id = None

        for idx, record in enumerate(records):
            # Verify prev_hash linkage
            if record.prev_hash != previous_hash:
                tamper_details = (
                    f"prev_hash mismatch at index {idx}: "
                    f"expected {previous_hash}, got {record.prev_hash}"
                )
                first_invalid_index = idx
                first_invalid_record_id = record.id
                break

            # Verify record_hash integrity
            actor_str = str(record.actor_id) if record.actor_id else "system"
            meta_str = str(sorted((record.metadata_json or {}).items()))
            created_str = (
                record.created_at.isoformat() if record.created_at else ""
            )

            payload = "|".join(
                [
                    record.prev_hash,
                    actor_str,
                    record.action,
                    record.resource_type,
                    record.resource_id,
                    meta_str,
                    created_str,
                    secret,
                ]
            )
            expected_hash = hmac.new(
                secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
            ).hexdigest()

            if record.record_hash != expected_hash:
                tamper_details = (
                    f"record_hash mismatch at index {idx}: "
                    f"expected {expected_hash}, got {record.record_hash}"
                )
                first_invalid_index = idx
                first_invalid_record_id = record.id
                break

            previous_hash = record.record_hash
            verified_count += 1

        valid = tamper_details is None

        return {
            "status": "ok",
            "request_id": getattr(request.state, "request_id", ""),
            "data": {
                "valid": valid,
                "total_records": total,
                "verified_records": verified_count,
                "first_invalid_index": first_invalid_index,
                "first_invalid_record_id": (
                    str(first_invalid_record_id) if first_invalid_record_id else None
                ),
                "tamper_details": tamper_details,
            },
        }

    # Fallback if the session loop doesn't execute
    return {
        "status": "error",
        "request_id": getattr(request.state, "request_id", ""),
        "error": {
            "code": "DATABASE_SESSION_UNAVAILABLE",
            "message": "Database session unavailable.",
        },
    }
