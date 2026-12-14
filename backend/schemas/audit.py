"""Pydantic schemas for audit log verification."""

from __future__ import annotations

from typing import Optional
from uuid import UUID

from pydantic import BaseModel


class AuditVerificationResponse(BaseModel):
    """Result of verifying audit log hash chain integrity."""

    valid: bool
    total_records: int
    verified_records: int
    first_invalid_index: Optional[int] = None
    first_invalid_record_id: Optional[UUID] = None
    tamper_details: Optional[str] = None

    class Config:
        from_attributes = True


class AuditLogSummary(BaseModel):
    """Summary of audit logs for an organization."""

    total_logs: int
    verified_logs: int
    tampered_logs: int
    chain_valid: bool
    last_verified_at: Optional[str] = None
