"""Pydantic schemas for report export."""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


class ReportExportRequest(BaseModel):
    """Request to export a security report."""

    format: Literal["pdf", "csv"] = Field(
        default="pdf", description="Report format: pdf or csv"
    )
    limit: int = Field(default=100, ge=1, le=10000, description="Max records")
    offset: int = Field(default=0, ge=0, description="Record offset")


class ReportExportResponse(BaseModel):
    """Response indicating report export status."""

    format: str
    records_count: int
    download_url: Optional[str] = None
    message: str


class ReportSummary(BaseModel):
    """Summary statistics for a report."""

    total_events: int
    critical_events: int
    high_events: int
    medium_events: int
    low_events: int
    avg_risk_score: float
    top_endpoints: list[dict[str, Any]]

    class Config:
        from_attributes = True
