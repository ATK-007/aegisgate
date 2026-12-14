"""Rule-based threat detection signals for AegisGate.

Each detector inspects request/response context and returns a
``ThreatSignal`` with a severity, reason code, human-readable explanation,
and an optional raw signal score (0.0–1.0) that feeds the risk scorer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from fastapi import Request, Response


@dataclass(frozen=True)
class ThreatSignal:
    """A single detected threat signal from one rule evaluation."""

    reason_code: str
    severity: str  # low, medium, high, critical
    signal_score: float  # 0.0 (none) to 1.0 (max)
    explanation: str
    details: dict[str, Any] = field(default_factory=dict)


class ThreatDetector:
    """Evaluates a request/response pair against a set of threat rules.

    Rules are intentionally stateless and composable so they can be run
    per-request on the hot path without blocking database I/O.
    """

    # Thresholds
    BRUTE_FORCE_FAILED_LOGIN_THRESHOLD = 5
    FREQUENCY_SPIKE_RATIO = 5.0  # current window vs baseline multiplier
    QUOTA_VIOLATION_RATIO = 0.9  # quota consumed percentage
    BOT_USER_AGENT_PATTERNS = (
        "curl/",
        "wget/",
        "python-requests",
        "httpclient",
        "go-http",
        "java/",
        "okhttp",
        "apache-httpclient",
        "bot",
        "crawler",
        "spider",
        "scraper",
    )
    INVALID_ENDPOINT_PATHS = (
        "/admin",
        "/phpmyadmin",
        "/wp-admin",
        "/wp-login",
        "/.env",
        "/config",
        "/setup",
        "/install",
    )
    HEAVY_ENDPOINT_PATHS = (
        "/demo/heavy-compute",
        "/export",
        "/report",
        "/bulk",
    )

    def __init__(self) -> None:
        self._baseline_requests: dict[str, int] = {}

    # ------------------------------------------------------------------
    # Rule: Authentication brute-force
    # ------------------------------------------------------------------
    def detect_brute_force(
        self,
        *,
        failed_login_attempts: int,
        is_auth_endpoint: bool,
        status_code: int,
    ) -> Optional[ThreatSignal]:
        """Detect repeated failed login attempts (credential stuffing / brute-force)."""
        if not is_auth_endpoint:
            return None
        if status_code not in {401, 403}:
            return None
        if failed_login_attempts < self.BRUTE_FORCE_FAILED_LOGIN_THRESHOLD:
            return None

        score = min(1.0, failed_login_attempts / 20.0)
        severity = (
            "critical"
            if failed_login_attempts >= 10
            else "high" if failed_login_attempts >= 7 else "medium"
        )
        return ThreatSignal(
            reason_code="AUTH_BRUTE_FORCE",
            severity=severity,
            signal_score=score,
            explanation=(
                f"{failed_login_attempts} consecutive failed authentication attempts "
                "detected on this client."
            ),
            details={
                "failed_login_attempts": failed_login_attempts,
                "threshold": self.BRUTE_FORCE_FAILED_LOGIN_THRESHOLD,
            },
        )

    # ------------------------------------------------------------------
    # Rule: Frequency spike
    # ------------------------------------------------------------------
    def detect_frequency_spike(
        self,
        *,
        client_identifier: str,
        current_window_requests: int,
        baseline_requests: int,
        window_seconds: int = 60,
    ) -> Optional[ThreatSignal]:
        """Detect abrupt traffic spikes relative to a client's baseline."""
        if baseline_requests <= 0:
            return None
        ratio = current_window_requests / baseline_requests
        if ratio < self.FREQUENCY_SPIKE_RATIO:
            return None

        score = min(1.0, (ratio - 1.0) / 10.0)
        severity = "high" if ratio >= 10.0 else "medium"
        self._baseline_requests[client_identifier] = max(
            self._baseline_requests.get(client_identifier, 0), baseline_requests
        )
        return ThreatSignal(
            reason_code="FREQUENCY_SPIKE",
            severity=severity,
            signal_score=score,
            explanation=(
                f"Traffic spike detected: {current_window_requests} requests in {window_seconds}s "
                f"vs baseline of {baseline_requests} ({ratio:.1f}x normal)."
            ),
            details={
                "current_window_requests": current_window_requests,
                "baseline_requests": baseline_requests,
                "ratio": round(ratio, 2),
                "window_seconds": window_seconds,
            },
        )

    # ------------------------------------------------------------------
    # Rule: Quota violation
    # ------------------------------------------------------------------
    def detect_quota_violation(
        self,
        *,
        quota_consumed_ratio: float,
        is_rate_limited: bool,
    ) -> Optional[ThreatSignal]:
        """Detect clients consuming most or all of their rate-limit quota."""
        if not is_rate_limited and quota_consumed_ratio < self.QUOTA_VIOLATION_RATIO:
            return None

        score = min(1.0, max(quota_consumed_ratio, 0.5 if is_rate_limited else 0.0))
        severity = "critical" if is_rate_limited else "high"
        return ThreatSignal(
            reason_code="QUOTA_VIOLATION",
            severity=severity,
            signal_score=score,
            explanation=(
                f"Client consumed {quota_consumed_ratio:.0%} of allocated quota"
                + (" and was rate-limited." if is_rate_limited else ".")
            ),
            details={
                "quota_consumed_ratio": round(quota_consumed_ratio, 2),
                "is_rate_limited": is_rate_limited,
            },
        )

    # ------------------------------------------------------------------
    # Rule: Bot / automated client patterns
    # ------------------------------------------------------------------
    def detect_bot_pattern(
        self,
        *,
        user_agent: str,
    ) -> Optional[ThreatSignal]:
        """Detect scripted / automated clients via User-Agent heuristics."""
        if not user_agent:
            return None
        ua_lower = user_agent.lower()
        matched = [p for p in self.BOT_USER_AGENT_PATTERNS if p in ua_lower]
        if not matched:
            return None

        score = 0.4
        return ThreatSignal(
            reason_code="BOT_PATTERN",
            severity="low",
            signal_score=score,
            explanation=(
                f"Automated client detected via User-Agent signatures: {', '.join(matched)}."
            ),
            details={"user_agent": user_agent, "matched_signatures": matched},
        )

    # ------------------------------------------------------------------
    # Rule: Invalid / suspicious endpoint probing
    # ------------------------------------------------------------------
    def detect_invalid_endpoint(
        self,
        *,
        path: str,
        status_code: int,
    ) -> Optional[ThreatSignal]:
        """Detect probing of non-existent or sensitive admin endpoints."""
        if status_code != 404:
            return None
        path_lower = path.lower()
        matched = [p for p in self.INVALID_ENDPOINT_PATHS if p in path_lower]
        if not matched:
            return None

        score = 0.6
        severity = "medium"
        return ThreatSignal(
            reason_code="INVALID_ENDPOINT_PROBE",
            severity=severity,
            signal_score=score,
            explanation=(
                f"Client probed sensitive or non-existent endpoint: {path} "
                f"(matched: {', '.join(matched)})."
            ),
            details={"path": path, "matched_paths": matched},
        )

    # ------------------------------------------------------------------
    # Rule: Heavy endpoint abuse
    # ------------------------------------------------------------------
    def detect_heavy_endpoint_abuse(
        self,
        *,
        path: str,
        latency_ms: float,
        request_count_in_window: int,
    ) -> Optional[ThreatSignal]:
        """Detect repeated calls to CPU-intensive endpoints."""
        path_lower = path.lower()
        if not any(p in path_lower for p in self.HEAVY_ENDPOINT_PATHS):
            return None
        if request_count_in_window < 3:
            return None

        score = min(1.0, request_count_in_window / 20.0)
        severity = "high" if request_count_in_window >= 10 else "medium"
        return ThreatSignal(
            reason_code="HEAVY_ENDPOINT_ABUSE",
            severity=severity,
            signal_score=score,
            explanation=(
                f"{request_count_in_window} calls to heavy endpoint {path} "
                f"(avg latency {latency_ms:.0f}ms) in current window."
            ),
            details={
                "path": path,
                "latency_ms": round(latency_ms, 2),
                "request_count_in_window": request_count_in_window,
            },
        )

    # ------------------------------------------------------------------
    # Aggregate: run all rules and return all non-None signals
    # ------------------------------------------------------------------
    def evaluate(
        self,
        *,
        request: Request,
        response: Response,
        failed_login_attempts: int = 0,
        quota_consumed_ratio: float = 0.0,
        is_rate_limited: bool = False,
        current_window_requests: int = 0,
        baseline_requests: int = 0,
        client_identifier: str = "unknown",
        latency_ms: float = 0.0,
    ) -> list[ThreatSignal]:
        """Run all detection rules and return every signal that fired."""
        signals: list[ThreatSignal] = []

        path = request.url.path
        user_agent = request.headers.get("user-agent", "")

        is_auth_endpoint = path.startswith("/api/v1/auth")

        # Auth brute-force
        signal = self.detect_brute_force(
            failed_login_attempts=failed_login_attempts,
            is_auth_endpoint=is_auth_endpoint,
            status_code=response.status_code,
        )
        if signal:
            signals.append(signal)

        # Frequency spike
        signal = self.detect_frequency_spike(
            client_identifier=client_identifier,
            current_window_requests=current_window_requests,
            baseline_requests=baseline_requests,
        )
        if signal:
            signals.append(signal)

        # Quota violation
        signal = self.detect_quota_violation(
            quota_consumed_ratio=quota_consumed_ratio,
            is_rate_limited=is_rate_limited,
        )
        if signal:
            signals.append(signal)

        # Bot pattern
        signal = self.detect_bot_pattern(user_agent=user_agent)
        if signal:
            signals.append(signal)

        # Invalid endpoint probe
        signal = self.detect_invalid_endpoint(
            path=path,
            status_code=response.status_code,
        )
        if signal:
            signals.append(signal)

        # Heavy endpoint abuse
        signal = self.detect_heavy_endpoint_abuse(
            path=path,
            latency_ms=latency_ms,
            request_count_in_window=current_window_requests,
        )
        if signal:
            signals.append(signal)

        return signals
