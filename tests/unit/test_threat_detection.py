"""Unit tests for the rule-based threat detector."""

from __future__ import annotations

from types import SimpleNamespace

from backend.security.threat_detector import ThreatDetector, ThreatSignal


def _make_request(path: str, user_agent: str = "", headers: dict | None = None) -> SimpleNamespace:
    return SimpleNamespace(
        url=SimpleNamespace(path=path),
        headers=headers or {"user-agent": user_agent},
        client=SimpleNamespace(host="127.0.0.1"),
        method="GET",
    )


def _make_response(status_code: int = 200) -> SimpleNamespace:
    return SimpleNamespace(status_code=status_code)


def test_detect_brute_force_threshold() -> None:
    """Brute force should trigger at >= 5 failed attempts."""
    detector = ThreatDetector()
    resp = _make_response(401)

    # Below threshold
    signal = detector.detect_brute_force(
        failed_login_attempts=4, is_auth_endpoint=True, status_code=resp.status_code
    )
    assert signal is None

    # At threshold
    signal = detector.detect_brute_force(
        failed_login_attempts=5, is_auth_endpoint=True, status_code=resp.status_code
    )
    assert signal is not None
    assert signal.reason_code == "AUTH_BRUTE_FORCE"
    assert signal.severity == "medium"
    assert 0.0 < signal.signal_score <= 1.0


def test_detect_brute_force_critical() -> None:
    """10+ failed attempts should be critical severity."""
    detector = ThreatDetector()
    signal = detector.detect_brute_force(
        failed_login_attempts=10, is_auth_endpoint=True, status_code=401
    )
    assert signal is not None
    assert signal.severity == "critical"


def test_detect_brute_force_non_auth_endpoint() -> None:
    """Brute force should not trigger on non-auth endpoints."""
    detector = ThreatDetector()
    signal = detector.detect_brute_force(
        failed_login_attempts=100, is_auth_endpoint=False, status_code=401
    )
    assert signal is None


def test_detect_brute_force_success_status() -> None:
    """Brute force should not trigger on successful auth (200)."""
    detector = ThreatDetector()
    signal = detector.detect_brute_force(
        failed_login_attempts=10, is_auth_endpoint=True, status_code=200
    )
    assert signal is None


def test_detect_frequency_spike() -> None:
    """Frequency spike should trigger when ratio >= 5x baseline."""
    detector = ThreatDetector()
    signal = detector.detect_frequency_spike(
        client_identifier="client-1",
        current_window_requests=50,
        baseline_requests=10,
    )
    assert signal is not None
    assert signal.reason_code == "FREQUENCY_SPIKE"
    assert signal.severity == "medium"
    assert "5.0x" in signal.explanation or "5.0" in signal.explanation


def test_detect_frequency_spike_no_baseline() -> None:
    """No spike when baseline is zero."""
    detector = ThreatDetector()
    signal = detector.detect_frequency_spike(
        client_identifier="client-1",
        current_window_requests=50,
        baseline_requests=0,
    )
    assert signal is None


def test_detect_quota_violation_rate_limited() -> None:
    """Quota violation should trigger when rate-limited."""
    detector = ThreatDetector()
    signal = detector.detect_quota_violation(
        quota_consumed_ratio=0.5, is_rate_limited=True
    )
    assert signal is not None
    assert signal.reason_code == "QUOTA_VIOLATION"
    assert signal.severity == "critical"


def test_detect_quota_violation_high_consumption() -> None:
    """Quota violation should trigger at >= 90% consumption even without rate limit."""
    detector = ThreatDetector()
    signal = detector.detect_quota_violation(
        quota_consumed_ratio=0.95, is_rate_limited=False
    )
    assert signal is not None
    assert signal.severity == "high"


def test_detect_quota_violation_no_trigger() -> None:
    """No quota violation below threshold without rate limit."""
    detector = ThreatDetector()
    signal = detector.detect_quota_violation(
        quota_consumed_ratio=0.5, is_rate_limited=False
    )
    assert signal is None


def test_detect_bot_pattern() -> None:
    """Bot pattern should detect known automation User-Agents."""
    detector = ThreatDetector()
    signal = detector.detect_bot_pattern(user_agent="curl/7.68.0")
    assert signal is not None
    assert signal.reason_code == "BOT_PATTERN"
    assert signal.severity == "low"


def test_detect_bot_pattern_browser() -> None:
    """Regular browser User-Agent should not trigger bot pattern."""
    detector = ThreatDetector()
    signal = detector.detect_bot_pattern(
        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
    )
    assert signal is None


def test_detect_invalid_endpoint_probe() -> None:
    """Should detect probing of sensitive endpoints returning 404."""
    detector = ThreatDetector()
    signal = detector.detect_invalid_endpoint(path="/wp-admin", status_code=404)
    assert signal is not None
    assert signal.reason_code == "INVALID_ENDPOINT_PROBE"
    assert signal.severity == "medium"


def test_detect_invalid_endpoint_no_probe() -> None:
    """Should not trigger on normal 404s or non-404 statuses."""
    detector = ThreatDetector()
    assert detector.detect_invalid_endpoint(path="/unknown-page", status_code=404) is None
    assert detector.detect_invalid_endpoint(path="/wp-admin", status_code=200) is None


def test_detect_heavy_endpoint_abuse() -> None:
    """Should detect repeated calls to heavy endpoints."""
    detector = ThreatDetector()
    signal = detector.detect_heavy_endpoint_abuse(
        path="/demo/heavy-compute", latency_ms=500.0, request_count_in_window=15
    )
    assert signal is not None
    assert signal.reason_code == "HEAVY_ENDPOINT_ABUSE"
    assert signal.severity == "high"


def test_detect_heavy_endpoint_abuse_below_threshold() -> None:
    """Should not trigger with fewer than 3 calls."""
    detector = ThreatDetector()
    signal = detector.detect_heavy_endpoint_abuse(
        path="/demo/heavy-compute", latency_ms=500.0, request_count_in_window=2
    )
    assert signal is None


def test_detect_heavy_endpoint_non_heavy_path() -> None:
    """Should not trigger on non-heavy endpoints."""
    detector = ThreatDetector()
    signal = detector.detect_heavy_endpoint_abuse(
        path="/demo/data", latency_ms=500.0, request_count_in_window=50
    )
    assert signal is None


def test_evaluate_aggregate_signals() -> None:
    """evaluate() should return all signals that fired."""
    detector = ThreatDetector()
    req = _make_request("/api/v1/auth/login", user_agent="curl/7.68.0")
    resp = _make_response(401)

    signals = detector.evaluate(
        request=req,
        response=resp,
        failed_login_attempts=10,
        quota_consumed_ratio=0.95,
        is_rate_limited=True,
        current_window_requests=50,
        baseline_requests=5,
        client_identifier="client-1",
        latency_ms=100.0,
    )

    # Should detect brute force, frequency spike, quota violation, and bot pattern
    reason_codes = {s.reason_code for s in signals}
    assert "AUTH_BRUTE_FORCE" in reason_codes
    assert "FREQUENCY_SPIKE" in reason_codes
    assert "QUOTA_VIOLATION" in reason_codes
    assert "BOT_PATTERN" in reason_codes


def test_evaluate_no_signals() -> None:
    """evaluate() should return empty list when no rules fire."""
    detector = ThreatDetector()
    req = _make_request("/api/v1/demo/data")
    resp = _make_response(200)

    signals = detector.evaluate(
        request=req,
        response=resp,
        failed_login_attempts=0,
        quota_consumed_ratio=0.1,
        is_rate_limited=False,
        current_window_requests=5,
        baseline_requests=10,
        client_identifier="client-1",
        latency_ms=10.0,
    )

    assert signals == []


def test_threat_signal_dataclass() -> None:
    """ThreatSignal should be a frozen dataclass with sensible defaults."""
    signal = ThreatSignal(
        reason_code="TEST_SIGNAL",
        severity="low",
        signal_score=0.5,
        explanation="Test explanation",
    )
    assert signal.reason_code == "TEST_SIGNAL"
    assert signal.severity == "low"
    assert signal.signal_score == 0.5
    assert signal.explanation == "Test explanation"
    assert signal.details == {}
